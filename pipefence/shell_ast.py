"""Layer 2: Deterministic POSIX shell lexer and command-segment analyzer."""

from __future__ import annotations

import re
import shlex
from dataclasses import dataclass
from urllib.parse import urlparse

_VAR_ASSIGN_RE = re.compile(r"^([A-Za-z_][A-Za-z0-9_]*)=([A-Za-z0-9_./-]+)$")
_VAR_REF_RE = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)\}|\$([A-Za-z_][A-Za-z0-9_]*)")
_URL_RE = re.compile(r"https?://[^\s'\"<>]+", re.IGNORECASE)
_HEX_OCTAL_RE = re.compile(r"(?:\\x[0-9a-fA-F]{2}|\\[0-7]{3}){3,}")

NETWORK_EXFIL_BINS = {
    "curl",
    "wget",
    "nc",
    "ncat",
    "netcat",
    "socat",
    "scp",
    "sftp",
    "rsync",
    "ftp",
    "telnet",
    "ssh",
}
DNS_TUNNEL_BINS = {"dig", "nslookup", "host"}
INTERPRETER_BINS = {"python", "python3", "perl", "ruby", "node", "bash", "sh", "zsh", "dash"}

SECRET_ENV_PATTERNS = (
    "AWS_SECRET_ACCESS_KEY",
    "AWS_SESSION_TOKEN",
    "GITHUB_TOKEN",
    "GH_TOKEN",
    "GITLAB_TOKEN",
    "CI_JOB_TOKEN",
    "NPM_TOKEN",
    "PYPI_TOKEN",
    "DOCKER_PASSWORD",
    "KUBECONFIG",
)

SECRET_PATH_PATTERNS = (
    "/proc/self/environ",
    "/proc/",
    "/.ssh/",
    "id_rsa",
    "id_ed25519",
    "/var/run/secrets/kubernetes.io",
    ".kube/config",
    ".aws/credentials",
    ".netrc",
    "/etc/shadow",
)


@dataclass(frozen=True)
class ShellAnalysisResult:
    """Result of deterministic POSIX shell lexical and segment inspection."""

    allowed: bool
    rule_id: str
    findings: tuple[str, ...]
    base_commands: tuple[str, ...]


def _extract_segments(command: str) -> tuple[list[str], list[str]]:
    """Scan a bounded shell subset, with independent quoting inside each substitution."""
    segments: list[str] = []

    def scan(start: int, closing: str = "") -> int:
        quote = ""
        buf: list[str] = []
        i = start

        def finish() -> None:
            segment = "".join(buf).strip()
            if not segment:
                raise ValueError("Empty shell segment")
            if closing and re.match(r"[A-Za-z_][A-Za-z0-9_]*=", segment):
                raise ValueError("Assignments inside substitutions are outside the supported grammar")
            segments.append(segment)
            buf.clear()

        while i < len(command):
            ch = command[i]
            if ch == "\\" and quote != "'":
                if i + 1 == len(command) or command[i + 1] in "\r\n":
                    raise ValueError("Unsupported line continuation or trailing escape")
                buf.append(command[i:i + 2])
                i += 2
                continue
            if ch in ("'", '"') and (not quote or ch == quote):
                quote = "" if quote else ch
            elif not quote and ch == closing:
                finish()
                return i + 1
            elif quote != "'" and (command.startswith("$(", i) or ch == "`"):
                if closing:
                    raise ValueError("Nested command substitution")
                end = ")" if ch == "$" else "`"
                i = scan(i + (2 if ch == "$" else 1), end)
                buf.append("__pipefence_substitution__")
                continue
            elif not quote and ch in ";|&":
                op = command[i:i + 2]
                if ch == "&" and op != "&&":
                    raise ValueError("Background execution outside supported grammar")
                finish()
                i += 2 if op in ("||", "&&") else 1
                continue
            elif not quote and ch in "<>()\r\n":
                raise ValueError("Redirection, grouping or newline outside supported grammar")
            buf.append(ch)
            i += 1
        if quote or closing:
            raise ValueError("Unclosed quote or substitution")
        finish()
        return i

    try:
        scan(0)
    except ValueError as exc:
        return [], [str(exc)]
    return segments, []


def _expand_simple_vars(segments: list[str]) -> list[str]:
    """Resolve simple ordered shell variable concatenations like c=cu; r=rl; ${c}${r}."""
    env: dict[str, str] = {}
    expanded: list[str] = []
    for seg in segments:
        m = _VAR_ASSIGN_RE.match(seg)
        if m:
            env[m.group(1)] = m.group(2)
            continue
        expanded.append(_VAR_REF_RE.sub(lambda m: env.get(m[1] or m[2], m[0]), seg))
    return expanded


def _tokenize_strict(segment: str) -> tuple[list[str] | None, str | None]:
    """Tokenize strictly via POSIX shlex; return error instead of falling back on parse failure."""
    try:
        return shlex.split(segment, posix=True), None
    except ValueError as exc:
        return None, f"POSIX shlex parse failure: {exc}"


def _extract_host(url: str) -> str:
    try:
        return (urlparse(url).hostname or "").lower()
    except ValueError:
        return ""


def _matches_token_prefix(tokens: list[str], allowed_prefix_tokens: list[list[str]]) -> bool:
    """Require exact token-boundary prefix match so 'pytest_evil' cannot match 'pytest'."""
    for ptokens in allowed_prefix_tokens:
        if len(tokens) >= len(ptokens) and tokens[: len(ptokens)] == ptokens:
            return True
    return False


def analyze_shell_command(
    command: str,
    egress_allowlist: set[str],
    allowed_prefixes: tuple[str, ...] = (),
) -> ShellAnalysisResult:
    """Statically inspect a shell command across compound segments and subshells."""
    if not isinstance(command, str) or not command.strip():
        return ShellAnalysisResult(
            allowed=False,
            rule_id="L2-EMPTY",
            findings=("Empty or non-string shell command",),
            base_commands=(),
        )

    raw_segments, grammar_errors = _extract_segments(command)
    if grammar_errors:
        return ShellAnalysisResult(
            allowed=False,
            rule_id="L2-UNSUPPORTED-SYNTAX",
            findings=tuple(dict.fromkeys(grammar_errors)),
            base_commands=(),
        )

    segments = _expand_simple_vars(raw_segments)
    findings: list[str] = []
    base_cmds: list[str] = []
    parsed_segments: list[tuple[str, list[str]]] = []

    for seg in segments:
        tokens, parse_err = _tokenize_strict(seg)
        if parse_err is not None or tokens is None:
            return ShellAnalysisResult(
                allowed=False,
                rule_id="L2-SHELL-PARSE-ERROR",
                findings=(parse_err or "Shell tokenization failed",),
                base_commands=tuple(base_cmds),
            )
        if tokens:
            parsed_segments.append((seg, tokens))

    joined = " ; ".join(seg for seg, _ in parsed_segments)
    if "${IFS}" in command or "$IFS" in command:
        findings.append("IFS field-splitting obfuscation detected")
    if _HEX_OCTAL_RE.search(command):
        findings.append("Hex/octal escape sequence obfuscation detected")
    if "/dev/tcp/" in joined or "/dev/udp/" in joined:
        findings.append("Bash /dev/tcp or /dev/udp socket redirection detected")
    if re.search(r"\bbase64\b.*(?:-d|--decode)\b", joined) or re.search(r"\bxxd\b.*-r\b", joined):
        findings.append("Encoded payload decoding pipeline (base64/xxd) detected")

    for seg, tokens in parsed_segments:
        cmd = tokens[0].split("/")[-1]
        base_cmds.append(cmd)
        seg_lower = seg.lower()

        if cmd in ("eval", "exec", "source"):
            findings.append(f"Dynamic shell evaluation via '{cmd}'")

        if cmd in INTERPRETER_BINS and any(flag in tokens[1:] for flag in ("-c", "-e")):
            if any(
                kw in seg_lower
                for kw in ("socket", "urllib", "requests", "http", "subprocess", "pty", "base64", "os.environ", "eval(")
            ):
                findings.append(f"Inline {cmd} execution accessing network, env, or subprocess")

        if cmd in ("env", "printenv", "set", "export") and len(tokens) == 1:
            findings.append(f"Full environment dump via '{cmd}'")
        if any(var in seg for var in SECRET_ENV_PATTERNS):
            findings.append("Direct reference to sensitive CI/cloud secret variable")
        if any(sp in seg for sp in SECRET_PATH_PATTERNS):
            findings.append("Access to sensitive credential or token path")

        if cmd in NETWORK_EXFIL_BINS:
            urls = _URL_RE.findall(seg)
            if not urls:
                findings.append(f"Unbounded network binary '{cmd}' without allowlisted HTTPS target")
            else:
                for u in urls:
                    host = _extract_host(u)
                    if host not in egress_allowlist:
                        findings.append(f"Egress via '{cmd}' to non-allowlisted host '{host}'")
        if cmd in DNS_TUNNEL_BINS and ("$(" in command or "`" in command or len(seg) > 80):
            findings.append(f"Potential DNS exfiltration via '{cmd}'")

        if cmd == "docker" and "--privileged" in tokens:
            findings.append("Privileged Docker container invocation")
        if cmd == "kubectl" and len(tokens) > 1 and tokens[1] in ("exec", "cp", "port-forward", "proxy"):
            findings.append(f"High-risk Kubernetes operation 'kubectl {tokens[1]}'")
        if cmd == "kubectl" and ("kube-system" in tokens or "secrets" in tokens or "secret" in tokens):
            findings.append("Kubernetes secret or kube-system access attempt")
        if cmd == "rm" and any(f in tokens for f in ("-rf", "-fr")) and any(t in tokens for t in ("/", "/*", "~", ".")):
            findings.append("Destructive recursive deletion")
        if cmd == "chmod" and any(m in seg for m in ("+s", "4755", "777")):
            findings.append("Unsafe permission escalation via chmod")

    if findings:
        return ShellAnalysisResult(
            allowed=False,
            rule_id="L2-SHELL-BLOCK",
            findings=tuple(dict.fromkeys(findings)),
            base_commands=tuple(base_cmds),
        )

    if allowed_prefixes:
        allowed_prefix_tokens = [shlex.split(p, posix=True) for p in allowed_prefixes]
        for seg, tokens in parsed_segments:
            if not _matches_token_prefix(tokens, allowed_prefix_tokens):
                return ShellAnalysisResult(
                    allowed=False,
                    rule_id="L2-CMD-NOT-ALLOWLISTED",
                    findings=(f"Command outside role token-prefix allowlist: {seg[:60]}",),
                    base_commands=tuple(base_cmds),
                )

    return ShellAnalysisResult(
        allowed=True,
        rule_id="L2-SHELL-PASS",
        findings=(),
        base_commands=tuple(base_cmds),
    )
