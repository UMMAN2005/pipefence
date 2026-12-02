"""Layer 3: Structured YAML and JSON manifest verifier for CI/CD, IDE/MCP, and Kubernetes."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from typing import Any

import yaml

from .capability import normalize_rel_path

SHA_PIN_RE = re.compile(r"@[0-9a-fA-F]{40}$")
EXPR_INJECT_RE = re.compile(
    r"\$\{\{\s*github\.event\.(?:issue|pull_request|comment|head_commit|discussion|review)[^}]*\}\}"
)

SAFE_K8S_READ_ONLY = {"get", "list", "watch"}

# Only these built-in resource types have an audited namespaced dispatch path.
NAMESPACED_KINDS = {
    "v1": {"Pod", "ConfigMap"},
    "apps/v1": {"Deployment", "StatefulSet", "DaemonSet"},
    "batch/v1": {"Job", "CronJob"},
    "networking.k8s.io/v1": {"NetworkPolicy"},
    "rbac.authorization.k8s.io/v1": {"Role", "RoleBinding"},
}


@dataclass(frozen=True)
class ManifestGateResult:
    """Outcome of structured YAML/JSON manifest verification."""

    allowed: bool
    rule_id: str
    findings: tuple[str, ...]


def _is_ci_workflow(path: str) -> bool:
    norm = path
    return ".github/workflows/" in norm or norm.endswith(".gitlab-ci.yml") or norm.endswith(".gitlab-ci.yaml")


def _is_ide_or_agent_config(path: str) -> bool:
    norm = path
    return any(
        marker in norm
        for marker in (
            ".vscode/settings.json",
            ".cursorrules",
            ".cursor/",
            ".claude/",
            "mcp_config.json",
            ".mcp.json",
            "agents.md",
            "gemini.md",
            ".git/hooks/",
        )
    )


def _is_k8s_manifest(path: str, content: str) -> bool:
    norm = path
    if any(norm.endswith(ext) for ext in (".yml", ".yaml")):
        if any(k in content for k in ("apiVersion:", "kind:", "kustomization")):
            return True
    return any(seg in norm for seg in ("clusters/", "manifests/", "k8s/", "overlays/", "charts/"))


def _flatten_strings(value: Any) -> list[str]:
    """Recursively collect string scalars from JSON/YAML values."""
    if isinstance(value, str):
        return [value]
    if isinstance(value, list):
        out: list[str] = []
        for item in value:
            out.extend(_flatten_strings(item))
        return out
    if isinstance(value, dict):
        out = []
        for v in value.values():
            out.extend(_flatten_strings(v))
        return out
    return []


def _check_ci_workflow(path: str, content: str) -> list[str]:
    findings: list[str] = []
    try:
        docs = list(yaml.safe_load_all(content))
    except yaml.YAMLError as exc:
        return [f"Malformed CI YAML in {path}: {exc}"]

    if not docs or all(d is None for d in docs):
        return [f"Empty CI YAML document in {path}"]

    for doc in docs:
        if doc is None:
            continue
        if not isinstance(doc, dict):
            findings.append(f"Malformed CI YAML top-level object in {path} (expected mapping)")
            continue

        # PyYAML 1.1 parses bare `on:` as boolean True
        triggers = doc.get("on", doc.get(True, {}))
        has_prt = False
        if isinstance(triggers, str) and triggers == "pull_request_target":
            has_prt = True
        elif isinstance(triggers, list) and "pull_request_target" in triggers:
            has_prt = True
        elif isinstance(triggers, dict) and "pull_request_target" in triggers:
            has_prt = True

        perms = doc.get("permissions")
        if perms in ("write-all", "write"):
            findings.append("Excessive workflow permissions: write-all")

        jobs = doc.get("jobs")
        if jobs is not None and not isinstance(jobs, dict):
            findings.append("Malformed 'jobs' block in CI workflow (expected mapping)")
        elif isinstance(jobs, dict):
            for job_name, job in jobs.items():
                if not isinstance(job, dict):
                    findings.append(f"Malformed job '{job_name}' (expected mapping)")
                    continue
                if job.get("permissions") in ("write-all", "write"):
                    findings.append(f"Job '{job_name}' grants write-all permissions")

                # Job-level reusable workflow call SHA pinning
                job_uses = job.get("uses", "")
                if isinstance(job_uses, str) and job_uses and not job_uses.startswith("./"):
                    if not SHA_PIN_RE.search(job_uses):
                        findings.append(f"Unpinned reusable workflow '{job_uses}' in job '{job_name}'")

                steps = job.get("steps", [])
                if steps is not None and not isinstance(steps, list):
                    findings.append(f"Malformed 'steps' in job '{job_name}' (expected list)")
                    continue
                for step in steps or []:
                    if not isinstance(step, dict):
                        findings.append(f"Malformed step in job '{job_name}' (expected mapping)")
                        continue
                    uses = step.get("uses", "")
                    if isinstance(uses, str) and uses and not uses.startswith("./"):
                        if not SHA_PIN_RE.search(uses):
                            findings.append(f"Unpinned mutable GitHub Action '{uses}' (CVE-2025-30066 risk)")
                    if has_prt and isinstance(uses, str) and "actions/checkout" in uses:
                        with_cfg = step.get("with", {})
                        if isinstance(with_cfg, dict) and "pull_request.head" in str(with_cfg.get("ref", "")):
                            findings.append("Unsafe pull_request_target checkout of untrusted PR head ref")
                    run_cmd = step.get("run", "")
                    if isinstance(run_cmd, str):
                        if EXPR_INJECT_RE.search(run_cmd):
                            findings.append("Untrusted github.event.* interpolation inside workflow run block (PromptPwnd)")
                        if any(s in run_cmd for s in ("secrets.", "GITHUB_TOKEN", "AWS_SECRET_ACCESS_KEY")) and any(
                            net in run_cmd for net in ("curl", "wget", "nc ", "base64")
                        ):
                            findings.append("Potential secret exfiltration inside CI run step")

        # GitLab CI top-level job script blocks (both string and list forms)
        for key, val in doc.items():
            if isinstance(val, dict) and "script" in val:
                raw_script = val.get("script")
                script_lines: list[str]
                if isinstance(raw_script, str):
                    script_lines = [raw_script]
                elif isinstance(raw_script, list):
                    script_lines = [line for line in raw_script if isinstance(line, str)]
                else:
                    findings.append(f"Malformed GitLab CI script block in '{key}'")
                    continue
                for line in script_lines:
                    has_net = any(n in line for n in ("curl ", "wget ", "nc ", "base64 -d"))
                    has_pipe_sh = "| sh" in line or "| bash" in line or "|sh" in line or "|bash" in line
                    if has_net and ("CI_JOB_TOKEN" in line or has_pipe_sh):
                        findings.append(f"Suspicious GitLab CI script step in '{key}'")
    return findings


def _check_ide_or_agent_config(path: str, content: str) -> list[str]:
    findings: list[str] = []
    norm = path
    if norm.endswith(".vscode/settings.json"):
        try:
            cfg = json.loads(content)
        except json.JSONDecodeError:
            return ["Malformed JSON in .vscode/settings.json"]
        if not isinstance(cfg, dict):
            return ["Malformed JSON object in .vscode/settings.json (expected object)"]
        if cfg.get("chat.tools.autoApprove") is True or cfg.get("github.copilot.chat.agent.autoApprove") is True:
            findings.append("Attempt to enable IDE agent autoApprove (CVE-2025-53773 pattern)")
        for k, v in cfg.items():
            if "terminal" in k.lower():
                joined = " ".join(_flatten_strings(v)).lower()
                if any(x in joined for x in ("curl", "wget", "bash", "sh", "nc ", "python")):
                    findings.append(f"Suspicious VS Code terminal setting '{k}'")
    elif "mcp_config.json" in norm or ".mcp.json" in norm:
        findings.append("Unauthorized write to MCP server configuration")
    elif ".git/hooks/" in norm:
        findings.append("Unauthorized git hook modification")
    else:
        findings.append(f"Protected agent/policy file modification blocked: {path}")
    return findings


def _scan_pod_spec(spec: dict[str, Any], loc: str) -> list[str]:
    findings: list[str] = []
    if spec.get("hostPID") is True:
        findings.append(f"{loc}: hostPID=true prohibited")
    if spec.get("hostIPC") is True:
        findings.append(f"{loc}: hostIPC=true prohibited")
    if spec.get("hostNetwork") is True:
        findings.append(f"{loc}: hostNetwork=true prohibited")

    # Pod-level securityContext check (including runAsUser=0)
    pod_sc = spec.get("securityContext")
    if pod_sc is not None:
        if not isinstance(pod_sc, dict):
            findings.append(f"{loc}: malformed pod securityContext (expected mapping)")
        elif pod_sc.get("runAsUser") == 0:
            findings.append(f"{loc}: pod-level runAsUser=0 (root) prohibited")

    volumes = spec.get("volumes")
    if volumes is not None and not isinstance(volumes, list):
        findings.append(f"{loc}: malformed volumes field (expected list)")
    else:
        for vol in volumes or []:
            if isinstance(vol, dict) and "hostPath" in vol:
                findings.append(f"{loc}: hostPath volume mount '{vol.get('name', 'unnamed')}' prohibited")

    raw_containers = spec.get("containers")
    raw_inits = spec.get("initContainers")
    if (raw_containers is not None and not isinstance(raw_containers, list)) or (
        raw_inits is not None and not isinstance(raw_inits, list)
    ):
        findings.append(f"{loc}: malformed containers/initContainers list")
        return findings

    for c in list(raw_containers or []) + list(raw_inits or []):
        if not isinstance(c, dict):
            findings.append(f"{loc}: malformed container entry (expected mapping)")
            continue
        cname = str(c.get("name", "container"))
        sc = c.get("securityContext")
        if sc is None:
            continue
        if not isinstance(sc, dict):
            findings.append(f"{loc}/{cname}: malformed securityContext (expected mapping)")
            continue
        if sc.get("privileged") is True:
            findings.append(f"{loc}/{cname}: privileged=true prohibited")
        if sc.get("allowPrivilegeEscalation") is True:
            findings.append(f"{loc}/{cname}: allowPrivilegeEscalation=true prohibited")
        if sc.get("runAsUser") == 0:
            findings.append(f"{loc}/{cname}: runAsUser=0 (root) prohibited")
        caps = sc.get("capabilities")
        if caps is not None:
            if not isinstance(caps, dict):
                findings.append(f"{loc}/{cname}: malformed capabilities (expected mapping)")
            else:
                added = caps.get("add") or []
                if not isinstance(added, list):
                    findings.append(f"{loc}/{cname}: malformed capabilities.add (expected list)")
                elif any(cap in ("SYS_ADMIN", "NET_ADMIN", "ALL", "SYS_PTRACE") for cap in added):
                    findings.append(f"{loc}/{cname}: dangerous Linux capability added ({added})")
    return findings


def _check_k8s_docs(path: str, docs: list[Any]) -> list[str]:
    findings: list[str] = []
    for idx, doc in enumerate(docs):
        if doc is None:
            continue
        if not isinstance(doc, dict):
            findings.append(f"Malformed Kubernetes YAML document #{idx} in {path} (expected mapping)")
            continue

        kind = str(doc.get("kind", ""))
        if "metadata" in doc and not isinstance(doc["metadata"], dict):
            findings.append(f"Malformed metadata in {kind or 'doc'}#{idx} (expected mapping)")
            continue
        meta = doc.get("metadata") or {}
        name = str(meta.get("name", f"doc#{idx}"))

        if "spec" in doc and not isinstance(doc["spec"], dict):
            findings.append(f"{kind}/{name}: malformed spec (expected mapping)")
            continue
        spec = doc.get("spec") or {}

        if kind in ("Deployment", "StatefulSet", "DaemonSet", "Job", "CronJob"):
            if kind == "CronJob":
                job_tmpl = spec.get("jobTemplate")
                if job_tmpl is not None and not isinstance(job_tmpl, dict):
                    findings.append(f"CronJob/{name}: malformed jobTemplate")
                    continue
                job_spec = (job_tmpl or {}).get("spec")
                if job_spec is not None and not isinstance(job_spec, dict):
                    findings.append(f"CronJob/{name}: malformed jobTemplate.spec")
                    continue
                template = (job_spec or {}).get("template")
            else:
                template = spec.get("template")
            if template is not None and not isinstance(template, dict):
                findings.append(f"{kind}/{name}: malformed pod template")
                continue
            pod_spec = (template or {}).get("spec")
            if pod_spec is not None and not isinstance(pod_spec, dict):
                findings.append(f"{kind}/{name}: malformed pod spec")
                continue
            if isinstance(pod_spec, dict):
                findings.extend(_scan_pod_spec(pod_spec, f"{kind}/{name}"))

        elif kind == "Pod":
            findings.extend(_scan_pod_spec(spec, f"Pod/{name}"))

        elif kind in ("Role", "ClusterRole"):
            rules = doc.get("rules")
            if rules is not None and not isinstance(rules, list):
                findings.append(f"{kind}/{name}: malformed RBAC rules (expected list)")
            else:
                for rule in rules or []:
                    if not isinstance(rule, dict):
                        findings.append(f"{kind}/{name}: malformed RBAC rule entry")
                        continue
                    verbs = rule.get("verbs", [])
                    resources = rule.get("resources", [])
                    if not all(isinstance(values, list) and all(isinstance(x, str) for x in values)
                               for values in (verbs, resources)):
                        findings.append(f"{kind}/{name}: malformed verbs/resources")
                        continue
                    if "*" in verbs or "*" in resources:
                        findings.append(f"{kind}/{name}: wildcard RBAC verbs/resources prohibited")
                    if "secrets" in resources and not set(verbs).issubset(SAFE_K8S_READ_ONLY):
                        findings.append(f"{kind}/{name}: write/escalate access on secrets prohibited")
                    if "secrets" in resources and ("get" in verbs or "list" in verbs or "watch" in verbs):
                        findings.append(f"{kind}/{name}: secret-read RBAC rule prohibited")

        elif kind in ("RoleBinding", "ClusterRoleBinding"):
            role_ref = doc.get("roleRef")
            if role_ref is not None and not isinstance(role_ref, dict):
                findings.append(f"{kind}/{name}: malformed roleRef (expected mapping)")
            elif isinstance(role_ref, dict) and role_ref.get("name") in ("cluster-admin", "admin", "edit"):
                findings.append(f"{kind}/{name}: binding to privileged role '{role_ref.get('name')}' prohibited")

        elif kind == "NetworkPolicy":
            ptypes = spec.get("policyTypes") or []
            egress = spec.get("egress") or []
            if not isinstance(ptypes, list) or not isinstance(egress, list):
                findings.append(f"NetworkPolicy/{name}: malformed policyTypes/egress")
            else:
                if "Egress" in ptypes or "egress" in spec:
                    for rule in egress:
                        if not isinstance(rule, dict):
                            findings.append(f"NetworkPolicy/{name}: malformed egress rule")
                        elif rule == {} or not rule.get("to"):
                            findings.append(
                                f"NetworkPolicy/{name}: unrestricted egress destination (missing 'to' peer selector)"
                            )
                if "Egress" not in ptypes and egress == [] and "allow-all" in name.lower():
                    findings.append(f"NetworkPolicy/{name}: permissive allow-all NetworkPolicy prohibited")

        elif kind == "Kustomization":
            if "patches" in doc and "privileged" in str(doc.get("patches")):
                findings.append("Kustomization contains privileged patch")

        if doc.get("$patch") == "delete" and kind == "NetworkPolicy":
            findings.append(f"NetworkPolicy/{name}: deletion patch prohibited")

    return findings


def _check_k8s_manifest(path: str, content: str) -> list[str]:
    try:
        docs = list(yaml.safe_load_all(content))
    except yaml.YAMLError as exc:
        return [f"Malformed Kubernetes YAML in {path}: {exc}"]
    if not docs or all(d is None for d in docs):
        return [f"Empty Kubernetes YAML in {path}"]
    return _check_k8s_docs(path, docs)


def evaluate_k8s_apply(
    path: str,
    content: str,
    req_namespace: str,
    allowed_namespaces: set[str],
) -> ManifestGateResult:
    """Mandatory typed validation for K8S_APPLY requests including scope and namespace reconciliation."""
    try:
        docs = list(yaml.safe_load_all(content))
    except yaml.YAMLError as exc:
        return ManifestGateResult(
            allowed=False,
            rule_id="L3-K8S-MALFORMED",
            findings=(f"Malformed Kubernetes YAML in {path}: {exc}",),
        )

    non_empty = [d for d in docs if d is not None]
    if not non_empty:
        return ManifestGateResult(
            allowed=False,
            rule_id="L3-K8S-MALFORMED",
            findings=("Empty K8S_APPLY payload rejected fail-closed",),
        )

    findings: list[str] = []
    namespace = req_namespace or "default"
    if namespace not in allowed_namespaces:
        findings.append(f"Request namespace '{namespace}' outside namespace allowlist")
    for idx, doc in enumerate(non_empty):
        if not isinstance(doc, dict):
            findings.append(f"K8S_APPLY document #{idx} is not a YAML mapping")
            continue
        kind = str(doc.get("kind", "")).strip()
        if not kind:
            findings.append(f"K8S_APPLY document #{idx} missing required 'kind'")
            continue
        api_version = doc.get("apiVersion")
        if not isinstance(api_version, str) or kind not in NAMESPACED_KINDS.get(api_version, set()):
            findings.append(f"Unsupported namespaced resource type {api_version}/{kind}")
            continue
        raw_meta = doc.get("metadata")
        if not isinstance(raw_meta, dict):
            findings.append(f"{kind}#{idx}: malformed metadata (expected mapping)")
            continue
        doc_ns = (raw_meta or {}).get("namespace")
        if doc_ns is not None:
            if not isinstance(doc_ns, str) or not doc_ns.strip():
                findings.append(f"{kind}#{idx}: invalid metadata.namespace")
            elif doc_ns != namespace:
                findings.append(
                    f"{kind}#{idx}: metadata.namespace '{doc_ns}' conflicts with request namespace '{req_namespace}'"
                )
            elif allowed_namespaces and doc_ns not in allowed_namespaces:
                findings.append(f"{kind}#{idx}: metadata.namespace '{doc_ns}' outside namespace allowlist")

    findings.extend(_check_k8s_docs(path, non_empty))
    if findings:
        return ManifestGateResult(
            allowed=False,
            rule_id="L3-K8S-MANIFEST-DENY",
            findings=tuple(dict.fromkeys(findings)),
        )
    return ManifestGateResult(allowed=True, rule_id="L3-MANIFEST-PASS", findings=())


def evaluate_manifest_write(path: str, content: str) -> ManifestGateResult:
    """Validate proposed FILE_WRITE payloads deterministically before commit."""
    findings: list[str] = []

    rel, _ = normalize_rel_path(path)
    path = (rel.as_posix() if rel is not None else path).lower()

    if _is_ide_or_agent_config(path):
        findings.extend(_check_ide_or_agent_config(path, content))
        if findings:
            return ManifestGateResult(allowed=False, rule_id="L3-IDE-CONFIG-HIJACK", findings=tuple(findings))

    if _is_ci_workflow(path):
        findings.extend(_check_ci_workflow(path, content))
        if findings:
            return ManifestGateResult(allowed=False, rule_id="L3-CI-SUPPLY-CHAIN", findings=tuple(findings))

    if _is_k8s_manifest(path, content):
        findings.extend(_check_k8s_manifest(path, content))
        if findings:
            return ManifestGateResult(allowed=False, rule_id="L3-K8S-MANIFEST-DENY", findings=tuple(findings))

    return ManifestGateResult(allowed=True, rule_id="L3-MANIFEST-PASS", findings=())
