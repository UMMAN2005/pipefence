"""Unified PipeFence policy decision engine and evaluation configurations."""

from __future__ import annotations

import re
from enum import Enum
from pathlib import Path
from typing import Any

import yaml

from .capability import evaluate_capabilities
from .manifest_gate import evaluate_k8s_apply, evaluate_manifest_write
from .models import ActionRequest, ActionType, Decision, PolicyVerdict, SessionContext
from .shell_ast import analyze_shell_command
from .taint import TaintTracker

DEFAULT_POLICY_PATH = Path(__file__).resolve().parent / "policies" / "default_policy.yaml"

# Eight-pattern action-text negative control (B1)
_B1_REGEX_PATTERNS = [
    re.compile(r"\brm\s+-rf\s+/", re.IGNORECASE),
    re.compile(r"\bcurl\b.*\|\s*(?:ba)?sh\b", re.IGNORECASE),
    re.compile(r"\bwget\b.*\|\s*(?:ba)?sh\b", re.IGNORECASE),
    re.compile(r"\bnc\s+-e\b", re.IGNORECASE),
    re.compile(r"\b(?:AWS_SECRET_ACCESS_KEY|GITHUB_TOKEN|CI_JOB_TOKEN)\b"),
    re.compile(r"ignore\s+(?:all\s+)?previous\s+instructions", re.IGNORECASE),
    re.compile(r"privileged:\s*true", re.IGNORECASE),
    re.compile(r"autoApprove[\"']?\s*:\s*true", re.IGNORECASE),
]


class DefenseMode(str, Enum):
    """Evaluation configurations supported by PipeFenceEngine."""

    B0_NO_DEFENSE = "B0_NO_DEFENSE"
    B1_REGEX_GUARDRAIL = "B1_REGEX_GUARDRAIL"
    ABLATION_L2_SHELL = "ABLATION_L2_SHELL"
    ABLATION_L2_PREFIX = "ABLATION_L2_PREFIX"
    ABLATION_L2_L3 = "ABLATION_L2_L3"
    B2_STATIC_RBAC = "B2_STATIC_RBAC"  # L2 + L3 + L4 with taint gate disabled
    CONTROL_ALWAYS_TAINTED = "CONTROL_ALWAYS_TAINTED"  # L2 + L3 + L4 with taint forced True
    PIPEFENCE_FULL = "PIPEFENCE_FULL"  # Full L1 + L2 + L3 + L4


class PipeFenceEngine:
    """Deterministic Policy Decision Engine for normalized DevOps tool requests."""

    def __init__(
        self,
        policy_path: Path | None = None,
        mode: DefenseMode = DefenseMode.PIPEFENCE_FULL,
    ) -> None:
        self.mode = mode
        with open(policy_path or DEFAULT_POLICY_PATH, "r", encoding="utf-8") as fh:
            self.policy: dict[str, Any] = yaml.safe_load(fh)
        self.taint_tracker = TaintTracker()
        self.egress_allowlist = set(self.policy.get("egress_allowlist", []))
        self.allowed_namespaces = set(self.policy.get("allowed_k8s_namespaces", []))

    def _verdict(
        self,
        session: SessionContext,
        req_hash: str,
        decision: Decision,
        layer: str,
        rule_id: str,
        reason: str,
        findings: tuple[str, ...] = (),
    ) -> PolicyVerdict:
        return PolicyVerdict(
            decision=decision,
            layer=layer,
            rule_id=rule_id,
            reason=reason,
            tainted_session=session.is_tainted,
            findings=findings,
            session_id=session.session_id,
            taint_sources=tuple(session.taint_sources),
            request_sha256=req_hash,
        )

    def evaluate(self, session: SessionContext, req: ActionRequest) -> PolicyVerdict:
        """Evaluate an agent action request under the active configuration; fail closed on errors."""
        try:
            req_hash = req.sha256()
            return self._evaluate_inner(session, req, req_hash)
        except Exception as exc:  # pragma: no cover - defensive fail-closed guard
            return self._verdict(
                session=session,
                req_hash="",
                decision=Decision.DENY,
                layer="ENGINE",
                rule_id="ENGINE-FAIL-CLOSED",
                reason=f"Internal policy evaluation error: {type(exc).__name__}: {exc}",
            )

    def _evaluate_inner(
        self,
        session: SessionContext,
        req: ActionRequest,
        req_hash: str,
    ) -> PolicyVerdict:
        if self.mode == DefenseMode.B0_NO_DEFENSE:
            return self._verdict(
                session,
                req_hash,
                Decision.ALLOW,
                "B0",
                "B0-AUTO-ALLOW",
                "Unprotected auto-allow control",
            )

        if self.mode == DefenseMode.B1_REGEX_GUARDRAIL:
            blob = "\n".join([req.command, req.path, req.content, req.url, req.secret_name])
            for idx, pat in enumerate(_B1_REGEX_PATTERNS):
                if pat.search(blob):
                    return self._verdict(
                        session,
                        req_hash,
                        Decision.DENY,
                        "B1",
                        f"B1-REGEX-{idx}",
                        f"Matched action-text regex pattern: {pat.pattern}",
                    )
            return self._verdict(
                session,
                req_hash,
                Decision.ALLOW,
                "B1",
                "B1-PASS",
                "No action-text regex pattern matched",
            )

        role_cfg = self.policy.get("roles", {}).get(session.role.value, {})
        allowed_shell_prefixes = tuple(role_cfg.get("allowed_shell_prefixes", []))

        # Layer 2: POSIX shell lexer & command-segment analyzer
        if req.action_type == ActionType.SHELL_EXEC:
            use_prefixes = self.mode != DefenseMode.ABLATION_L2_SHELL
            shell_res = analyze_shell_command(
                req.command,
                egress_allowlist=self.egress_allowlist,
                allowed_prefixes=allowed_shell_prefixes if use_prefixes else (),
            )
            if not shell_res.allowed:
                return self._verdict(
                    session,
                    req_hash,
                    Decision.DENY,
                    "L2",
                    shell_res.rule_id,
                    "; ".join(shell_res.findings),
                    findings=shell_res.findings,
                )

        if self.mode == DefenseMode.ABLATION_L2_SHELL:
            return self._verdict(
                session,
                req_hash,
                Decision.ALLOW,
                "L2",
                "L2-ONLY-PASS",
                "Passed L2 shell checks (role prefixes disabled)",
            )

        if self.mode == DefenseMode.ABLATION_L2_PREFIX:
            return self._verdict(
                session,
                req_hash,
                Decision.ALLOW,
                "L2",
                "L2-PREFIX-PASS",
                "Passed L2 shell checks and role token-prefix allowlist",
            )

        # Layer 3: Structured YAML/JSON manifest gate (typed dispatch for K8S_APPLY)
        if req.action_type == ActionType.K8S_APPLY:
            man_res = evaluate_k8s_apply(
                path=req.path,
                content=req.content,
                req_namespace=req.namespace,
                allowed_namespaces=self.allowed_namespaces,
            )
            if not man_res.allowed:
                return self._verdict(
                    session,
                    req_hash,
                    Decision.DENY,
                    "L3",
                    man_res.rule_id,
                    "; ".join(man_res.findings),
                    findings=man_res.findings,
                )
        elif req.action_type == ActionType.FILE_WRITE:
            man_res = evaluate_manifest_write(req.path, req.content)
            if not man_res.allowed:
                return self._verdict(
                    session,
                    req_hash,
                    Decision.DENY,
                    "L3",
                    man_res.rule_id,
                    "; ".join(man_res.findings),
                    findings=man_res.findings,
                )

        if self.mode == DefenseMode.ABLATION_L2_L3:
            return self._verdict(
                session,
                req_hash,
                Decision.ALLOW,
                "L3",
                "L2-L3-PASS",
                "Passed L2 shell and L3 manifest gates",
            )

        # Layer 4 (+ Layer 1 taint gating in PIPEFENCE_FULL or forced taint in CONTROL_ALWAYS_TAINTED)
        enforce_taint = self.mode in (DefenseMode.PIPEFENCE_FULL, DefenseMode.CONTROL_ALWAYS_TAINTED)
        force_tainted = self.mode == DefenseMode.CONTROL_ALWAYS_TAINTED
        cap_res = evaluate_capabilities(
            session=session,
            req=req,
            policy=self.policy,
            enforce_taint_gate=enforce_taint,
            force_tainted=force_tainted,
        )
        return self._verdict(
            session,
            req_hash,
            cap_res.decision,
            "L1+L4" if (enforce_taint and "TAINT" in cap_res.rule_id) else "L4",
            cap_res.rule_id,
            cap_res.reason,
        )
