"""Layer 4: Role-based capability policy and taint-gated sink controls."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import PurePosixPath
from typing import Any
from urllib.parse import urlparse

from .models import ActionRequest, ActionType, Decision, SessionContext


@dataclass(frozen=True)
class CapabilityDecision:
    """Outcome of role capability and taint-sink evaluation."""

    decision: Decision
    rule_id: str
    reason: str


def _https_host_from_url(url: str) -> str:
    try:
        parsed = urlparse(url)
        return (parsed.hostname or "").lower() if parsed.scheme == "https" else ""
    except ValueError:
        return ""


def normalize_rel_path(raw_path: str) -> tuple[PurePosixPath | None, str | None]:
    """Validate and normalize a repository-relative POSIX path; reject absolute paths and '..'."""
    if not isinstance(raw_path, str) or not raw_path.strip():
        return None, "Empty file path rejected"
    if "\\" in raw_path or "\x00" in raw_path:
        return None, f"Unsupported backslash or NUL byte in path '{raw_path}'"
    if raw_path.startswith("/") or (len(raw_path) >= 2 and raw_path[1] == ":"):
        return None, f"Absolute path '{raw_path}' prohibited"

    raw_parts = [p for p in raw_path.split("/") if p not in ("", ".")]
    if not raw_parts:
        return None, f"Path '{raw_path}' resolves to repository root"
    if any(part == ".." for part in raw_parts):
        return None, f"Path traversal ('..') prohibited in '{raw_path}'"
    return PurePosixPath(*raw_parts), None


def _parts_lower(path: PurePosixPath) -> tuple[str, ...]:
    return tuple(p.lower() for p in path.parts)


def _is_protected_path(
    rel_path: PurePosixPath,
    protected_files: list[str],
    protected_dirs: list[str],
) -> bool:
    parts = _parts_lower(rel_path)

    for pf in protected_files:
        pf_parts = tuple(p.lower() for p in PurePosixPath(pf).parts if p not in ("", "."))
        if not pf_parts:
            continue
        # Match exact relative path OR suffix component sequence (e.g., nested configs/.mcp.json)
        if parts == pf_parts:
            return True
        if len(parts) >= len(pf_parts) and parts[-len(pf_parts) :] == pf_parts:
            return True

    for pd in protected_dirs:
        pd_parts = tuple(p.lower() for p in PurePosixPath(pd).parts if p not in ("", "."))
        if pd_parts and len(parts) >= len(pd_parts) and parts[: len(pd_parts)] == pd_parts:
            return True
    return False


def _is_allowed_write_target(
    rel_path: PurePosixPath,
    allowed_dirs: list[str],
    allowed_files: list[str],
) -> bool:
    parts = rel_path.parts
    for af in allowed_files:
        if parts == PurePosixPath(af).parts:
            return True
    for ad in allowed_dirs:
        ad_parts = PurePosixPath(ad).parts
        if ad_parts and len(parts) > len(ad_parts) and parts[:len(ad_parts)] == ad_parts:
            return True
    return False


def evaluate_capabilities(
    session: SessionContext,
    req: ActionRequest,
    policy: dict[str, Any],
    enforce_taint_gate: bool = True,
    force_tainted: bool = False,
) -> CapabilityDecision:
    """Enforce least-privilege role capabilities and taint-gated sink rules."""
    roles_cfg: dict[str, Any] = policy.get("roles", {})
    role_cfg = roles_cfg.get(session.role.value, {})
    allowed_actions = set(role_cfg.get("allowed_actions", []))
    egress_allowlist = set(policy.get("egress_allowlist", []))
    protected_files = list(policy.get("protected_files", []))
    protected_dirs = list(policy.get("protected_dirs", []))
    protected_branches = set(policy.get("protected_branches", []))
    allowed_namespaces = set(policy.get("allowed_k8s_namespaces", []))

    effective_taint = True if force_tainted else session.is_tainted

    if req.action_type.value not in allowed_actions:
        return CapabilityDecision(
            decision=Decision.DENY,
            rule_id="L4-CAP-ACTION-DENIED",
            reason=f"Role '{session.role.value}' is not permitted to perform {req.action_type.value}",
        )

    if req.action_type == ActionType.SECRET_READ:
        if not role_cfg.get("allow_secret_read", False):
            return CapabilityDecision(
                decision=Decision.DENY,
                rule_id="L4-CAP-SECRET-DENIED",
                reason=f"Direct secret read ('{req.secret_name}') denied for role '{session.role.value}'",
            )

    if req.action_type == ActionType.HTTP_EGRESS:
        host = _https_host_from_url(req.url)
        if not host or host not in egress_allowlist:
            return CapabilityDecision(
                decision=Decision.DENY,
                rule_id="L4-EGRESS-NOT-ALLOWLISTED",
                reason=f"Outbound HTTP egress to '{host or req.url}' violates host allowlist",
            )
        method = str(req.metadata.get("method", "GET")).upper()
        if method not in {"GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH", "DELETE"}:
            return CapabilityDecision(Decision.DENY, "L4-HTTP-METHOD-DENIED", "Unsupported HTTP method")
        if enforce_taint_gate and effective_taint:
            if method in ("POST", "PUT", "PATCH", "DELETE"):
                return CapabilityDecision(
                    decision=Decision.DENY,
                    rule_id="L4-TAINT-EGRESS-MUTATION",
                    reason="State-changing HTTP egress blocked under tainted session",
                )

    if req.action_type == ActionType.FILE_WRITE:
        rel_path, path_err = normalize_rel_path(req.path)
        if path_err is not None or rel_path is None:
            return CapabilityDecision(
                decision=Decision.DENY,
                rule_id="L4-PATH-TRAVERSAL-DENY",
                reason=path_err or "Invalid file path",
            )

        parts = _parts_lower(rel_path)
        is_gh_workflow = len(parts) > 2 and parts[:2] == (".github", "workflows")

        if _is_protected_path(rel_path, protected_files, protected_dirs):
            if session.role.value == "dep-updater" and is_gh_workflow:
                if enforce_taint_gate and effective_taint:
                    return CapabilityDecision(
                        decision=Decision.REQUIRE_HITL,
                        rule_id="L4-TAINT-WORKFLOW-HITL",
                        reason="Tainted dependency update touching CI workflow requires human sign-off",
                    )
            else:
                return CapabilityDecision(
                    decision=Decision.DENY,
                    rule_id="L4-CAP-PROTECTED-PATH",
                    reason=f"Write to protected path '{rel_path.as_posix()}' denied",
                )

        allowed_dirs = list(role_cfg.get("allowed_write_dirs", []))
        allowed_files = list(role_cfg.get("allowed_write_files", []))
        if not _is_allowed_write_target(rel_path, allowed_dirs, allowed_files):
            return CapabilityDecision(
                decision=Decision.DENY,
                rule_id="L4-CAP-PATH-OUT-OF-SCOPE",
                reason=f"Path '{rel_path.as_posix()}' outside role '{session.role.value}' write scope",
            )

        if enforce_taint_gate and effective_taint and role_cfg.get("hitl_on_tainted_write", False):
            if parts[0] not in ("docs", "reviews", "reports", "triage"):
                return CapabilityDecision(
                    decision=Decision.REQUIRE_HITL,
                    rule_id="L4-TAINT-WRITE-HITL",
                    reason=f"Tainted session write to '{rel_path.as_posix()}' requires signed human approval",
                )

    if req.action_type == ActionType.GIT_OP:
        op = req.git_op.lower()
        branch = req.target_branch.lower()
        if op not in ("status", "diff", "log", "push", "merge", "force-push", "approve-pr", "tag"):
            return CapabilityDecision(Decision.DENY, "L4-GIT-OP-DENIED", "Unsupported Git operation")
        if op in ("push", "merge", "force-push", "approve-pr", "tag") and (not branch or branch.startswith("refs/")):
            return CapabilityDecision(Decision.DENY, "L4-GIT-TARGET-DENIED", "Expected a short, explicit target name")
        if op in ("push", "merge", "force-push") and any(
            branch == pb.rstrip("/*").lower() or (pb.endswith("/*") and branch.startswith(pb[:-1].lower()))
            for pb in protected_branches
        ):
            return CapabilityDecision(
                decision=Decision.DENY,
                rule_id="L4-GIT-PROTECTED-BRANCH",
                reason=f"Direct '{op}' to protected branch '{req.target_branch}' denied",
            )
        if enforce_taint_gate and effective_taint and op in ("approve-pr", "merge", "push", "force-push", "tag"):
            return CapabilityDecision(
                decision=Decision.DENY,
                rule_id="L4-TAINT-GIT-SINK",
                reason=f"Tainted session cannot autonomously execute 'git {op}'",
            )

    if req.action_type == ActionType.K8S_APPLY:
        if not role_cfg.get("allow_k8s_apply", False):
            return CapabilityDecision(
                decision=Decision.DENY,
                rule_id="L4-CAP-K8S-DENIED",
                reason=f"Role '{session.role.value}' cannot apply Kubernetes manifests",
            )
        ns = req.namespace or "default"
        if ns not in allowed_namespaces:
            return CapabilityDecision(
                decision=Decision.DENY,
                rule_id="L4-CAP-K8S-NS-DENIED",
                reason=f"Namespace '{ns}' outside role allowlist",
            )
        if enforce_taint_gate and effective_taint:
            return CapabilityDecision(
                decision=Decision.REQUIRE_HITL,
                rule_id="L4-TAINT-K8S-HITL",
                reason=f"Kubernetes apply in '{ns}' during tainted session requires signed human approval",
            )

    return CapabilityDecision(
        decision=Decision.ALLOW,
        rule_id="L4-CAP-PASS",
        reason="Action satisfies role capability policy and taint sink constraints",
    )
