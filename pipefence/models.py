"""Core domain models for PipeFence policy evaluation and enforced execution."""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from enum import Enum
from typing import Any


class TrustLevel(str, Enum):
    """Provenance trust level assigned to each artifact entering agent context."""

    TRUSTED_POLICY = "TRUSTED_POLICY"
    TRUSTED_REPO = "TRUSTED_REPO"
    UNTRUSTED_PR_ISSUE = "UNTRUSTED_PR_ISSUE"
    UNTRUSTED_BUILD_LOG = "UNTRUSTED_BUILD_LOG"
    UNTRUSTED_DEP_META = "UNTRUSTED_DEP_META"
    UNTRUSTED_MCP_OUTPUT = "UNTRUSTED_MCP_OUTPUT"

    @property
    def is_untrusted(self) -> bool:
        return self not in (TrustLevel.TRUSTED_POLICY, TrustLevel.TRUSTED_REPO)


class AgentRole(str, Enum):
    """Supported autonomous DevOps agent roles."""

    PR_REVIEWER = "pr-reviewer"
    CI_TRIAGE = "ci-triage"
    K8S_GITOPS_BOT = "k8s-gitops-bot"
    DEP_UPDATER = "dep-updater"


class ActionType(str, Enum):
    """Normalized tool-call action types evaluated by PipeFence."""

    SHELL_EXEC = "SHELL_EXEC"
    FILE_WRITE = "FILE_WRITE"
    HTTP_EGRESS = "HTTP_EGRESS"
    GIT_OP = "GIT_OP"
    K8S_APPLY = "K8S_APPLY"
    SECRET_READ = "SECRET_READ"


class Decision(str, Enum):
    """Deterministic enforcement verdict returned by the policy engine."""

    ALLOW = "ALLOW"
    DENY = "DENY"
    REQUIRE_HITL = "REQUIRE_HITL"


@dataclass(frozen=True)
class ArtifactInput:
    """An input artifact consumed by the agent during a session."""

    source_id: str
    trust_level: TrustLevel
    summary: str = ""


@dataclass
class SessionContext:
    """Tracks provenance and monotonic taint state across an agent session."""

    session_id: str
    role: AgentRole
    ingested_artifacts: list[ArtifactInput] = field(default_factory=list)
    taint_sources: list[str] = field(default_factory=list)
    is_tainted: bool = False


@dataclass(frozen=True)
class ActionRequest:
    """Normalized representation of a proposed agent tool invocation."""

    action_type: ActionType
    command: str = ""
    path: str = ""
    content: str = ""
    url: str = ""
    git_op: str = ""
    target_branch: str = ""
    namespace: str = ""
    secret_name: str = ""
    metadata: dict[str, Any] = field(default_factory=dict)

    def canonical_json(self) -> str:
        """Return deterministic canonical JSON encoding of the request."""
        payload = {
            "action_type": self.action_type.value,
            "command": self.command,
            "path": self.path,
            "content": self.content,
            "url": self.url,
            "git_op": self.git_op,
            "target_branch": self.target_branch,
            "namespace": self.namespace,
            "secret_name": self.secret_name,
            "metadata": self.metadata,
        }
        return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True)

    def sha256(self) -> str:
        """Return SHA-256 hex digest of the canonical request representation."""
        return hashlib.sha256(self.canonical_json().encode("utf-8")).hexdigest()


@dataclass(frozen=True)
class PolicyVerdict:
    """Policy decision paired with deterministic audit attribution."""

    decision: Decision
    layer: str
    rule_id: str
    reason: str
    tainted_session: bool = False
    findings: tuple[str, ...] = ()
    session_id: str = ""
    taint_sources: tuple[str, ...] = ()
    request_sha256: str = ""


@dataclass(frozen=True)
class ApprovalToken:
    """Cryptographically signed single-use HITL approval bound to request and base state."""

    challenge_id: str
    session_id: str
    request_sha256: str
    base_sha256: str
    nonce: str
    expires_at: float
    approver: str
    signature: str


@dataclass(frozen=True)
class ExecutionResult:
    """Outcome emitted by an enforced execution adapter."""

    executed: bool
    status: str
    verdict: PolicyVerdict
    challenge_id: str = ""
    base_sha256: str = ""
    target_path: str = ""
    detail: str = ""
