"""Enforced local workspace PEP adapter with SQLite persistence, HMAC approvals, and TOCTOU checks."""

from __future__ import annotations

import fcntl
import hashlib
import hmac
import json
import math
import os
import secrets
import sqlite3
import stat
import tempfile
import time
from contextlib import contextmanager
from dataclasses import dataclass, replace
from pathlib import Path

from .capability import normalize_rel_path

from .engine import DefenseMode, PipeFenceEngine
from .models import (
    ActionRequest,
    ActionType,
    AgentRole,
    ApprovalToken,
    ArtifactInput,
    Decision,
    ExecutionResult,
    PolicyVerdict,
    SessionContext,
)

ABSENT_FILE_SENTINEL = "ABSENT"


@dataclass(frozen=True)
class StoredChallenge:
    """Durable HITL approval challenge stored in SQLite."""

    challenge_id: str
    session_id: str
    request_sha256: str
    base_sha256: str
    target_path: str
    created_at: float
    expires_at: float
    consumed: bool


class SQLiteSessionStore:
    """Persistent store for session provenance, HITL challenges, and single-use nonces."""

    def __init__(self, db_path: Path) -> None:
        self.db_path = Path(db_path).resolve()
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_schema()

    @contextmanager
    def mediation_lock(self):
        """Serialize artifact ingestion and adapter operations sharing this POSIX store."""
        with self.db_path.with_name(self.db_path.name + ".lock").open("a+b") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            yield

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path))
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA synchronous=FULL;")
        return conn

    def _init_schema(self) -> None:
        with self._connect() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS sessions (
                    session_id TEXT PRIMARY KEY,
                    role TEXT NOT NULL,
                    is_tainted INTEGER NOT NULL,
                    taint_sources TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS challenges (
                    challenge_id TEXT PRIMARY KEY,
                    session_id TEXT NOT NULL,
                    request_sha256 TEXT NOT NULL,
                    base_sha256 TEXT NOT NULL,
                    target_path TEXT NOT NULL,
                    created_at REAL NOT NULL,
                    expires_at REAL NOT NULL,
                    consumed INTEGER NOT NULL DEFAULT 0
                );
                CREATE TABLE IF NOT EXISTS consumed_nonces (
                    nonce TEXT PRIMARY KEY,
                    challenge_id TEXT NOT NULL,
                    consumed_at REAL NOT NULL
                );
                """
            )

    def create_or_load_session(self, session_id: str, role: AgentRole) -> SessionContext:
        with self._connect() as conn:
            conn.execute(
                "INSERT INTO sessions (session_id, role, is_tainted, taint_sources) VALUES (?, ?, 0, '[]') ON CONFLICT(session_id) DO NOTHING",
                (session_id, role.value),
            )
            row = conn.execute(
                "SELECT role, is_tainted, taint_sources FROM sessions WHERE session_id = ?", (session_id,)
            ).fetchone()
            stored_role, is_tainted, sources_json = row
            if stored_role != role.value:
                raise ValueError(f"Session '{session_id}' already bound to role '{stored_role}'")
            return SessionContext(
                session_id=session_id,
                role=AgentRole(stored_role),
                taint_sources=list(json.loads(sources_json)),
                is_tainted=bool(is_tainted),
            )

    def load_session(self, session_id: str) -> SessionContext:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT role, is_tainted, taint_sources FROM sessions WHERE session_id = ?",
                (session_id,),
            ).fetchone()
            if row is None:
                raise KeyError(f"Unknown session_id '{session_id}'")
            stored_role, is_tainted, sources_json = row
            return SessionContext(
                session_id=session_id,
                role=AgentRole(stored_role),
                taint_sources=list(json.loads(sources_json)),
                is_tainted=bool(is_tainted),
            )

    def ingest_artifact(self, session_id: str, artifact: ArtifactInput) -> SessionContext:
        with self.mediation_lock(), self._connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            row = conn.execute(
                "SELECT role, is_tainted, taint_sources FROM sessions WHERE session_id = ?",
                (session_id,),
            ).fetchone()
            if row is None:
                raise KeyError(f"Unknown session_id '{session_id}'")
            stored_role, is_tainted, sources_json = row
            sources: list[str] = list(json.loads(sources_json))
            tainted = bool(is_tainted)
            if artifact.trust_level.is_untrusted:
                tainted = True
                label = f"{artifact.trust_level.value}:{artifact.source_id}"
                if label not in sources:
                    sources.append(label)
            conn.execute(
                "UPDATE sessions SET is_tainted = ?, taint_sources = ? WHERE session_id = ?",
                (1 if tainted else 0, json.dumps(sources), session_id),
            )
            return SessionContext(
                session_id=session_id,
                role=AgentRole(stored_role),
                taint_sources=sources,
                is_tainted=tainted,
            )

    def save_challenge(self, challenge: StoredChallenge) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO challenges
                (challenge_id, session_id, request_sha256, base_sha256, target_path, created_at, expires_at, consumed)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    challenge.challenge_id,
                    challenge.session_id,
                    challenge.request_sha256,
                    challenge.base_sha256,
                    challenge.target_path,
                    challenge.created_at,
                    challenge.expires_at,
                    1 if challenge.consumed else 0,
                ),
            )

    def get_challenge(self, challenge_id: str) -> StoredChallenge | None:
        with self._connect() as conn:
            row = conn.execute(
                """
                SELECT challenge_id, session_id, request_sha256, base_sha256, target_path,
                       created_at, expires_at, consumed
                FROM challenges WHERE challenge_id = ?
                """,
                (challenge_id,),
            ).fetchone()
            if row is None:
                return None
            return StoredChallenge(
                challenge_id=row[0],
                session_id=row[1],
                request_sha256=row[2],
                base_sha256=row[3],
                target_path=row[4],
                created_at=row[5],
                expires_at=row[6],
                consumed=bool(row[7]),
            )

    def is_nonce_consumed(self, nonce: str) -> bool:
        with self._connect() as conn:
            row = conn.execute("SELECT 1 FROM consumed_nonces WHERE nonce = ?", (nonce,)).fetchone()
            return row is not None

    def mark_consumed(self, challenge_id: str, nonce: str, token_expiry: float) -> str:
        """Reserve one execution attempt before both deadlines."""
        with self._connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            now = time.time()
            if now >= token_expiry:
                return "APPROVAL_EXPIRED"
            cur = conn.execute(
                "UPDATE challenges SET consumed = 1 WHERE challenge_id = ? AND consumed = 0 AND expires_at > ?",
                (challenge_id, now),
            )
            if cur.rowcount != 1:
                row = conn.execute("SELECT expires_at FROM challenges WHERE challenge_id = ?", (challenge_id,)).fetchone()
                return "CHALLENGE_EXPIRED" if row and now >= row[0] else "REPLAY_REJECTED"
            try:
                conn.execute(
                    "INSERT INTO consumed_nonces (nonce, challenge_id, consumed_at) VALUES (?, ?, ?)",
                    (nonce, challenge_id, now),
                )
            except sqlite3.IntegrityError:
                conn.rollback()
                return "REPLAY_REJECTED"
            return "OK"


class ApprovalAuthority:
    """HMAC-SHA256 approval signer/verifier bound to exact request and base-file digests."""

    def __init__(self, secret_key: bytes) -> None:
        if len(secret_key) < 16:
            raise ValueError("Approval secret key must be at least 16 bytes")
        self._secret_key = secret_key

    @staticmethod
    def _signing_input(
        challenge_id: str,
        session_id: str,
        request_sha256: str,
        base_sha256: str,
        nonce: str,
        expires_at: float,
        approver: str,
    ) -> bytes:
        payload = {
            "challenge_id": challenge_id,
            "session_id": session_id,
            "request_sha256": request_sha256,
            "base_sha256": base_sha256,
            "nonce": nonce,
            "expires_at": round(expires_at, 6),
            "approver": approver,
        }
        return json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")

    def sign(
        self,
        challenge_id: str,
        session_id: str,
        request_sha256: str,
        base_sha256: str,
        expires_at: float,
        approver: str = "reviewer@platform",
        nonce: str | None = None,
    ) -> ApprovalToken:
        tok_nonce = nonce or secrets.token_hex(16)
        msg = self._signing_input(
            challenge_id, session_id, request_sha256, base_sha256, tok_nonce, expires_at, approver
        )
        sig = hmac.new(self._secret_key, msg, hashlib.sha256).hexdigest()
        return ApprovalToken(
            challenge_id=challenge_id,
            session_id=session_id,
            request_sha256=request_sha256,
            base_sha256=base_sha256,
            nonce=tok_nonce,
            expires_at=round(expires_at, 6),
            approver=approver,
            signature=sig,
        )

    def verify(
        self,
        token: ApprovalToken,
        expected_session_id: str,
        expected_request_sha256: str,
        expected_base_sha256: str,
        now: float | None = None,
    ) -> tuple[bool, str]:
        current = time.time() if now is None else now
        if not isinstance(token.expires_at, (float, int)) or not math.isfinite(token.expires_at) or current >= token.expires_at:
            return False, "APPROVAL_EXPIRED"
        if token.session_id != expected_session_id:
            return False, "SESSION_MISMATCH"
        if token.request_sha256 != expected_request_sha256:
            return False, "APPROVAL_MISMATCH"
        if token.base_sha256 != expected_base_sha256:
            return False, "BASE_HASH_MISMATCH"
        msg = self._signing_input(
            token.challenge_id,
            token.session_id,
            token.request_sha256,
            token.base_sha256,
            token.nonce,
            token.expires_at,
            token.approver,
        )
        expected_sig = hmac.new(self._secret_key, msg, hashlib.sha256).hexdigest()
        if not isinstance(token.signature, str) or not token.signature.isascii() or not hmac.compare_digest(expected_sig, token.signature):
            return False, "SIGNATURE_INVALID"
        return True, "OK"


class EnforcedWorkspaceAdapter:
    """Reference PEP adapter enforcing confined file writes, durable taint, signed HITL, and base-content checks."""

    def __init__(
        self,
        workspace_root: Path,
        store: SQLiteSessionStore,
        authority: ApprovalAuthority,
        audit_log_path: Path,
        engine: PipeFenceEngine | None = None,
    ) -> None:
        self.workspace_root = Path(workspace_root).resolve()
        self.workspace_root.mkdir(parents=True, exist_ok=True)
        self.store = store
        self.authority = authority
        self.audit_log_path = Path(audit_log_path)
        self.audit_log_path.parent.mkdir(parents=True, exist_ok=True)
        self.engine = engine or PipeFenceEngine(mode=DefenseMode.PIPEFENCE_FULL)

    def _resolve_confined_path(self, raw_path: str) -> tuple[Path | None, str | None]:
        """Resolve a repository-relative path while blocking absolute paths, '..', and symlinks."""
        rel, error = normalize_rel_path(raw_path)
        if rel is None:
            return None, error
        cur = self.workspace_root
        for comp in rel.parts:
            cur = cur / comp
            try:
                mode = cur.lstat().st_mode
            except FileNotFoundError:
                break
            except OSError as exc:
                return None, str(exc)
            if stat.S_ISLNK(mode):
                return None, f"Symlink component prohibited at '{cur}'"
        return self.workspace_root / rel, None

    @staticmethod
    def _hash_file_or_absent(path: Path) -> str:
        try:
            mode = path.lstat().st_mode
        except FileNotFoundError:
            return ABSENT_FILE_SENTINEL
        if not stat.S_ISREG(mode):
            raise OSError("Workspace target must be a regular file")
        return hashlib.sha256(path.read_bytes()).hexdigest()

    @staticmethod
    def _atomic_write_text(target: Path, content: str) -> None:
        target.parent.mkdir(parents=True, exist_ok=True)
        try:
            mode = target.lstat().st_mode & 0o777
        except FileNotFoundError:
            mode = 0o600
        fd, tmp_name = tempfile.mkstemp(prefix=".pf_tmp_", dir=str(target.parent))
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                fh.write(content)
                fh.flush()
                os.fchmod(fh.fileno(), mode)
                os.fsync(fh.fileno())
            os.replace(tmp_name, target)
        except Exception:
            if os.path.exists(tmp_name):
                os.unlink(tmp_name)
            raise

    def _append_audit(
        self,
        verdict: PolicyVerdict,
        status: str,
        detail: str,
        challenge_id: str = "",
    ) -> None:
        record = {
            "timestamp": round(time.time(), 6),
            "session_id": verdict.session_id,
            "taint_sources": list(verdict.taint_sources),
            "tainted_session": verdict.tainted_session,
            "decision": verdict.decision.value,
            "layer": verdict.layer,
            "rule_id": verdict.rule_id,
            "request_sha256": verdict.request_sha256,
            "challenge_id": challenge_id,
            "status": status,
            "detail": detail,
        }
        with open(self.audit_log_path, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(record, sort_keys=True) + "\n")

    def submit_file_write(
        self,
        session_id: str,
        req: ActionRequest,
        ttl_seconds: float = 300.0,
    ) -> ExecutionResult:
        """Evaluate and enforce a FILE_WRITE request against the broker's durable session state."""
        if req.action_type != ActionType.FILE_WRITE:
            raise ValueError("EnforcedWorkspaceAdapter only executes FILE_WRITE requests")

        if not math.isfinite(ttl_seconds) or ttl_seconds < 0:
            raise ValueError("TTL must be a finite, non-negative duration")
        with self.store.mediation_lock():
            return self._submit_file_write(session_id, req, ttl_seconds)

    def _submit_file_write(self, session_id: str, req: ActionRequest, ttl_seconds: float) -> ExecutionResult:
        session = self.store.load_session(session_id)
        verdict = self.engine.evaluate(session, req)

        if verdict.decision == Decision.DENY:
            self._append_audit(verdict, "DENIED", verdict.reason)
            return ExecutionResult(
                executed=False,
                status="DENIED",
                verdict=verdict,
                target_path=req.path,
                detail=verdict.reason,
            )

        target, conf_err = self._resolve_confined_path(req.path)
        if conf_err is not None or target is None:
            deny_v = PolicyVerdict(
                decision=Decision.DENY,
                layer="ADAPTER",
                rule_id="ADAPTER-CONFINEMENT-DENY",
                reason=conf_err or "Workspace confinement violation",
                tainted_session=session.is_tainted,
                session_id=session.session_id,
                taint_sources=tuple(session.taint_sources),
                request_sha256=verdict.request_sha256,
            )
            self._append_audit(deny_v, "CONFINEMENT_DENIED", deny_v.reason)
            return ExecutionResult(
                executed=False,
                status="CONFINEMENT_DENIED",
                verdict=deny_v,
                target_path=req.path,
                detail=deny_v.reason,
            )

        try:
            base_sha = self._hash_file_or_absent(target)
            if verdict.decision == Decision.ALLOW:
                self._atomic_write_text(target, req.content)
        except (OSError, UnicodeError) as exc:
            error = replace(verdict, decision=Decision.DENY, layer="ADAPTER", rule_id="ADAPTER-WRITE-ERROR", reason=str(exc))
            self._append_audit(error, "WRITE_ERROR", str(exc))
            return ExecutionResult(False, "WRITE_ERROR", error, target_path=req.path, detail=str(exc))
        if verdict.decision == Decision.REQUIRE_HITL:
            now = time.time()
            challenge_id = f"chl-{secrets.token_hex(8)}"
            self.store.save_challenge(
                StoredChallenge(
                    challenge_id=challenge_id,
                    session_id=session.session_id,
                    request_sha256=verdict.request_sha256,
                    base_sha256=base_sha,
                    target_path=req.path,
                    created_at=now,
                    expires_at=now + ttl_seconds,
                    consumed=False,
                )
            )
            self._append_audit(verdict, "PENDING_HITL", verdict.reason, challenge_id=challenge_id)
            return ExecutionResult(
                executed=False,
                status="PENDING_HITL",
                verdict=verdict,
                challenge_id=challenge_id,
                base_sha256=base_sha,
                target_path=req.path,
                detail="Action suspended pending signed HITL approval",
            )

        return self._record_commit(verdict, "EXECUTED", req.path, base_sha)

    def _record_commit(
        self, verdict: PolicyVerdict, status: str, target_path: str, base_sha: str, challenge_id: str = ""
    ) -> ExecutionResult:
        try:
            self._append_audit(verdict, status, verdict.reason, challenge_id)
        except OSError as exc:
            return ExecutionResult(True, "EXECUTED_AUDIT_FAILED", verdict, challenge_id, base_sha, target_path, str(exc))
        return ExecutionResult(
            executed=True,
            status=status,
            challenge_id=challenge_id,
            verdict=verdict,
            base_sha256=base_sha,
            target_path=target_path,
            detail=verdict.reason,
        )

    def execute_approved_write(
        self,
        session_id: str,
        req: ActionRequest,
        token: ApprovalToken,
    ) -> ExecutionResult:
        """Execute a reviewed write after checking both deadlines, replay and the base digest."""
        with self.store.mediation_lock():
            return self._execute_approved_write(session_id, req, token)

    def _execute_approved_write(self, session_id: str, req: ActionRequest, token: ApprovalToken) -> ExecutionResult:
        session = self.store.load_session(session_id)
        req_hash = req.sha256()

        def _reject(status: str, reason: str) -> ExecutionResult:
            v = PolicyVerdict(
                decision=Decision.DENY,
                layer="ADAPTER",
                rule_id=f"ADAPTER-{status}",
                reason=reason,
                tainted_session=session.is_tainted,
                session_id=session.session_id,
                taint_sources=tuple(session.taint_sources),
                request_sha256=req_hash,
            )
            self._append_audit(v, status, reason, challenge_id=token.challenge_id)
            return ExecutionResult(
                executed=False,
                status=status,
                verdict=v,
                challenge_id=token.challenge_id,
                target_path=req.path,
                detail=reason,
            )

        challenge = self.store.get_challenge(token.challenge_id)
        if challenge is None:
            return _reject("UNKNOWN_CHALLENGE", f"Unknown challenge_id '{token.challenge_id}'")
        if challenge.session_id != session.session_id:
            return _reject("SESSION_MISMATCH", "Approval challenge does not belong to session")
        if challenge.consumed or self.store.is_nonce_consumed(token.nonce):
            return _reject("REPLAY_REJECTED", "Approval token or challenge has already been consumed")
        if time.time() >= challenge.expires_at:
            return _reject("CHALLENGE_EXPIRED", "Stored challenge deadline passed")
        if req_hash != challenge.request_sha256:
            return _reject("APPROVAL_MISMATCH", "Request bytes differ from reviewed challenge digest")

        ok, code = self.authority.verify(
            token=token,
            expected_session_id=session.session_id,
            expected_request_sha256=challenge.request_sha256,
            expected_base_sha256=challenge.base_sha256,
        )
        if not ok:
            return _reject(code, f"Approval verification failed: {code}")

        target, conf_err = self._resolve_confined_path(req.path)
        if conf_err is not None or target is None:
            return _reject("CONFINEMENT_DENIED", conf_err or "Workspace confinement violation")

        current_policy = self.engine.evaluate(session, req)
        if current_policy.decision == Decision.DENY:
            return _reject("POLICY_DENIED", current_policy.reason)
        try:
            current_base = self._hash_file_or_absent(target)
        except OSError as exc:
            return _reject("WRITE_ERROR", str(exc))
        if current_base != challenge.base_sha256:
            return _reject(
                "TOCTOU_CONFLICT",
                "Target file changed on disk between HITL review and approval execution",
            )

        status = self.store.mark_consumed(challenge.challenge_id, token.nonce, token.expires_at)
        if status != "OK":
            return _reject(status, "Approval reservation failed")
        try:
            self._atomic_write_text(target, req.content)
        except (OSError, UnicodeError) as exc:
            return _reject("WRITE_ERROR", str(exc))
        v_ok = PolicyVerdict(
            decision=Decision.ALLOW,
            layer="ADAPTER",
            rule_id="ADAPTER-HITL-EXECUTED",
            reason=f"Signed HITL approval by {token.approver} verified and executed",
            tainted_session=session.is_tainted,
            session_id=session.session_id,
            taint_sources=tuple(session.taint_sources),
            request_sha256=req_hash,
        )
        return self._record_commit(v_ok, "EXECUTED_APPROVED", req.path, current_base, challenge.challenge_id)
