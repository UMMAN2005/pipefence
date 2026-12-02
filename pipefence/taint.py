"""Layer 1: Provenance and session taint tracking."""

from __future__ import annotations

from .models import AgentRole, ArtifactInput, SessionContext


class TaintTracker:
    """Tracks untrusted artifact ingress and propagates session taint."""

    def new_session(
        self,
        session_id: str,
        role: AgentRole,
        artifacts: list[ArtifactInput] | None = None,
    ) -> SessionContext:
        ctx = SessionContext(session_id=session_id, role=role)
        if artifacts:
            for art in artifacts:
                self.ingest(ctx, art)
        return ctx

    def ingest(self, ctx: SessionContext, artifact: ArtifactInput) -> None:
        """Record an artifact and taint the session if its provenance is untrusted."""
        ctx.ingested_artifacts.append(artifact)
        if artifact.trust_level.is_untrusted:
            ctx.is_tainted = True
            label = f"{artifact.trust_level.value}:{artifact.source_id}"
            if label not in ctx.taint_sources:
                ctx.taint_sources.append(label)
