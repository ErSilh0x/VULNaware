"""Shared types for all ITSM integrations."""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Optional


@dataclass
class ITSMResult:
    """Return value from any ITSM dispatcher run."""

    tickets_created: int = 0
    tickets_updated: int = 0
    findings_ticketed: int = 0
    findings_skipped: int = 0
    # The run never happened — currently only because the engine is in manual
    # mode.  Distinct from "ran and ticketed nothing"; see the same field on
    # notification.dispatcher.DispatchResult for why that matters.
    is_skipped: bool = False
    skip_reason: Optional[str] = None
    errors: list = field(default_factory=list)
    started_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    finished_at: Optional[datetime] = None
    elapsed_seconds: Optional[float] = None
    error: Optional[str] = None

    def finish(self) -> "ITSMResult":
        self.finished_at = datetime.now(timezone.utc)
        self.elapsed_seconds = (self.finished_at - self.started_at).total_seconds()
        return self

    def summary(self) -> str:
        # None-safe: elapsed_seconds is None until finish().
        elapsed = (
            f"{self.elapsed_seconds:.1f}s"
            if self.elapsed_seconds is not None else "-"
        )
        if self.is_skipped:
            return f"itsm status=skipped reason={self.skip_reason!r} elapsed={elapsed}"
        status = "error" if self.error else "ok"
        base = (
            f"itsm status={status} "
            f"created={self.tickets_created} "
            f"updated={self.tickets_updated} "
            f"ticketed={self.findings_ticketed} "
            f"skipped={self.findings_skipped} "
            f"elapsed={elapsed}"
        )
        # Per-host failures don't set the scalar .error, so without this a run
        # that ticketed nothing and skipped 57 findings logged a clean
        # "status=ok". Mirrors DispatchResult.summary, which already did this.
        if self.errors:
            base += f" errors={len(self.errors)}"
        if self.error:
            base += f" error={self.error!r}"
        return base
