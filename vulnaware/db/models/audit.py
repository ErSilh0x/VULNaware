"""Append-only audit log and prioritisation trace.

Table:
  audit_log — immutable record of every system action that touches a finding:
              import, update, prioritisation score, notification sent,
              ticket created, manual acknowledgement, etc.

The ``detail`` JSONB column carries the explainability trace for prioritisation
decisions (chosen CVSS score + version/source, layer matrix outcome, scope
filter result) as required by PROJECT_PLAN.md section 5.
"""
from __future__ import annotations

from datetime import datetime
from typing import Optional

from sqlalchemy import DateTime, Index, Numeric, String, Text, func
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column

from vulnaware.db.base import Base


class AuditLog(Base):
    """Append-only event log for findings and system actions.

    Never UPDATE or DELETE rows in this table — it is the audit trail.
    New events are INSERTed; old ones are retained.

    Common ``action`` values:
        imported            — finding created on import.
        updated             — content hash changed; finding record updated.
        skipped_gate        — import gate rejected (no vuln_id / no asset id).
        skipped_severity    — severity outside prioritisation.eligible_severities.
                              ONE aggregate row per imported file, not per row:
                              the filtered rows are the majority of a typical
                              export and this table is never purged.
        skipped_cve_less    — no CVE and no BDU id → dropped.
        deleted_stale       — no longer reported by its source, and never
                              notified or ticketed → removed.
        dismissed           — deleted from the dashboard by an operator; the
                              suppression record is in dismissed_findings.
        dismissal_released  — a dismissed finding changed, so it was
                              un-suppressed and re-imported.
        prioritised         — finding entered the prioritisation queue.
        out_of_scope        — scored but scope-ineligible (severity not in
                              prioritisation.eligible_severities, or no CVSS
                              from any source).  There is no CVSS floor.
        held_stale_feed     — held because a dependent feed is stale.
        notified_telegram   — Telegram card sent.
        notified_email      — email sent.
        ticket_created      — ITSM ticket created.
        ticket_updated      — existing host ticket refreshed.
        acknowledged        — analyst acknowledged the finding.

    ``actor`` is "system" for automated pipeline events and the username for
    user-initiated actions.  A manual send or push from the dashboard writes
    the *same* action as its scheduled counterpart — only the actor differs,
    so one event never appears twice under two names.
    """

    __tablename__ = "audit_log"

    id: Mapped[int] = mapped_column(primary_key=True, autoincrement=True)
    identity_fp: Mapped[Optional[str]] = mapped_column(String(64))  # nullable for system events
    actor: Mapped[str] = mapped_column(String(100), nullable=False, default="system")
    action: Mapped[str] = mapped_column(String(60), nullable=False)

    # Prioritisation trace fields (populated for 'prioritised' / 'held_stale_feed').
    score: Mapped[Optional[float]] = mapped_column(Numeric(4, 1))
    chosen_cvss: Mapped[Optional[float]] = mapped_column(Numeric(4, 1))
    chosen_cvss_version: Mapped[Optional[str]] = mapped_column(String(10))  # "cvss3" | "cvss2"
    chosen_cvss_source: Mapped[Optional[str]] = mapped_column(String(50))   # feed name or "scanner"

    # Free-form detail / explainability trace.
    detail: Mapped[Optional[dict]] = mapped_column(JSONB)
    message: Mapped[Optional[str]] = mapped_column(Text)

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )

    __table_args__ = (
        Index("ix_audit_log_identity_fp", "identity_fp"),
        Index("ix_audit_log_action", "action"),
        Index("ix_audit_log_actor", "actor"),
        Index("ix_audit_log_created_at", "created_at"),
    )

    def __repr__(self) -> str:
        fp_short = self.identity_fp[:12] if self.identity_fp else "—"
        return f"<AuditLog id={self.id} action={self.action!r} fp={fp_short}…>"
