"""ORM models for Phase 3 prioritisation tables.

One table:
  finding_priority  — Latest priority score for each finding (current state).

``finding_priority`` stores the most recent scoring result per finding.
Historical scoring decisions are in ``audit_log`` (append-only).
The dashboard reads ``finding_priority`` to render the priority queue.
"""
from __future__ import annotations

from datetime import datetime
from typing import Optional

from sqlalchemy import Boolean, DateTime, Index, Numeric, String, Text, func
from sqlalchemy.dialects.postgresql import ARRAY
from sqlalchemy.orm import Mapped, mapped_column

from vulnaware.db.base import Base


class FindingPriority(Base):
    """Latest priority score and enrichment flags for a finding.

    One row per finding (identity_fp).  Upserted on each scoring run.
    The ``scored_at`` timestamp lets the dashboard show staleness and lets
    the scheduler decide whether a rescore is needed.

    ``scope_eligible`` is True when all scope criteria pass (severity, CVSS
    floor, critical-host check if required).  Only eligible findings are
    scored; ineligible findings are still written here with ``priority_score=0``
    and ``scope_eligible=False`` so the dashboard can show why they were skipped.

    ``stale_feeds`` lists the feed names that were stale during this scoring
    run, so the operator knows which enrichments may be incomplete.  Bonuses
    from stale feeds are set to zero (conservative HOLD behaviour).

    ``identity_fp`` carries no foreign key — see the note on
    :class:`~vulnaware.db.models.findings.FindingState`, which has the same
    arrangement for the same reason.
    """

    __tablename__ = "finding_priority"

    identity_fp: Mapped[str] = mapped_column(String(64), primary_key=True)

    # Scope
    scope_eligible: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    scope_reason: Mapped[Optional[str]] = mapped_column(String(255))  # why ineligible

    # CVSS selection (score-first rule)
    cvss_score: Mapped[Optional[float]] = mapped_column(Numeric(4, 1))
    cvss_version: Mapped[Optional[str]] = mapped_column(String(10))   # "3.1"|"3.0"|"2.0"
    cvss_source: Mapped[Optional[str]] = mapped_column(String(20))    # "scanner"|"nvd"

    # Enrichment flags (False when feed is stale)
    # is_kev is derived: bool(kev_sources).  It is kept as its own column
    # because it is the scoring input — kev_sources exists so the dashboard can
    # tell CISA's catalogue apart from VulnCheck's broader list.
    is_kev: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    is_trending: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    known_ransomware: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    has_exploit: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)

    # Final score
    priority_score: Mapped[float] = mapped_column(Numeric(5, 2), nullable=False, default=0)

    # Which KEV feeds listed this CVE: "cisa_kev" and/or "vulncheck_kev".
    # Stale sources are excluded, same rule as the bonuses they drive.
    kev_sources: Mapped[Optional[list]] = mapped_column(ARRAY(Text))

    # Feed staleness at scoring time
    stale_feeds: Mapped[Optional[list]] = mapped_column(ARRAY(Text))

    scored_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )

    __table_args__ = (
        Index("ix_finding_priority_scope_eligible", "scope_eligible"),
        Index("ix_finding_priority_priority_score", "priority_score"),
        Index("ix_finding_priority_scored_at", "scored_at"),
    )

    def __repr__(self) -> str:
        return (
            f"<FindingPriority fp={self.identity_fp[:8]}... "
            f"score={self.priority_score} eligible={self.scope_eligible}>"
        )
