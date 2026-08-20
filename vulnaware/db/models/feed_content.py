"""ORM models for feed content tables.

Three tables store the parsed data from each threat-intel feed.
They are queried by the Phase 3 prioritisation engine to enrich and
score findings.

Tables:
  kev_entries      — Known Exploited Vulnerabilities (CISA KEV + VulnCheck KEV).
  nvd_cve_cvss     — CVSS scores from VulnCheck NVD++ bulk dataset (NVD 2.0 format).
  fstec_bdu_entry  — FSTEC BDU (Russian government vulnerability database).

The trending signal is NOT a feed: it comes from the MaxPatrol VM CSV export's
``trend`` column and lives on ``findings.trend`` (see prioritisation/engine.py).

All tables use CVE as the primary key or a key lookup field so the
prioritisation engine can do O(1) lookups per finding.
"""
from __future__ import annotations

from datetime import date, datetime
from typing import Optional

from sqlalchemy import Boolean, Date, DateTime, Index, Numeric, String, Text, func
from sqlalchemy.dialects.postgresql import ARRAY
from sqlalchemy.orm import Mapped, mapped_column

from vulnaware.db.base import Base


class KevEntry(Base):
    """One (CVE, source) pair listed as a Known Exploited Vulnerability.

    Populated from CISA KEV and VulnCheck KEV.  Each source owns its own
    row (composite PK), so a stale source can be excluded from enrichment
    without hiding the same CVE from a fresh source, and neither feed can
    clobber the other's flags.  The prioritisation engine OR-merges
    ``known_ransomware`` / ``has_exploit`` across non-stale sources.
    ``has_exploit`` is set when VulnCheck XDB contains at least one public
    exploit entry.
    """

    __tablename__ = "kev_entries"

    cve: Mapped[str] = mapped_column(String(30), primary_key=True)
    source: Mapped[str] = mapped_column(String(30), primary_key=True)  # "cisa_kev" | "vulncheck_kev"
    vendor_project: Mapped[Optional[str]] = mapped_column(String(255))
    product: Mapped[Optional[str]] = mapped_column(String(255))
    vulnerability_name: Mapped[Optional[str]] = mapped_column(String(512))
    description: Mapped[Optional[str]] = mapped_column(Text)
    date_added: Mapped[Optional[date]] = mapped_column(Date)
    due_date: Mapped[Optional[date]] = mapped_column(Date)
    known_ransomware: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    has_exploit: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(),
        onupdate=func.now(), nullable=False
    )

    __table_args__ = (
        Index("ix_kev_entries_source", "source"),
        Index("ix_kev_entries_date_added", "date_added"),
    )

    def __repr__(self) -> str:
        return f"<KevEntry cve={self.cve!r} source={self.source!r}>"


class NvdCveCvss(Base):
    """CVSS scores and metadata from the VulnCheck NVD++ bulk dataset.

    One row per CVE.  The prioritisation engine uses this to fill in or
    reconcile CVSS when the scanner didn't provide one, or to cross-check
    the score-first CVSS selection rule.

    ``cvss3_score`` is populated from ``cvssMetricV31`` or ``cvssMetricV30``;
    ``cvss2_score`` from ``cvssMetricV2``.  Primary source is taken first
    (``type == "Primary"``), falling back to Secondary.
    """

    __tablename__ = "nvd_cve_cvss"

    cve: Mapped[str] = mapped_column(String(30), primary_key=True)
    cvss3_score: Mapped[Optional[float]] = mapped_column(Numeric(4, 1))
    cvss3_vector: Mapped[Optional[str]] = mapped_column(String(100))
    cvss3_version: Mapped[Optional[str]] = mapped_column(String(10))  # "3.0" | "3.1"
    cvss2_score: Mapped[Optional[float]] = mapped_column(Numeric(4, 1))
    cvss2_vector: Mapped[Optional[str]] = mapped_column(String(100))
    severity: Mapped[Optional[str]] = mapped_column(String(20))
    description_en: Mapped[Optional[str]] = mapped_column(Text)
    published: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True))
    last_modified: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True))
    vuln_status: Mapped[Optional[str]] = mapped_column(String(50))
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(),
        onupdate=func.now(), nullable=False
    )

    __table_args__ = (
        Index("ix_nvd_cve_cvss_severity", "severity"),
        Index("ix_nvd_cve_cvss_cvss3_score", "cvss3_score"),
    )

    def __repr__(self) -> str:
        return f"<NvdCveCvss cve={self.cve!r} cvss3={self.cvss3_score}>"


class FstecBduEntry(Base):
    """FSTEC BDU (Russian Federal Vulnerability Database) entry.

    BDU IDs have the form ``BDU:YYYY-NNNNN``.  Entries cross-reference zero,
    one or *many* CVEs — a single kernel advisory can list dozens — so the
    mapping is stored as the ``cve_ids`` text array rather than a scalar.
    ``None`` when the entry references no CVE at all.

    The prioritisation engine reads this table to merge the matching
    ``bdu_id``s into ``findings.bdu_ids`` for every finding whose CVE appears
    in an entry's ``cve_ids``.  BDU is an identifier, never a scoring signal —
    there is no BDU flag on ``finding_priority``.
    """

    __tablename__ = "fstec_bdu_entry"

    bdu_id: Mapped[str] = mapped_column(String(30), primary_key=True)
    cve_ids: Mapped[Optional[list[str]]] = mapped_column(ARRAY(Text))
    name: Mapped[Optional[str]] = mapped_column(String(512))
    description: Mapped[Optional[str]] = mapped_column(Text)
    severity: Mapped[Optional[str]] = mapped_column(String(20))
    cvss3_score: Mapped[Optional[float]] = mapped_column(Numeric(4, 1))
    cvss3_vector: Mapped[Optional[str]] = mapped_column(String(100))
    cvss2_score: Mapped[Optional[float]] = mapped_column(Numeric(4, 1))
    published: Mapped[Optional[date]] = mapped_column(Date)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(),
        onupdate=func.now(), nullable=False
    )

    __table_args__ = (
        # GIN: lookups are array containment/overlap, which btree cannot serve.
        Index("ix_fstec_bdu_entry_cve_ids", "cve_ids", postgresql_using="gin"),
        Index("ix_fstec_bdu_entry_severity", "severity"),
    )

    def __repr__(self) -> str:
        return f"<FstecBduEntry bdu_id={self.bdu_id!r} cve_ids={self.cve_ids!r}>"
