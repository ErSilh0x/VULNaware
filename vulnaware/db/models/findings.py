"""ORM models for vulnerability findings and their state.

Tables:
  findings      — one row per CVE per asset per component (dedup key = identity_fp).
  finding_state — idempotent import/notify/ticket state machine row per finding.
  manual_review — same, for findings keyed on a BDU id because they have no CVE.

``findings`` and ``manual_review`` are siblings with an identical column set,
UNIONed by the ``all_findings`` view.  Every read path queries the view; only
the importer writes to the two tables directly.
"""
from __future__ import annotations

from datetime import datetime
from typing import Optional

from sqlalchemy import (
    Boolean,
    DateTime,
    Index,
    Numeric,
    String,
    Text,
    UniqueConstraint,
    func,
)
from sqlalchemy.dialects.postgresql import ARRAY, JSONB
from sqlalchemy.orm import Mapped, mapped_column

from vulnaware.db.base import Base


class Finding(Base):
    """One row per CVE × asset × vulnerable_component.

    The identity fingerprint (``identity_fp``) is a SHA-256 of the normalized
    triple (asset_key, cve, vulnerable_component), where ``asset_key`` is
    ``name|ip`` — one hostname at two addresses is two assets, not one.  The
    content hash (``content_hash``) covers mutable fields and drives
    re-notification on escalation.

    ``os`` is stored for display purposes but is intentionally excluded from
    the identity fingerprint (too noisy across patch cycles).
    """

    __tablename__ = "findings"

    # --- identity --------------------------------------------------------- #
    id: Mapped[int] = mapped_column(primary_key=True, autoincrement=True)
    identity_fp: Mapped[str] = mapped_column(String(64), nullable=False)
    content_hash: Mapped[str] = mapped_column(String(64), nullable=False)

    # --- asset ------------------------------------------------------------ #
    # 320 = max DNS name (253) + "|" + max IPv6 literal (45) + margin.
    asset_key: Mapped[str] = mapped_column(String(320), nullable=False)
    ip: Mapped[Optional[str]] = mapped_column(String(45))       # IPv4 or IPv6
    hostname: Mapped[Optional[str]] = mapped_column(String(255))
    fqdn: Mapped[Optional[str]] = mapped_column(String(511))
    os: Mapped[Optional[str]] = mapped_column(String(255))      # display only

    # --- vulnerability ---------------------------------------------------- #
    vulnerable_component: Mapped[Optional[str]] = mapped_column(Text)
    cve: Mapped[Optional[str]] = mapped_column(String(30))      # primary CVE
    bdu_ids: Mapped[Optional[list[str]]] = mapped_column(ARRAY(Text))
    cwe_ids: Mapped[Optional[list[str]]] = mapped_column(ARRAY(Text))
    ghsa_ids: Mapped[Optional[list[str]]] = mapped_column(ARRAY(Text))
    pt_ids: Mapped[Optional[list[str]]] = mapped_column(ARRAY(Text))
    pysec_ids: Mapped[Optional[list[str]]] = mapped_column(ARRAY(Text))
    vendor_ids: Mapped[Optional[list[str]]] = mapped_column(ARRAY(Text))
    other_ids: Mapped[Optional[list[str]]] = mapped_column(ARRAY(Text))

    # --- severity / scoring ---------------------------------------------- #
    severity: Mapped[Optional[str]] = mapped_column(String(20))  # critical/high/medium/low/info
    cvss3: Mapped[Optional[float]] = mapped_column(Numeric(4, 1))
    cvss2: Mapped[Optional[float]] = mapped_column(Numeric(4, 1))

    # --- remediation / description --------------------------------------- #
    patch: Mapped[Optional[str]] = mapped_column(Text)
    how_to_fix: Mapped[Optional[str]] = mapped_column(Text)
    description: Mapped[Optional[str]] = mapped_column(Text)

    # --- scanner metadata ------------------------------------------------- #
    trend: Mapped[Optional[bool]] = mapped_column(Boolean)
    status: Mapped[Optional[str]] = mapped_column(String(50))   # new/active/fixed/…
    source: Mapped[Optional[str]] = mapped_column(String(100))  # scanner name
    raw: Mapped[Optional[dict]] = mapped_column(JSONB)          # original row as-is

    # --- timestamps ------------------------------------------------------- #
    discovered_at: Mapped[Optional[datetime]] = mapped_column(
        DateTime(timezone=True)  # scanner's discovery time (MaxPatrol DiscovertTime)
    )
    first_seen: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )
    last_seen: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(),
        onupdate=func.now(), nullable=False
    )

    # --- constraints / indexes -------------------------------------------- #
    __table_args__ = (
        UniqueConstraint("identity_fp", name="uq_findings_identity_fp"),
        # pg_trgm GIN indexes for fast dashboard search on CVE/IP/hostname/FQDN.
        # The underlying extension is enabled in the Alembic migration.
        Index(
            "ix_findings_cve_trgm",
            "cve",
            postgresql_using="gin",
            postgresql_ops={"cve": "gin_trgm_ops"},
        ),
        Index(
            "ix_findings_ip_trgm",
            "ip",
            postgresql_using="gin",
            postgresql_ops={"ip": "gin_trgm_ops"},
        ),
        Index(
            "ix_findings_hostname_trgm",
            "hostname",
            postgresql_using="gin",
            postgresql_ops={"hostname": "gin_trgm_ops"},
        ),
        Index(
            "ix_findings_fqdn_trgm",
            "fqdn",
            postgresql_using="gin",
            postgresql_ops={"fqdn": "gin_trgm_ops"},
        ),
        Index("ix_findings_asset_key", "asset_key"),
        Index("ix_findings_severity", "severity"),
        Index("ix_findings_source", "source"),
    )

    def __repr__(self) -> str:
        return f"<Finding id={self.id} cve={self.cve!r} asset={self.asset_key!r}>"


class FindingState(Base):
    """Idempotent import / notify / ticket state for one finding.

    One row per finding (PK = identity_fp).  Drives:
    - Dedup: finding already imported? → update vs insert.
    - Re-notify gate: only re-notify when content_hash changes (escalation).
    - Per-channel sent flags back the dashboard table columns.

    ``identity_fp`` carries **no foreign key**: a finding lives in either
    ``findings`` or ``manual_review``, and one column cannot reference two
    tables.  The ON DELETE CASCADE this used to get is replaced by explicit
    deletes in the only two paths that remove a finding — the stale reconcile
    in ``vuln_scanners/runner.py`` and the dashboard's delete action.  See
    migration 0012.
    """

    __tablename__ = "finding_state"

    identity_fp: Mapped[str] = mapped_column(String(64), primary_key=True)

    first_seen: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )
    last_seen: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(),
        onupdate=func.now(), nullable=False
    )
    content_hash: Mapped[str] = mapped_column(String(64), nullable=False)

    # Notification timestamps (NULL = never sent).
    notified_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True))
    ticketed_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True))
    ticket_id: Mapped[Optional[str]] = mapped_column(String(255))
    # Operator-facing ticket identifier, when the platform's API handle is
    # not the one agents see. Znuny: ticket_id is the numeric TicketID that
    # PATCH needs, ticket_ref the TicketNumber shown in its UI. NULL on
    # Jira/osTicket, whose ticket_id is already the human identifier — every
    # render falls back to ticket_id via `ticket_ref or ticket_id`.
    ticket_ref: Mapped[Optional[str]] = mapped_column(String(64))

    # Per-channel "sent" booleans — back the dashboard table columns.
    telegram_sent: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    email_sent: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    itsm_sent: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)

    def __repr__(self) -> str:
        return f"<FindingState fp={self.identity_fp[:12]}…>"


class FindingAiText(Base):
    """The stored LLM analysis for one finding.

    One canonical text per finding, reused by every consumer — the Telegram
    card, the email digest row, the Jira ticket body and the dashboard card — so a
    finding costs one LLM call rather than one per channel, and what the
    analyst reads on the card is exactly what gets sent.

    Written only by the ``ai_enrich`` job (and, on a cold cache, by a manual
    dashboard send).  Nothing else generates it, and no read path may.

    ``prompt_hash`` is the sha256 of the exact fact block the text was
    generated from, plus the model and language.  That is the whole
    invalidation story: it changes when the scanner data changes, when NVD or
    KEV data lands after the fact, when ``ai.language`` changes, or when the
    model changes — so a stale row is detected by rebuilding the block and
    comparing, with no separate bookkeeping.

    The text is always generated from an **asset-redacted** prompt.  One
    stored text is reused by channels that disagree about ``hide_assets``, so
    it cannot be tailored per channel at send time; redacting always makes the
    single row safe everywhere, and the validator's hostname whitelist is then
    empty, so any host in the output is rejected outright.

    No FK to ``findings``: a finding lives in either ``findings`` or
    ``manual_review`` and one column cannot reference both.  Like
    ``finding_state`` and ``finding_priority``, both delete paths clean this up
    explicitly — ``_delete_stale`` in ``vuln_scanners/runner.py`` and the
    dashboard's delete action.  See migration 0012.
    """

    __tablename__ = "finding_ai_text"

    identity_fp: Mapped[str] = mapped_column(String(64), primary_key=True)
    text: Mapped[str] = mapped_column(Text, nullable=False)
    prompt_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    model: Mapped[Optional[str]] = mapped_column(String(100))
    language: Mapped[Optional[str]] = mapped_column(String(5))
    generated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )

    def __repr__(self) -> str:
        return f"<FindingAiText fp={self.identity_fp[:12]}…>"


class DismissedFinding(Base):
    """A finding an operator deleted from the dashboard, and the state it was in.

    Suppression is bounded by ``content_hash``, not identity alone: the
    importer skips a dismissed finding only while it still hashes the same,
    and clears the dismissal the moment anything material changes.  So
    dismissing a finding can never hide it after it gets worse — a severity
    rise or new remediation text brings it straight back.

    No FK to ``findings``: the row this refers to is the one being deleted.

    **Deliberately swept by neither delete path, and deliberately without a
    TTL.**  Both were considered in the 2026-08 review and rejected:

    - Sweeping it in ``_delete_stale`` / the dashboard delete alongside
      ``finding_state`` and ``finding_priority`` would destroy the record at the
      exact moment it starts doing its job — the finding it suppresses has just
      been deleted, and the dismissal is the only thing stopping the next import
      re-creating and re-notifying it.
    - Ageing rows out would silently un-suppress an analyst's decision after a
      period nobody chose deliberately.  A dismissal that expires quietly is
      worse than one that persists: the finding returns with no explanation, and
      whoever dismissed it may be long gone.

    The cost is a table that only grows, one row per dashboard dismissal —
    bounded in practice by how often a human clicks delete, and small next to
    ``audit_log``, which is append-only by design.  If a retention policy is
    ever wanted it should be an explicit operator setting, not a default.
    """

    __tablename__ = "dismissed_findings"

    identity_fp: Mapped[str] = mapped_column(String(64), primary_key=True)
    content_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    dismissed_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )
    dismissed_by: Mapped[Optional[str]] = mapped_column(String(150))

    def __repr__(self) -> str:
        return f"<DismissedFinding fp={self.identity_fp[:12]}…>"


class ManualReview(Base):
    """One row per BDU id × asset × vulnerable_component.

    The sibling of :class:`Finding` for vulnerabilities the scanner reports
    with **no CVE but a BDU identifier**.  They are real, resolvable findings
    — they simply have no CVE to key on, so they cannot join any CVE-indexed
    feed (KEV, NVD) and would be invisible if stored as ordinary findings.

    Import rule: MaxPatrol VM only, no CVE in ``vuln_id``, at least one BDU
    id, severity already inside ``prioritisation.eligible_severities``.  A row
    with neither a CVE nor a BDU id is dropped at the import gate.

    Same column set as :class:`Finding` so the two can be UNIONed by the
    ``all_findings`` view, which exposes ``primary_bdu`` under the name ``cve``
    — that view is what every read path (dashboard, notifications, ITSM,
    prioritisation) actually queries.  ``identity_fp`` hashes ``primary_bdu``
    in the CVE slot, which is what makes re-imports idempotent.
    """

    __tablename__ = "manual_review"

    # --- identity --------------------------------------------------------- #
    id: Mapped[int] = mapped_column(primary_key=True, autoincrement=True)
    identity_fp: Mapped[str] = mapped_column(String(64), nullable=False)
    content_hash: Mapped[str] = mapped_column(String(64), nullable=False)

    # --- asset ------------------------------------------------------------ #
    asset_key: Mapped[str] = mapped_column(String(320), nullable=False)  # name|ip
    ip: Mapped[Optional[str]] = mapped_column(String(45))
    hostname: Mapped[Optional[str]] = mapped_column(String(255))
    fqdn: Mapped[Optional[str]] = mapped_column(String(511))
    os: Mapped[Optional[str]] = mapped_column(String(255))      # display only

    # --- vulnerability ---------------------------------------------------- #
    vulnerable_component: Mapped[Optional[str]] = mapped_column(Text)
    # The BDU id this row is keyed on — the CVE column's counterpart.  Also
    # present in bdu_ids; stored scalar so the identity hash and the view have
    # one unambiguous primary identifier.
    primary_bdu: Mapped[str] = mapped_column(String(30), nullable=False)
    bdu_ids: Mapped[Optional[list[str]]] = mapped_column(ARRAY(Text))
    cwe_ids: Mapped[Optional[list[str]]] = mapped_column(ARRAY(Text))
    ghsa_ids: Mapped[Optional[list[str]]] = mapped_column(ARRAY(Text))
    pt_ids: Mapped[Optional[list[str]]] = mapped_column(ARRAY(Text))
    pysec_ids: Mapped[Optional[list[str]]] = mapped_column(ARRAY(Text))
    vendor_ids: Mapped[Optional[list[str]]] = mapped_column(ARRAY(Text))
    other_ids: Mapped[Optional[list[str]]] = mapped_column(ARRAY(Text))

    # --- severity / scoring ---------------------------------------------- #
    severity: Mapped[str] = mapped_column(String(20), nullable=False)
    cvss3: Mapped[Optional[float]] = mapped_column(Numeric(4, 1))
    cvss2: Mapped[Optional[float]] = mapped_column(Numeric(4, 1))

    # --- remediation / description --------------------------------------- #
    patch: Mapped[Optional[str]] = mapped_column(Text)
    how_to_fix: Mapped[Optional[str]] = mapped_column(Text)
    description: Mapped[Optional[str]] = mapped_column(Text)

    # --- scanner metadata ------------------------------------------------- #
    trend: Mapped[Optional[bool]] = mapped_column(Boolean)
    status: Mapped[Optional[str]] = mapped_column(String(50))
    source: Mapped[Optional[str]] = mapped_column(String(100))
    raw: Mapped[Optional[dict]] = mapped_column(JSONB)

    # --- timestamps ------------------------------------------------------- #
    discovered_at: Mapped[Optional[datetime]] = mapped_column(
        DateTime(timezone=True)
    )
    first_seen: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )
    last_seen: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(),
        onupdate=func.now(), nullable=False
    )

    __table_args__ = (
        UniqueConstraint("identity_fp", name="uq_manual_review_identity_fp"),
        # Mirrors the findings indexes: the dashboard searches this table
        # through the same view, so it needs the same trigram support.
        Index(
            "ix_manual_review_primary_bdu_trgm",
            "primary_bdu",
            postgresql_using="gin",
            postgresql_ops={"primary_bdu": "gin_trgm_ops"},
        ),
        Index(
            "ix_manual_review_ip_trgm",
            "ip",
            postgresql_using="gin",
            postgresql_ops={"ip": "gin_trgm_ops"},
        ),
        Index(
            "ix_manual_review_hostname_trgm",
            "hostname",
            postgresql_using="gin",
            postgresql_ops={"hostname": "gin_trgm_ops"},
        ),
        Index(
            "ix_manual_review_fqdn_trgm",
            "fqdn",
            postgresql_using="gin",
            postgresql_ops={"fqdn": "gin_trgm_ops"},
        ),
        Index("ix_manual_review_asset_key", "asset_key"),
        Index("ix_manual_review_severity", "severity"),
        Index("ix_manual_review_source", "source"),
    )

    def __repr__(self) -> str:
        return f"<ManualReview bdu={self.primary_bdu!r} asset={self.asset_key!r}>"
