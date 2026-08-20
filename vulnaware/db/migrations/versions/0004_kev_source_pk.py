"""KEV per-source rows + findings.discovered_at.

Two changes:

1. ``kev_entries`` primary key becomes composite ``(cve, source)``.
   With a single-column PK the CISA and VulnCheck KEV feeds shared one
   row per CVE (last writer owned ``source``), which broke the per-source
   stale-HOLD rule: enrichment filters ``source = ANY(<non-stale>)``, so
   a CVE last written by the stale feed was dropped even when the fresh
   feed also listed it — and CISA's parse clobbered VulnCheck's
   ``known_ransomware``.  Each source now owns its own row; the
   prioritisation engine OR-merges the flags across non-stale sources.

2. ``findings.discovered_at`` — the scanner's discovery timestamp
   (MaxPatrol ``DiscovertTime``) was parsed but never persisted.

Revision ID: 0004
Revises: 0003
Create Date: 2026-07-14
"""
from __future__ import annotations

from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

revision: str = "0004"
down_revision: Union[str, None] = "0003"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    # kev_entries: single-column PK → composite (cve, source).
    # Existing rows carry last-writer data; per-source rows accumulate
    # naturally on the next run of each feed.
    op.drop_constraint("pk_kev_entries", "kev_entries", type_="primary")
    op.create_primary_key("pk_kev_entries", "kev_entries", ["cve", "source"])

    op.add_column(
        "findings",
        sa.Column("discovered_at", sa.DateTime(timezone=True), nullable=True),
    )


def downgrade() -> None:
    op.drop_column("findings", "discovered_at")

    # Collapse per-source rows back to one per CVE (keep the most recently
    # updated row; source tiebreak makes the delete deterministic) before
    # restoring the single-column PK.
    op.execute(
        "DELETE FROM kev_entries k USING kev_entries k2"
        " WHERE k.cve = k2.cve"
        " AND (k.updated_at, k.source) < (k2.updated_at, k2.source)"
    )
    op.drop_constraint("pk_kev_entries", "kev_entries", type_="primary")
    op.create_primary_key("pk_kev_entries", "kev_entries", ["cve"])
