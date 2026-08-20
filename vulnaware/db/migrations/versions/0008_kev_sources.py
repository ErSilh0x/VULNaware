"""0008 — finding_priority.kev_sources

``is_kev`` is a single boolean, so the UI could only ever say "KEV".  It could
not distinguish a CVE on CISA's federal Known Exploited Vulnerabilities
catalogue — compliance-relevant, carries a remediation due date — from one that
only VulnCheck's broader KEV lists.  Those mean different things to an analyst
and rendered identically.

The data already existed: 0004 made ``kev_entries`` a composite PK
``(cve, source)`` so each feed owns its own row.  The prioritisation engine
looked those rows up and then threw the source away while OR-merging the flags.
This column carries it through to the dashboard.

Added here:
  - column ``finding_priority.kev_sources`` (text[], nullable)

``is_kev`` is deliberately kept: it remains the scoring input, and is now
derived as ``bool(kev_sources)``.

Revision ID: 0008
Revises: 0007
"""
from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0008"
down_revision: Union[str, None] = "0007"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.add_column(
        "finding_priority",
        sa.Column("kev_sources", postgresql.ARRAY(sa.Text()), nullable=True),
    )
    # Best-effort backfill so existing rows render correctly before the next
    # prioritisation pass repopulates them (hourly by default).  Deliberately
    # ignores feed staleness — a stale source is re-filtered on that next pass,
    # and showing a tag an hour early beats showing none at all.
    op.execute(
        """
        UPDATE finding_priority fp
           SET kev_sources = sub.srcs
          FROM (SELECT f.identity_fp,
                       array_agg(DISTINCT k.source ORDER BY k.source) AS srcs
                  FROM findings f
                  JOIN kev_entries k ON k.cve = f.cve
                 GROUP BY f.identity_fp) sub
         WHERE fp.identity_fp = sub.identity_fp
        """
    )


def downgrade() -> None:
    op.drop_column("finding_priority", "kev_sources")
