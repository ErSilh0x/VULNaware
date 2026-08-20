"""0005 — drop the PT Trending feed

The PT Trending feed scraped an operator-supplied HTML page and regex-extracted
CVE IDs.  Scraping an unversioned third-party page proved too fragile: a layout
change silently yields zero CVEs, which trips the fail-safe into is_stale=True,
which HOLDs dependent findings and spams health alerts.

The trending signal is now taken from the MaxPatrol VM CSV export's ``trend``
column, which already lands in ``findings.trend`` — so this migration only
removes the feed's storage, not the signal.

Removed here:
  - table ``pt_trending_cve``      (created in 0002_feed_content)
  - ``feed_state`` row 'pt_trending' (seeded in 0001_init)

Deliberately NOT touched:
  - ``finding_priority.is_trending`` — the scoring output, still populated.
  - historic ``finding_priority.stale_feeds`` arrays that may contain the
    string 'pt_trending' — inert, and rewritten on the next prioritisation run.

Revision ID: 0005
Revises: 0004
"""
from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

revision: str = "0005"
down_revision: Union[str, None] = "0004"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.drop_index("ix_pt_trending_cve_last_seen", table_name="pt_trending_cve")
    op.drop_table("pt_trending_cve")
    op.execute("DELETE FROM feed_state WHERE feed_name = 'pt_trending'")


def downgrade() -> None:
    # Mirrors the definition in 0002_feed_content.
    op.create_table(
        "pt_trending_cve",
        sa.Column("cve", sa.String(30), nullable=False),
        sa.Column(
            "trending_since",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.Column(
            "last_seen",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.Column("source_url", sa.String(512), nullable=True),
        sa.PrimaryKeyConstraint("cve", name="pk_pt_trending_cve"),
    )
    op.create_index("ix_pt_trending_cve_last_seen", "pt_trending_cve", ["last_seen"])
    # Re-seed the feed_state row as 0001_init did (never_run + stale).
    op.execute(
        """
        INSERT INTO feed_state (feed_name, status, is_stale)
        VALUES ('pt_trending', 'never_run', true)
        ON CONFLICT (feed_name) DO NOTHING
        """
    )
