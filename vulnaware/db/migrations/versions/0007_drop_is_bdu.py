"""0007 — drop finding_priority.is_bdu

A BDU record is an alternate *identifier* for a vulnerability — an alias, like
a CVE — not an exploitation signal.  It has carried zero scoring weight since
2026-07-11; ``is_bdu`` survived only as an informational tag, rendered as a
"BDU" badge on the dashboard, the vuln card, Telegram, email and Jira.

That badge is not actionable: it tells an analyst that *some* BDU record exists
without saying which one.  The identifiers themselves now live on
``findings.bdu_ids`` (scanner-reported, plus the FSTEC back-fill in
prioritisation/engine.py) and are displayed under the CVE, so the boolean has
no remaining consumer.

Removed here:
  - column ``finding_priority.is_bdu`` (created in 0003_priority)

Deliberately NOT touched:
  - ``findings.bdu_ids`` — the identifiers, which is the whole point.
  - ``fstec_bdu_entry`` — still read by the bdu_ids back-fill.
  - historic ``audit_log.detail`` JSONB blobs carrying an "is_bdu" key —
    inert, and an append-only audit trail should not be rewritten.

Revision ID: 0007
Revises: 0006
"""
from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

revision: str = "0007"
down_revision: Union[str, None] = "0006"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.drop_column("finding_priority", "is_bdu")


def downgrade() -> None:
    # server_default so the NOT NULL holds for rows that already exist; the
    # original value is not recoverable, but the next prioritisation run under
    # the old code would have recomputed it from the feed anyway.
    op.add_column(
        "finding_priority",
        sa.Column(
            "is_bdu",
            sa.Boolean(),
            nullable=False,
            server_default=sa.false(),
        ),
    )
