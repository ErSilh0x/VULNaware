"""0011 — dismissed_findings, the suppression record behind the dashboard's Delete

Deleting a finding from the dashboard removes the row, but the scanner import
runs every few minutes and re-inserts anything the source still reports — so a
plain delete undoes itself within one tick.  This table is what makes the
deletion stick.

Suppression is bounded by the **content hash**, not by identity alone:

  - identity dismissed AND content_hash matches  -> the import skips the row
  - identity dismissed AND content_hash differs  -> the dismissal is deleted
    and the finding imports normally

So dismissing "this finding, as it currently stands" can never hide a finding
that later gets worse — a severity rise, a CVSS change or new remediation text
all change the content hash and bring it straight back.  That is the same
dual-hash contract the importer already uses to tell "same finding" from
"finding changed" (see core/identity.py).

Deliberately **no foreign key** to ``findings``: the row being referenced is
the one being deleted.  ``audit_log`` likewise has no FK, so the "dismissed"
audit entry outlives the record it describes — which is the point of an audit
trail for a destructive action.

Revision ID: 0011
Revises: 0010
"""
from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

revision: str = "0011"
down_revision: Union[str, None] = "0010"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table(
        "dismissed_findings",
        sa.Column("identity_fp", sa.String(64), nullable=False),
        # The state that was dismissed.  A row whose content hash no longer
        # matches this is a different state of the finding and comes back.
        sa.Column("content_hash", sa.String(64), nullable=False),
        sa.Column(
            "dismissed_at", sa.DateTime(timezone=True),
            server_default=sa.func.now(), nullable=False,
        ),
        # Dashboard username, for the audit trail.  Nullable so a dismissal
        # made by some future non-interactive path is still recordable.
        sa.Column("dismissed_by", sa.String(150), nullable=True),
        sa.PrimaryKeyConstraint("identity_fp", name="pk_dismissed_findings"),
    )


def downgrade() -> None:
    # Dropping this un-suppresses everything: every dismissed finding returns
    # on the next import, which is the correct behaviour for reverting the
    # feature that suppressed them.
    op.drop_table("dismissed_findings")
