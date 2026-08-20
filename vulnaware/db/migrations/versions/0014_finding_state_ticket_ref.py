"""0014 — finding_state.ticket_ref, the operator-facing ticket identifier

Znuny's TicketCreate returns two identifiers in one response: a numeric
``TicketID`` (what PATCH/update needs) and a human ``TicketNumber`` (what an
agent sees in the Znuny UI). ``finding_state.ticket_id`` already holds the
value every dashboard template renders, and on Jira/osTicket that value
already *is* the human-facing one (``VULN-1``, the osTicket ticket number) —
so ``ticket_id`` keeps being the API handle a platform's client needs to
update a ticket, and this column is purely the display override for a
platform whose handle and display value differ.

Nullable, no FK, no index: read only alongside the ``finding_state`` row it
lives on and removed by the same two explicit deletes that already sweep
that table (stale reconcile in vuln_scanners/runner.py, the dashboard's
delete action) — nothing new to wire up.

Revision ID: 0014
Revises: 0013
"""
from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

revision: str = "0014"
down_revision: Union[str, None] = "0013"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.add_column(
        "finding_state",
        sa.Column("ticket_ref", sa.String(64), nullable=True),
    )


def downgrade() -> None:
    # Dropping this loses only the display override. Every render already
    # falls back to ticket_id, which is unaffected — the same state as a
    # finding whose platform never set ticket_ref in the first place.
    op.drop_column("finding_state", "ticket_ref")
