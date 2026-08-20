"""0009 — drop the critical_assets table

Asset criticality is decided at the scanner source: the operator selects which
hosts the scanner reports on, so everything that reaches Vulnaware is already
in scope by construction.  A second, Vulnaware-side criticality gate was never
usable — ``critical_assets`` was read by the prioritisation engine and written
by nothing.  No importer, console command or dashboard page ever populated it,
so enabling ``prioritisation.require_critical_host`` loaded an empty set and
marked *every* finding scope-ineligible.

Removed here:
  - table ``critical_assets`` and its two indexes (created in 0003_priority)

Removed alongside this migration (not DDL):
  - settings ``prioritisation.require_critical_host`` and
    ``prioritisation.critical_host_tag`` — the latter was never read by any
    code path at all
  - the critical-host branch in prioritisation/scope.py and
    ``PrioritisationEngine._load_critical_asset_keys()``

Deliberately NOT touched:
  - ``finding_priority.scope_reason`` — free text; historic rows may still
    carry a "not in critical_assets table" reason from a prior run.  It is a
    point-in-time explanation, and the next prioritisation run overwrites it.
  - the ``manual_review`` bucket, which keys off *severity* critical — a
    different concept that is unaffected.

Revision ID: 0009
Revises: 0008
"""
from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

revision: str = "0009"
down_revision: Union[str, None] = "0008"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.drop_index("ix_critical_assets_fqdn", table_name="critical_assets")
    op.drop_index("ix_critical_assets_ip", table_name="critical_assets")
    op.drop_table("critical_assets")


def downgrade() -> None:
    # Recreated exactly as 0003_priority built it.  Nothing ever wrote to the
    # table, so there is no data to restore alongside the structure.
    op.create_table(
        "critical_assets",
        sa.Column("asset_key", sa.String(255), nullable=False),
        sa.Column("fqdn", sa.String(511), nullable=True),
        sa.Column("ip", sa.String(45), nullable=True),
        sa.Column("hostname", sa.String(255), nullable=True),
        sa.Column("reason", sa.Text(), nullable=True),
        sa.Column(
            "added_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.PrimaryKeyConstraint("asset_key", name="pk_critical_assets"),
    )
    op.create_index("ix_critical_assets_ip", "critical_assets", ["ip"])
    op.create_index("ix_critical_assets_fqdn", "critical_assets", ["fqdn"])
