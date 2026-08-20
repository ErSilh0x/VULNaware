"""Phase 3 prioritisation tables.

Creates two tables:
  critical_assets  — operator-tagged hosts in scope for prioritisation.
  finding_priority — latest priority score per finding (current state).

``finding_priority.identity_fp`` references ``findings.identity_fp`` with
CASCADE DELETE so priority rows are cleaned up when findings are removed.

Revision ID: 0003
Revises: 0002
Create Date: 2026-07-08
"""
from __future__ import annotations

from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0003"
down_revision: Union[str, None] = "0002"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    # ------------------------------------------------------------------ #
    # critical_assets                                                      #
    # ------------------------------------------------------------------ #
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

    # ------------------------------------------------------------------ #
    # finding_priority                                                     #
    # ------------------------------------------------------------------ #
    op.create_table(
        "finding_priority",
        sa.Column("identity_fp", sa.String(64), nullable=False),
        sa.Column(
            "scope_eligible", sa.Boolean(), nullable=False,
            server_default=sa.text("false"),
        ),
        sa.Column("scope_reason", sa.String(255), nullable=True),
        # CVSS selection
        sa.Column("cvss_score", sa.Numeric(4, 1), nullable=True),
        sa.Column("cvss_version", sa.String(10), nullable=True),
        sa.Column("cvss_source", sa.String(20), nullable=True),
        # Enrichment flags
        sa.Column(
            "is_kev", sa.Boolean(), nullable=False,
            server_default=sa.text("false"),
        ),
        sa.Column(
            "is_trending", sa.Boolean(), nullable=False,
            server_default=sa.text("false"),
        ),
        sa.Column(
            "is_bdu", sa.Boolean(), nullable=False,
            server_default=sa.text("false"),
        ),
        sa.Column(
            "known_ransomware", sa.Boolean(), nullable=False,
            server_default=sa.text("false"),
        ),
        sa.Column(
            "has_exploit", sa.Boolean(), nullable=False,
            server_default=sa.text("false"),
        ),
        # Score
        sa.Column(
            "priority_score", sa.Numeric(5, 2), nullable=False,
            server_default=sa.text("0"),
        ),
        # Feed staleness context
        sa.Column("stale_feeds", postgresql.ARRAY(sa.Text()), nullable=True),
        sa.Column(
            "scored_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.PrimaryKeyConstraint("identity_fp", name="pk_finding_priority"),
        sa.ForeignKeyConstraint(
            ["identity_fp"],
            ["findings.identity_fp"],
            ondelete="CASCADE",
            name="fk_finding_priority_identity_fp",
        ),
    )
    op.create_index(
        "ix_finding_priority_scope_eligible",
        "finding_priority", ["scope_eligible"],
    )
    op.create_index(
        "ix_finding_priority_priority_score",
        "finding_priority", ["priority_score"],
    )
    op.create_index(
        "ix_finding_priority_scored_at",
        "finding_priority", ["scored_at"],
    )


def downgrade() -> None:
    op.drop_table("finding_priority")
    op.drop_table("critical_assets")
