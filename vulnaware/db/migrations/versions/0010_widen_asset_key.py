"""0010 — widen asset_key to hold name|ip

``asset_key`` became the composite ``name|ip`` (see core/normalize.py) so that
one hostname on two addresses is two assets rather than one.  That makes the
value longer than the column was sized for: ``fqdn`` is String(511) while
``asset_key`` was String(255), and even within the DNS limit a 253-character
name plus the separator plus a 45-character IPv6 literal is 299.  An
over-long value does not truncate — it aborts the whole insert batch, failing
the entire import.

320 = 253 (max DNS name) + 1 (separator) + 45 (max IPv6 literal) + margin.

Widened here:
  - ``findings.asset_key``      String(255) -> String(320)
  - ``manual_review.asset_key`` String(255) -> String(320)

Deliberately NOT touched:
  - ``findings.ip`` / ``hostname`` / ``fqdn`` — still stored separately at
    their own widths; asset_key composes from them, it does not replace them.
  - the ``ix_findings_asset_key`` / ``ix_manual_review_asset_key`` indexes —
    a type alteration keeps them.

Revision ID: 0010
Revises: 0009
"""
from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

revision: str = "0010"
down_revision: Union[str, None] = "0009"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.alter_column(
        "findings", "asset_key",
        existing_type=sa.String(255), type_=sa.String(320), existing_nullable=False,
    )
    op.alter_column(
        "manual_review", "asset_key",
        existing_type=sa.String(255), type_=sa.String(320), existing_nullable=False,
    )


def downgrade() -> None:
    # Narrowing fails on any row already longer than 255 — expected, since the
    # old width is exactly what this migration exists to escape.
    op.alter_column(
        "manual_review", "asset_key",
        existing_type=sa.String(320), type_=sa.String(255), existing_nullable=False,
    )
    op.alter_column(
        "findings", "asset_key",
        existing_type=sa.String(320), type_=sa.String(255), existing_nullable=False,
    )
