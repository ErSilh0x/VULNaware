"""0013 — finding_ai_text, the stored LLM analysis

Until now the AI layer generated its prose inside the send path and threw it
away afterwards: every notification run paid for it again, the Jira comment and
the Telegram card each cost their own call, and the dashboard card — the one
place an analyst decides *whether* to send — could not show it at all.

This table makes the text a first-class artefact.  One canonical row per
finding, reused by Telegram, email, Jira and the card, so a finding costs one
LLM call instead of three and the analyst reads exactly what will be sent.

``prompt_hash`` is the sha256 of the fact block the text was generated from,
plus the model and language.  It is the entire invalidation mechanism: rebuild
the block, hash it, and regenerate only on a mismatch.  That covers scanner
data changing, NVD/KEV data arriving after the finding was first seen, a
language switch and a model swap, without any separate staleness column.

Deliberately **no foreign key** to ``findings``: a finding lives in either
``findings`` or ``manual_review`` and one column cannot reference both (see
migration 0012).  Like ``finding_state`` and ``finding_priority``, the two
delete paths — ``_delete_stale`` in vuln_scanners/runner.py and the dashboard's
delete action — sweep this table explicitly.

Revision ID: 0013
Revises: 0012
"""
from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

revision: str = "0013"
down_revision: Union[str, None] = "0012"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table(
        "finding_ai_text",
        sa.Column("identity_fp", sa.String(64), nullable=False),
        # The validated model output.  NOT NULL: a row exists only when there
        # is usable text — a rejected or failed generation writes nothing and
        # leaves any previous row in place, because stale-but-valid prose
        # beats none.
        sa.Column("text", sa.Text(), nullable=False),
        sa.Column("prompt_hash", sa.String(64), nullable=False),
        # What produced it.  Shown on the card so an analyst can tell prose
        # from a superseded model, and part of the hash so a model swap
        # regenerates rather than silently serving the old text.
        sa.Column("model", sa.String(100), nullable=True),
        sa.Column("language", sa.String(5), nullable=True),
        sa.Column(
            "generated_at", sa.DateTime(timezone=True),
            server_default=sa.func.now(), nullable=False,
        ),
        sa.PrimaryKeyConstraint("identity_fp", name="pk_finding_ai_text"),
    )


def downgrade() -> None:
    # Dropping this loses the cached prose only.  Nothing depends on it: every
    # consumer treats a missing row as "no AI text", which is the same state as
    # ai.enabled being false.
    op.drop_table("finding_ai_text")
