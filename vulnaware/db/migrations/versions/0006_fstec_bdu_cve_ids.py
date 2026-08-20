"""0006 — fstec_bdu_entry.cve → cve_ids array

The CIRCL FSTEC dataset's cross-reference field is a comma-separated list of
mixed identifiers, not a single CVE.  Real values reach 4,376 characters
("CVE-2004-1017, CVE-2005-0124, …"), which overflowed the String(30) `cve`
column and aborted the whole feed run with StringDataRightTruncation.  Values
that happened to fit were stored whole ("CVE-2022-2856, SB2022081720"), so they
could never match `cve = ANY(:cves)` and `is_bdu` was silently wrong.

One BDU entry legitimately maps to many CVEs, so the mapping becomes a text
array with a GIN index — matching how findings.bdu_ids / cwe_ids / ghsa_ids are
already stored.

Revision ID: 0006
Revises: 0005
"""
from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0006"
down_revision: Union[str, None] = "0005"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.add_column(
        "fstec_bdu_entry",
        sa.Column("cve_ids", postgresql.ARRAY(sa.Text()), nullable=True),
    )
    # Best-effort backfill so is_bdu keeps working until the next feed run
    # repopulates the table: carry over values that held exactly one clean CVE.
    # Multi-value rows are left NULL — they were corrupt anyway.
    op.execute(
        """
        UPDATE fstec_bdu_entry
           SET cve_ids = ARRAY[cve]
         WHERE cve ~ '^CVE-[0-9]{4}-[0-9]+$'
        """
    )
    op.drop_index("ix_fstec_bdu_entry_cve", table_name="fstec_bdu_entry")
    op.drop_column("fstec_bdu_entry", "cve")
    op.create_index(
        "ix_fstec_bdu_entry_cve_ids",
        "fstec_bdu_entry",
        ["cve_ids"],
        postgresql_using="gin",
    )


def downgrade() -> None:
    op.add_column(
        "fstec_bdu_entry",
        sa.Column("cve", sa.String(30), nullable=True),
    )
    # Only the first CVE survives the round trip — the scalar column cannot
    # represent a multi-CVE entry, which is why it was replaced.
    op.execute(
        """
        UPDATE fstec_bdu_entry
           SET cve = cve_ids[1]
         WHERE cve_ids IS NOT NULL
           AND array_length(cve_ids, 1) >= 1
           AND length(cve_ids[1]) <= 30
        """
    )
    op.drop_index("ix_fstec_bdu_entry_cve_ids", table_name="fstec_bdu_entry")
    op.drop_column("fstec_bdu_entry", "cve_ids")
    op.create_index("ix_fstec_bdu_entry_cve", "fstec_bdu_entry", ["cve"])
