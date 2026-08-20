"""0012 — manual_review becomes the BDU-keyed findings table

``manual_review`` used to be a dead end: it took CVE-less *critical* rows,
stored five columns and a reason string, and nothing ever read it.  It now
holds the findings MaxPatrol VM reports with **no CVE but a BDU identifier**,
at any severity ``prioritisation.eligible_severities`` accepts.  Those are real
findings — they simply have no CVE to key on — so they are scored, shown and
actioned exactly like CVE findings, with the BDU id standing in for the CVE.

Three things happen here:

1. ``manual_review`` gains the full ``findings`` column set, plus
   ``primary_bdu`` (the BDU id it is keyed on) and ``identity_fp`` /
   ``content_hash`` — without an identity key every import re-inserted the same
   row, so the old table grew by a duplicate per run forever.  ``reason`` and
   ``created_at`` are dropped: the reason is now implicit in which table the
   row is in, and ``first_seen`` supersedes ``created_at``.

2. The ``all_findings`` view UNIONs the two tables and exposes
   ``manual_review.primary_bdu`` under the name ``cve``.  Every read path —
   dashboard, notifications, ITSM, prioritisation — queries the view, so the
   BDU id lands in the CVE column with no per-query special-casing.  Only the
   importer writes to the base tables.

3. The ``finding_state`` / ``finding_priority`` foreign keys onto
   ``findings.identity_fp`` are **dropped**.  A finding now lives in one of two
   tables and a single column cannot reference both.  The ON DELETE CASCADE
   they provided is replaced by explicit deletes in the only two paths that
   remove a finding: ``_delete_stale`` in vuln_scanners/runner.py and the
   dashboard's delete action in dashboard/routes/actions.py.  Those two sites
   are the compensating control — a third delete path must clean up both child
   tables itself.

Existing ``manual_review`` rows cannot be migrated: they have no identity_fp
and no BDU id (the old rule never recorded one), and the CVE-less non-critical
rows that would now qualify were dropped at import and never stored.  The table
is truncated; the next scanner run repopulates it.

Revision ID: 0012
Revises: 0011
"""
from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0012"
down_revision: Union[str, None] = "0011"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


# Column list shared by both branches of the view.  ``cve`` is the only name
# that differs between the two tables, so it is selected explicitly per branch.
_VIEW_COLUMNS = """
        identity_fp, content_hash, asset_key, ip, hostname, fqdn, os,
        severity, vulnerable_component, description, patch, how_to_fix,
        trend, status, source, raw,
        bdu_ids, cwe_ids, ghsa_ids, pt_ids, pysec_ids, vendor_ids, other_ids,
        cvss3, cvss2, discovered_at, first_seen, last_seen
"""

_CREATE_VIEW = f"""
CREATE VIEW all_findings AS
    SELECT cve, false AS is_bdu_only, {_VIEW_COLUMNS}
      FROM findings
    UNION ALL
    SELECT primary_bdu AS cve, true AS is_bdu_only, {_VIEW_COLUMNS}
      FROM manual_review
"""


def upgrade() -> None:
    # -- 1. manual_review gains the findings column set --------------------- #
    # Truncated first: the new NOT NULL columns have no value that could be
    # derived for the old rows, and the rows themselves are unreachable under
    # the new rule.
    op.execute("TRUNCATE TABLE manual_review")

    op.add_column("manual_review", sa.Column("identity_fp", sa.String(64), nullable=False))
    op.add_column("manual_review", sa.Column("content_hash", sa.String(64), nullable=False))
    op.add_column("manual_review", sa.Column("primary_bdu", sa.String(30), nullable=False))

    op.add_column("manual_review", sa.Column("ip", sa.String(45), nullable=True))
    op.add_column("manual_review", sa.Column("hostname", sa.String(255), nullable=True))
    op.add_column("manual_review", sa.Column("fqdn", sa.String(511), nullable=True))
    op.add_column("manual_review", sa.Column("os", sa.String(255), nullable=True))

    for col in ("bdu_ids", "cwe_ids", "ghsa_ids", "pt_ids", "pysec_ids",
                "vendor_ids", "other_ids"):
        op.add_column("manual_review", sa.Column(col, postgresql.ARRAY(sa.Text()), nullable=True))

    op.add_column("manual_review", sa.Column("cvss3", sa.Numeric(4, 1), nullable=True))
    op.add_column("manual_review", sa.Column("cvss2", sa.Numeric(4, 1), nullable=True))

    op.add_column("manual_review", sa.Column("patch", sa.Text(), nullable=True))
    op.add_column("manual_review", sa.Column("how_to_fix", sa.Text(), nullable=True))
    op.add_column("manual_review", sa.Column("description", sa.Text(), nullable=True))

    op.add_column("manual_review", sa.Column("trend", sa.Boolean(), nullable=True))
    op.add_column("manual_review", sa.Column("status", sa.String(50), nullable=True))

    op.add_column(
        "manual_review",
        sa.Column("discovered_at", sa.DateTime(timezone=True), nullable=True),
    )
    op.add_column(
        "manual_review",
        sa.Column(
            "first_seen", sa.DateTime(timezone=True),
            server_default=sa.text("now()"), nullable=False,
        ),
    )
    op.add_column(
        "manual_review",
        sa.Column(
            "last_seen", sa.DateTime(timezone=True),
            server_default=sa.text("now()"), nullable=False,
        ),
    )

    # ``reason`` said the same sentence on every row; ``created_at`` is now
    # ``first_seen``.  Clean cut — no back-compat column is kept.
    op.drop_index("ix_manual_review_created_at", table_name="manual_review")
    op.drop_column("manual_review", "reason")
    op.drop_column("manual_review", "created_at")

    op.create_unique_constraint(
        "uq_manual_review_identity_fp", "manual_review", ["identity_fp"]
    )
    # Trigram indexes mirroring findings: the dashboard searches these rows
    # through the view with the same ILIKE predicates.
    for name, col in (
        ("ix_manual_review_primary_bdu_trgm", "primary_bdu"),
        ("ix_manual_review_ip_trgm", "ip"),
        ("ix_manual_review_hostname_trgm", "hostname"),
        ("ix_manual_review_fqdn_trgm", "fqdn"),
    ):
        op.create_index(
            name, "manual_review", [col],
            postgresql_using="gin", postgresql_ops={col: "gin_trgm_ops"},
        )
    op.create_index("ix_manual_review_severity", "manual_review", ["severity"])
    op.create_index("ix_manual_review_source", "manual_review", ["source"])

    # -- 2. drop the child-table foreign keys ------------------------------- #
    op.drop_constraint(
        "fk_finding_state_identity_fp", "finding_state", type_="foreignkey"
    )
    op.drop_constraint(
        "fk_finding_priority_identity_fp", "finding_priority", type_="foreignkey"
    )

    # -- 3. the union view every read path queries -------------------------- #
    op.execute(_CREATE_VIEW)


def downgrade() -> None:
    op.execute("DROP VIEW IF EXISTS all_findings")

    # The FKs below reject any state/priority row belonging to a manual_review
    # finding, so those rows go first.
    op.execute(
        "DELETE FROM finding_state WHERE identity_fp NOT IN"
        " (SELECT identity_fp FROM findings)"
    )
    op.execute(
        "DELETE FROM finding_priority WHERE identity_fp NOT IN"
        " (SELECT identity_fp FROM findings)"
    )

    op.create_foreign_key(
        "fk_finding_priority_identity_fp", "finding_priority", "findings",
        ["identity_fp"], ["identity_fp"], ondelete="CASCADE",
    )
    op.create_foreign_key(
        "fk_finding_state_identity_fp", "finding_state", "findings",
        ["identity_fp"], ["identity_fp"], ondelete="CASCADE",
    )

    op.execute("TRUNCATE TABLE manual_review")

    op.drop_index("ix_manual_review_source", table_name="manual_review")
    op.drop_index("ix_manual_review_severity", table_name="manual_review")
    for name in (
        "ix_manual_review_fqdn_trgm",
        "ix_manual_review_hostname_trgm",
        "ix_manual_review_ip_trgm",
        "ix_manual_review_primary_bdu_trgm",
    ):
        op.drop_index(name, table_name="manual_review")
    op.drop_constraint(
        "uq_manual_review_identity_fp", "manual_review", type_="unique"
    )

    op.add_column(
        "manual_review",
        sa.Column(
            "created_at", sa.DateTime(timezone=True),
            server_default=sa.text("now()"), nullable=False,
        ),
    )
    op.add_column(
        "manual_review",
        sa.Column(
            "reason", sa.Text(), nullable=False,
            server_default="CVE-less critical finding — manual triage required",
        ),
    )
    op.create_index("ix_manual_review_created_at", "manual_review", ["created_at"])

    for col in (
        "last_seen", "first_seen", "discovered_at", "status", "trend",
        "description", "how_to_fix", "patch", "cvss2", "cvss3",
        "other_ids", "vendor_ids", "pysec_ids", "pt_ids", "ghsa_ids",
        "cwe_ids", "bdu_ids", "os", "fqdn", "hostname", "ip",
        "primary_bdu", "content_hash", "identity_fp",
    ):
        op.drop_column("manual_review", col)
