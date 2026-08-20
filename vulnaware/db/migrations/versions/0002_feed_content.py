"""Feed content tables for Phase 2 threat-intel ingestion.

Creates four tables that store parsed data from external feeds:
  kev_entries      — Known Exploited Vulnerabilities (CISA + VulnCheck KEV)
  nvd_cve_cvss     — CVSS scores from VulnCheck NVD++ bulk dataset
  pt_trending_cve  — PT Security trending exploit list
  fstec_bdu_entry  — FSTEC BDU (Russian federal vulnerability database)

These tables are queried by the Phase 3 prioritisation engine.

Revision ID: 0002
Revises: 0001
Create Date: 2026-07-08
"""
from __future__ import annotations

from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

revision: str = "0002"
down_revision: Union[str, None] = "0001"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    # ------------------------------------------------------------------ #
    # kev_entries                                                          #
    # ------------------------------------------------------------------ #
    op.create_table(
        "kev_entries",
        sa.Column("cve", sa.String(30), nullable=False),
        sa.Column("source", sa.String(30), nullable=False),
        sa.Column("vendor_project", sa.String(255), nullable=True),
        sa.Column("product", sa.String(255), nullable=True),
        sa.Column("vulnerability_name", sa.String(512), nullable=True),
        sa.Column("description", sa.Text(), nullable=True),
        sa.Column("date_added", sa.Date(), nullable=True),
        sa.Column("due_date", sa.Date(), nullable=True),
        sa.Column(
            "known_ransomware", sa.Boolean(), nullable=False,
            server_default=sa.text("false"),
        ),
        sa.Column(
            "has_exploit", sa.Boolean(), nullable=False,
            server_default=sa.text("false"),
        ),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.PrimaryKeyConstraint("cve", name="pk_kev_entries"),
    )
    op.create_index("ix_kev_entries_source", "kev_entries", ["source"])
    op.create_index("ix_kev_entries_date_added", "kev_entries", ["date_added"])

    # ------------------------------------------------------------------ #
    # nvd_cve_cvss                                                         #
    # ------------------------------------------------------------------ #
    op.create_table(
        "nvd_cve_cvss",
        sa.Column("cve", sa.String(30), nullable=False),
        sa.Column("cvss3_score", sa.Numeric(4, 1), nullable=True),
        sa.Column("cvss3_vector", sa.String(100), nullable=True),
        sa.Column("cvss3_version", sa.String(10), nullable=True),
        sa.Column("cvss2_score", sa.Numeric(4, 1), nullable=True),
        sa.Column("cvss2_vector", sa.String(100), nullable=True),
        sa.Column("severity", sa.String(20), nullable=True),
        sa.Column("description_en", sa.Text(), nullable=True),
        sa.Column("published", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_modified", sa.DateTime(timezone=True), nullable=True),
        sa.Column("vuln_status", sa.String(50), nullable=True),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.PrimaryKeyConstraint("cve", name="pk_nvd_cve_cvss"),
    )
    op.create_index("ix_nvd_cve_cvss_severity", "nvd_cve_cvss", ["severity"])
    op.create_index("ix_nvd_cve_cvss_cvss3_score", "nvd_cve_cvss", ["cvss3_score"])

    # ------------------------------------------------------------------ #
    # pt_trending_cve                                                      #
    # ------------------------------------------------------------------ #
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

    # ------------------------------------------------------------------ #
    # fstec_bdu_entry                                                      #
    # ------------------------------------------------------------------ #
    op.create_table(
        "fstec_bdu_entry",
        sa.Column("bdu_id", sa.String(30), nullable=False),
        sa.Column("cve", sa.String(30), nullable=True),
        sa.Column("name", sa.String(512), nullable=True),
        sa.Column("description", sa.Text(), nullable=True),
        sa.Column("severity", sa.String(20), nullable=True),
        sa.Column("cvss3_score", sa.Numeric(4, 1), nullable=True),
        sa.Column("cvss3_vector", sa.String(100), nullable=True),
        sa.Column("cvss2_score", sa.Numeric(4, 1), nullable=True),
        sa.Column("published", sa.Date(), nullable=True),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.PrimaryKeyConstraint("bdu_id", name="pk_fstec_bdu_entry"),
    )
    op.create_index("ix_fstec_bdu_entry_cve", "fstec_bdu_entry", ["cve"])
    op.create_index("ix_fstec_bdu_entry_severity", "fstec_bdu_entry", ["severity"])


def downgrade() -> None:
    op.drop_table("fstec_bdu_entry")
    op.drop_table("pt_trending_cve")
    op.drop_table("nvd_cve_cvss")
    op.drop_table("kev_entries")
