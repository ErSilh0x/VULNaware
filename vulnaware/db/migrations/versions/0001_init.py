"""Full initial schema for Vulnaware.

Creates all tables for the complete anticipated schema (findings, state, feeds,
dashboard, audit) and enables the pg_trgm extension for full-text search.

Revision ID: 0001
Revises: (none)
Create Date: 2026-07-08
"""
from __future__ import annotations

from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

# revision identifiers
revision: str = "0001"
down_revision: Union[str, None] = None
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    # ------------------------------------------------------------------ #
    # Extensions                                                           #
    # ------------------------------------------------------------------ #
    op.execute("CREATE EXTENSION IF NOT EXISTS pg_trgm")

    # ------------------------------------------------------------------ #
    # findings                                                             #
    # ------------------------------------------------------------------ #
    op.create_table(
        "findings",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("identity_fp", sa.String(64), nullable=False),
        sa.Column("content_hash", sa.String(64), nullable=False),
        # asset
        sa.Column("asset_key", sa.String(255), nullable=False),
        sa.Column("ip", sa.String(45), nullable=True),
        sa.Column("hostname", sa.String(255), nullable=True),
        sa.Column("fqdn", sa.String(511), nullable=True),
        sa.Column("os", sa.String(255), nullable=True),
        # vulnerability
        sa.Column("vulnerable_component", sa.Text(), nullable=True),
        sa.Column("cve", sa.String(30), nullable=True),
        sa.Column("bdu_ids", postgresql.ARRAY(sa.Text()), nullable=True),
        sa.Column("cwe_ids", postgresql.ARRAY(sa.Text()), nullable=True),
        sa.Column("ghsa_ids", postgresql.ARRAY(sa.Text()), nullable=True),
        sa.Column("pt_ids", postgresql.ARRAY(sa.Text()), nullable=True),
        sa.Column("pysec_ids", postgresql.ARRAY(sa.Text()), nullable=True),
        sa.Column("vendor_ids", postgresql.ARRAY(sa.Text()), nullable=True),
        sa.Column("other_ids", postgresql.ARRAY(sa.Text()), nullable=True),
        # severity / scoring
        sa.Column("severity", sa.String(20), nullable=True),
        sa.Column("cvss3", sa.Numeric(4, 1), nullable=True),
        sa.Column("cvss2", sa.Numeric(4, 1), nullable=True),
        # remediation / description
        sa.Column("patch", sa.Text(), nullable=True),
        sa.Column("how_to_fix", sa.Text(), nullable=True),
        sa.Column("description", sa.Text(), nullable=True),
        # scanner metadata
        sa.Column("trend", sa.Boolean(), nullable=True),
        sa.Column("status", sa.String(50), nullable=True),
        sa.Column("source", sa.String(100), nullable=True),
        sa.Column("raw", postgresql.JSONB(), nullable=True),
        # timestamps
        sa.Column(
            "first_seen",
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
        sa.PrimaryKeyConstraint("id", name="pk_findings"),
        sa.UniqueConstraint("identity_fp", name="uq_findings_identity_fp"),
    )

    # pg_trgm GIN indexes for dashboard search
    op.create_index(
        "ix_findings_cve_trgm", "findings", ["cve"],
        postgresql_using="gin", postgresql_ops={"cve": "gin_trgm_ops"},
    )
    op.create_index(
        "ix_findings_ip_trgm", "findings", ["ip"],
        postgresql_using="gin", postgresql_ops={"ip": "gin_trgm_ops"},
    )
    op.create_index(
        "ix_findings_hostname_trgm", "findings", ["hostname"],
        postgresql_using="gin", postgresql_ops={"hostname": "gin_trgm_ops"},
    )
    op.create_index(
        "ix_findings_fqdn_trgm", "findings", ["fqdn"],
        postgresql_using="gin", postgresql_ops={"fqdn": "gin_trgm_ops"},
    )
    op.create_index("ix_findings_asset_key", "findings", ["asset_key"])
    op.create_index("ix_findings_severity", "findings", ["severity"])
    op.create_index("ix_findings_source", "findings", ["source"])

    # ------------------------------------------------------------------ #
    # finding_state                                                        #
    # ------------------------------------------------------------------ #
    op.create_table(
        "finding_state",
        sa.Column("identity_fp", sa.String(64), nullable=False),
        sa.Column(
            "first_seen",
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
        sa.Column("content_hash", sa.String(64), nullable=False),
        sa.Column("notified_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("ticketed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("ticket_id", sa.String(255), nullable=True),
        sa.Column("telegram_sent", sa.Boolean(), nullable=False, server_default="false"),
        sa.Column("email_sent", sa.Boolean(), nullable=False, server_default="false"),
        sa.Column("itsm_sent", sa.Boolean(), nullable=False, server_default="false"),
        sa.ForeignKeyConstraint(
            ["identity_fp"], ["findings.identity_fp"],
            name="fk_finding_state_identity_fp", ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("identity_fp", name="pk_finding_state"),
    )

    # ------------------------------------------------------------------ #
    # manual_review                                                        #
    # ------------------------------------------------------------------ #
    op.create_table(
        "manual_review",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("asset_key", sa.String(255), nullable=False),
        sa.Column("vulnerable_component", sa.Text(), nullable=True),
        sa.Column("severity", sa.String(20), nullable=False),
        sa.Column("source", sa.String(100), nullable=True),
        sa.Column("raw", postgresql.JSONB(), nullable=True),
        sa.Column(
            "reason",
            sa.Text(),
            nullable=False,
            server_default="CVE-less critical finding — manual triage required",
        ),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.PrimaryKeyConstraint("id", name="pk_manual_review"),
    )
    op.create_index("ix_manual_review_asset_key", "manual_review", ["asset_key"])
    op.create_index("ix_manual_review_created_at", "manual_review", ["created_at"])

    # ------------------------------------------------------------------ #
    # feed_state                                                           #
    # ------------------------------------------------------------------ #
    op.create_table(
        "feed_state",
        sa.Column("feed_name", sa.String(100), nullable=False),
        sa.Column("last_file_hash", sa.String(64), nullable=True),
        sa.Column("last_success_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_attempt_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("status", sa.String(20), nullable=False, server_default="never_run"),
        sa.Column("is_stale", sa.Boolean(), nullable=False, server_default="true"),
        sa.Column("message", sa.Text(), nullable=True),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.PrimaryKeyConstraint("feed_name", name="pk_feed_state"),
    )
    op.create_index("ix_feed_state_status", "feed_state", ["status"])
    op.create_index("ix_feed_state_is_stale", "feed_state", ["is_stale"])

    # ------------------------------------------------------------------ #
    # users                                                                #
    # ------------------------------------------------------------------ #
    op.create_table(
        "users",
        sa.Column("username", sa.String(100), nullable=False),
        sa.Column("password_hash", sa.String(255), nullable=False),
        sa.Column("role", sa.String(20), nullable=False, server_default="analyst"),
        sa.Column("is_active", sa.Boolean(), nullable=False, server_default="true"),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.Column("last_login_at", sa.DateTime(timezone=True), nullable=True),
        sa.PrimaryKeyConstraint("username", name="pk_users"),
    )
    op.create_index("ix_users_is_active", "users", ["is_active"])

    # ------------------------------------------------------------------ #
    # user_sessions                                                        #
    # ------------------------------------------------------------------ #
    op.create_table(
        "user_sessions",
        sa.Column("session_id", sa.String(64), nullable=False),
        sa.Column("username", sa.String(100), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("csrf_token", sa.String(64), nullable=False),
        sa.Column("ip_address", sa.String(45), nullable=True),
        sa.Column("user_agent", sa.String(512), nullable=True),
        sa.ForeignKeyConstraint(
            ["username"], ["users.username"],
            name="fk_user_sessions_username", ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("session_id", name="pk_user_sessions"),
    )
    op.create_index("ix_user_sessions_username", "user_sessions", ["username"])
    op.create_index("ix_user_sessions_expires_at", "user_sessions", ["expires_at"])

    # ------------------------------------------------------------------ #
    # audit_log                                                            #
    # ------------------------------------------------------------------ #
    op.create_table(
        "audit_log",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("identity_fp", sa.String(64), nullable=True),
        sa.Column("actor", sa.String(100), nullable=False, server_default="system"),
        sa.Column("action", sa.String(60), nullable=False),
        sa.Column("score", sa.Numeric(4, 1), nullable=True),
        sa.Column("chosen_cvss", sa.Numeric(4, 1), nullable=True),
        sa.Column("chosen_cvss_version", sa.String(10), nullable=True),
        sa.Column("chosen_cvss_source", sa.String(50), nullable=True),
        sa.Column("detail", postgresql.JSONB(), nullable=True),
        sa.Column("message", sa.Text(), nullable=True),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.PrimaryKeyConstraint("id", name="pk_audit_log"),
    )
    op.create_index("ix_audit_log_identity_fp", "audit_log", ["identity_fp"])
    op.create_index("ix_audit_log_action", "audit_log", ["action"])
    op.create_index("ix_audit_log_actor", "audit_log", ["actor"])
    op.create_index("ix_audit_log_created_at", "audit_log", ["created_at"])

    # ------------------------------------------------------------------ #
    # Seed initial feed_state rows (all feeds start as stale / never_run) #
    # ------------------------------------------------------------------ #
    op.execute(
        """
        INSERT INTO feed_state (feed_name, status, is_stale)
        VALUES
            ('cisa_kev',      'never_run', true),
            ('vulncheck_kev', 'never_run', true),
            ('vulncheck_nvd', 'never_run', true),
            ('pt_trending',   'never_run', true),
            ('fstec_bdu',     'never_run', true)
        ON CONFLICT (feed_name) DO NOTHING
        """
    )


def downgrade() -> None:
    op.drop_table("audit_log")
    op.drop_table("user_sessions")
    op.drop_table("users")
    op.drop_table("feed_state")
    op.drop_table("manual_review")
    op.drop_table("finding_state")
    op.drop_table("findings")
    op.execute("DROP EXTENSION IF EXISTS pg_trgm")
