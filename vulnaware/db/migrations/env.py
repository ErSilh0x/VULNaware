"""Alembic environment — bridges Vulnaware's Settings to Alembic's engine.

This file is executed by Alembic CLI (``alembic upgrade head``) and by the
``run_config.py`` console (``db init`` / ``db check``).

Database URL priority:
  1. ``DB_URL`` environment variable (useful in CI).
  2. Assembled from individual ``DB_*`` env vars (via :func:`load_settings`).
"""
from __future__ import annotations

import os
from logging.config import fileConfig

from alembic import context
from sqlalchemy import engine_from_config, pool

# Import Base so all models register their metadata.
from vulnaware.db.base import Base
import vulnaware.db.models  # noqa: F401 — registers all ORM models with Base

from vulnaware.config import load_settings

# Alembic Config object (wraps alembic.ini).
config = context.config

# Set up stdlib logging from alembic.ini if it has a [loggers] section.
if config.config_file_name and os.path.exists(config.config_file_name):
    # disable_existing_loggers=False: this module imports vulnaware.config
    # above, which creates logging.getLogger("vulnaware.config") at module
    # scope.  fileConfig defaults to disabling every logger it does not name,
    # so the default would silence that logger for the rest of the process —
    # swallowing exactly the config warnings ("Ignoring invalid env override
    # VULNAWARE_DATABASE_*") an operator needs when `alembic upgrade head`
    # points at the wrong database.
    fileConfig(config.config_file_name, disable_existing_loggers=False)

# Supply target metadata for autogenerate support.
target_metadata = Base.metadata


def _get_url() -> str:
    """Return the database URL, preferring env var DB_URL over settings."""
    url = os.environ.get("DB_URL")
    if url:
        return url
    settings = load_settings()
    return settings.database_url()


def run_migrations_offline() -> None:
    """Run migrations in 'offline' mode (emit SQL to stdout, no DB connection)."""
    url = _get_url()
    context.configure(
        url=url,
        target_metadata=target_metadata,
        literal_binds=True,
        dialect_opts={"paramstyle": "named"},
    )
    with context.begin_transaction():
        context.run_migrations()


def run_migrations_online() -> None:
    """Run migrations in 'online' mode (connects to the real DB)."""
    cfg = config.get_section(config.config_ini_section, {})
    cfg["sqlalchemy.url"] = _get_url()

    connectable = engine_from_config(
        cfg,
        prefix="sqlalchemy.",
        poolclass=pool.NullPool,
    )
    with connectable.connect() as connection:
        context.configure(connection=connection, target_metadata=target_metadata)
        with context.begin_transaction():
            context.run_migrations()


if context.is_offline_mode():
    run_migrations_offline()
else:
    run_migrations_online()
