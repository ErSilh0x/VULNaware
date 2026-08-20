"""SQLAlchemy declarative base for all Vulnaware ORM models."""
from __future__ import annotations

from sqlalchemy.orm import DeclarativeBase


class Base(DeclarativeBase):
    """All Vulnaware models inherit from this base.

    Alembic's ``env.py`` imports ``Base.metadata`` to drive autogeneration.
    """
