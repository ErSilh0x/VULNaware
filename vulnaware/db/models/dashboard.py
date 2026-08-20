"""ORM models for the web dashboard: users and sessions.

Tables:
  users         — dashboard operator accounts with argon2 password hashes.
  user_sessions — server-side session store (session_id cookie value).

No REST API exists; the dashboard is fully server-rendered. Sessions are
issued on login, checked on every request, and revoked on logout or expiry.
CSRF tokens are per-session and validated on every state-mutating request.
"""
from __future__ import annotations

from datetime import datetime
from typing import Optional

from sqlalchemy import Boolean, DateTime, ForeignKey, Index, String, func
from sqlalchemy.orm import Mapped, mapped_column, relationship

from vulnaware.db.base import Base


class User(Base):
    """Dashboard operator account.

    Passwords are stored as argon2id hashes via ``argon2-cffi`` (Phase 4).
    Never store plaintext passwords.

    Roles:
        admin   — full access including user management.
        analyst — read-only + acknowledge/comment on findings.
    """

    __tablename__ = "users"

    username: Mapped[str] = mapped_column(String(100), primary_key=True)
    password_hash: Mapped[str] = mapped_column(String(255), nullable=False)
    role: Mapped[str] = mapped_column(String(20), nullable=False, default="analyst")
    is_active: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )
    last_login_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True))

    sessions: Mapped[list["UserSession"]] = relationship(
        "UserSession", back_populates="user", cascade="all, delete-orphan"
    )

    __table_args__ = (
        Index("ix_users_is_active", "is_active"),
    )

    def __repr__(self) -> str:
        return f"<User username={self.username!r} role={self.role!r}>"


class UserSession(Base):
    """Server-side session entry.

    ``session_id`` is a URL-safe random token (32 bytes, base64url) stored in
    the ``vulnaware_session`` HttpOnly Secure SameSite=Strict cookie.
    ``csrf_token`` is a separate random token embedded in every form.
    """

    __tablename__ = "user_sessions"

    session_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    username: Mapped[str] = mapped_column(
        String(100),
        ForeignKey("users.username", ondelete="CASCADE"),
        nullable=False,
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )
    expires_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False
    )
    csrf_token: Mapped[str] = mapped_column(String(64), nullable=False)
    ip_address: Mapped[Optional[str]] = mapped_column(String(45))
    user_agent: Mapped[Optional[str]] = mapped_column(String(512))

    user: Mapped["User"] = relationship("User", back_populates="sessions")

    __table_args__ = (
        Index("ix_user_sessions_username", "username"),
        Index("ix_user_sessions_expires_at", "expires_at"),
    )

    def __repr__(self) -> str:
        return f"<UserSession id={self.session_id[:8]}… user={self.username!r}>"
