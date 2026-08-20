"""Session-based authentication for the Vulnaware dashboard.

Sessions are stored server-side in the ``user_sessions`` table.  The
``vulnaware_session`` cookie holds only the opaque session_id — no data.
Cookie is HttpOnly + Secure + SameSite=Strict.

All SA imports are lazy.
"""
from __future__ import annotations

import logging
import secrets
from datetime import datetime, timedelta, timezone
from functools import wraps
from typing import Optional

log = logging.getLogger("vulnaware.dashboard.auth")

_COOKIE_NAME = "vulnaware_session"
_SESSION_ID_BYTES = 32


# ---------------------------------------------------------------------------
# Password hashing (argon2id)
# ---------------------------------------------------------------------------

def hash_password(password: str) -> str:
    """Return an argon2id hash of *password*."""
    from argon2 import PasswordHasher
    ph = PasswordHasher()
    return ph.hash(password)


def verify_password(password: str, password_hash: str) -> bool:
    """Return True if *password* matches the argon2id *password_hash*."""
    from argon2 import PasswordHasher
    from argon2.exceptions import VerifyMismatchError, VerificationError, InvalidHashError
    ph = PasswordHasher()
    try:
        ph.verify(password_hash, password)
        return True
    except (VerifyMismatchError, VerificationError, InvalidHashError):
        return False


# ---------------------------------------------------------------------------
# Session management
# ---------------------------------------------------------------------------

def create_session(
    db_session,
    username: str,
    lifetime_seconds: int = 28800,
    *,
    ip_address: Optional[str] = None,
    user_agent: Optional[str] = None,
) -> str:
    """Insert a new UserSession row and return the session_id."""
    from sqlalchemy import text
    from vulnaware.dashboard.csrf import generate_token

    session_id = secrets.token_urlsafe(_SESSION_ID_BYTES)
    csrf_token = generate_token()
    expires_at = datetime.now(timezone.utc) + timedelta(seconds=lifetime_seconds)

    # Opportunistic cleanup: nothing else calls purge_expired, and every
    # login otherwise leaves an eventually-expired row behind forever.
    # A purge failure must never block the login itself.
    try:
        purge_expired(db_session)
    except Exception:
        log.warning("create_session: purge_expired failed", exc_info=True)
        # A failed DELETE aborts the transaction — clear it or the session
        # INSERT below would fail too and the login would 500.
        try:
            db_session.rollback()
        except Exception:
            pass

    db_session.execute(
        text("""
            INSERT INTO user_sessions
                (session_id, username, expires_at, csrf_token, ip_address, user_agent)
            VALUES (:sid, :user, :exp, :csrf, :ip, :ua)
        """),
        {
            "sid": session_id,
            "user": username,
            "exp": expires_at,
            "csrf": csrf_token,
            "ip": ip_address,
            "ua": (user_agent or "")[:512],
        },
    )
    db_session.execute(
        text("UPDATE users SET last_login_at = now() WHERE username = :u"),
        {"u": username},
    )
    db_session.commit()
    return session_id


def get_session(db_session, session_id: Optional[str]) -> Optional[dict]:
    """Look up a valid (non-expired) session.  Returns a dict or None."""
    if not session_id:
        return None
    from sqlalchemy import text
    row = db_session.execute(
        text("""
            SELECT s.session_id, s.username, s.expires_at, s.csrf_token,
                   u.role, u.is_active
            FROM user_sessions s
            JOIN users u ON s.username = u.username
            WHERE s.session_id = :sid
              AND s.expires_at > now()
              AND u.is_active = true
        """),
        {"sid": session_id},
    ).mappings().first()
    return dict(row) if row else None


def delete_session(db_session, session_id: str) -> None:
    """Delete a session on logout."""
    from sqlalchemy import text
    db_session.execute(
        text("DELETE FROM user_sessions WHERE session_id = :sid"),
        {"sid": session_id},
    )
    db_session.commit()


def purge_expired(db_session) -> int:
    """Delete all expired sessions.  Returns deleted count."""
    from sqlalchemy import text
    result = db_session.execute(
        text("DELETE FROM user_sessions WHERE expires_at <= now()")
    )
    db_session.commit()
    return result.rowcount


def get_user(db_session, username: str) -> Optional[dict]:
    """Return the user row dict or None."""
    from sqlalchemy import text
    row = db_session.execute(
        text("SELECT username, password_hash, role, is_active FROM users WHERE username = :u"),
        {"u": username},
    ).mappings().first()
    return dict(row) if row else None


def create_user(db_session, username: str, password: str, role: str = "analyst") -> None:
    """Insert a new user with an argon2id hashed password."""
    from sqlalchemy import text
    ph = hash_password(password)
    db_session.execute(
        text("""
            INSERT INTO users (username, password_hash, role, is_active)
            VALUES (:u, :h, :r, true)
        """),
        {"u": username, "h": ph, "r": role},
    )
    db_session.commit()


# ---------------------------------------------------------------------------
# Request decorator
# ---------------------------------------------------------------------------

def require_auth(f):
    """Route decorator: redirect to /login if the session is invalid."""
    @wraps(f)
    def wrapper(*args, **kwargs):
        from flask import request, redirect, url_for, g
        session_id = request.cookies.get(_COOKIE_NAME)
        sess = None
        if session_id and getattr(g, "db", None) is not None:
            sess = get_session(g.db, session_id)
        if not sess:
            return redirect(url_for("login.login_page"))
        g.session = sess
        g.username = sess["username"]
        g.csrf_token = sess["csrf_token"]
        return f(*args, **kwargs)
    return wrapper
