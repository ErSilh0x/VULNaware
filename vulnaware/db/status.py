"""Database readiness checks for first-run setup.

The dashboard must distinguish three states so it can tell an operator what to
do instead of returning a bare 500:

    OK               — reachable and migrated
    UNREACHABLE      — Postgres is down / wrong host / bad credentials
    NOT_INITIALISED  — Postgres answers, but `db init` has never been run

Both failure states are ordinary first-run conditions, and both used to surface
as an Internal Server Error: ``create_engine`` and ``Session()`` are lazy, so
nothing connects until the first query runs inside a request handler.

Usage::

    from vulnaware.db.status import DbState, cached_state

    if cached_state(settings) is not DbState.OK:
        ...   # render the setup page

All SQLAlchemy imports are lazy, matching vulnaware.dashboard.auth.
"""
from __future__ import annotations

import enum
import logging
import threading
import time
from typing import Optional

log = logging.getLogger("vulnaware.db.status")

# Postgres SQLSTATE for "relation does not exist".
_UNDEFINED_TABLE = "42P01"

# Table probed to decide whether the schema exists. This is what login reads
# (vulnaware.dashboard.auth.get_user), so its absence is exactly the failure
# an operator hits when signing in before `db init`.
_PROBE_TABLE = "users"

# While the database is not OK, re-probe at most this often so a down server
# is not hammered once per request.
_RECHECK_SECONDS = 10.0


class DbState(enum.Enum):
    """Readiness of the configured database."""

    OK = "ok"
    UNREACHABLE = "unreachable"
    NOT_INITIALISED = "not_initialised"


def check_state(settings) -> DbState:
    """Probe the database and return its :class:`DbState`.

    Opens a real connection, so callers on a request path should prefer
    :func:`cached_state`.
    """
    from sqlalchemy import inspect, text
    from sqlalchemy.exc import SQLAlchemyError

    from vulnaware.db.session import get_engine

    try:
        engine = get_engine(settings)
        with engine.connect() as conn:
            conn.execute(text("SELECT 1"))
            has_table = inspect(conn).has_table(_PROBE_TABLE)
    except SQLAlchemyError as exc:
        log.debug("database unreachable: %s", exc)
        return DbState.UNREACHABLE
    except Exception as exc:
        # Bad URL, missing driver, DNS failure — all mean "can't use the DB",
        # and none of them should escape as a 500.
        log.debug("database probe failed: %s", exc)
        return DbState.UNREACHABLE

    return DbState.OK if has_table else DbState.NOT_INITIALISED


def classify_exception(exc: BaseException) -> Optional[DbState]:
    """Map a raised SQLAlchemy error to a :class:`DbState`, or None.

    None means "not a setup problem" — the caller should let the error
    propagate rather than dressing a genuine bug up as a tidy setup page.
    """
    try:
        from sqlalchemy.exc import OperationalError, ProgrammingError
    except ImportError:      # pragma: no cover - SQLAlchemy always installed
        return None

    if isinstance(exc, OperationalError):
        return DbState.UNREACHABLE

    if isinstance(exc, ProgrammingError):
        sqlstate = getattr(getattr(exc, "orig", None), "sqlstate", None)
        if sqlstate == _UNDEFINED_TABLE:
            return DbState.NOT_INITIALISED
        if sqlstate is None and "does not exist" in str(exc).lower():
            # Driver did not expose a SQLSTATE — fall back to the message so
            # the page still appears rather than 500ing.
            return DbState.NOT_INITIALISED
        return None

    return None


# ---------------------------------------------------------------------------
# Cached probing
# ---------------------------------------------------------------------------

_lock = threading.Lock()
_cached: Optional[DbState] = None
_checked_at: float = 0.0


def cached_state(settings) -> DbState:
    """Return the database state, probing at most once per _RECHECK_SECONDS.

    Once OK has been observed it is cached for the process lifetime: a
    migrated schema does not un-migrate, so the steady-state request path
    costs nothing.  Transient outages after that point are caught by the
    error handlers instead.
    """
    global _cached, _checked_at

    with _lock:
        if _cached is DbState.OK:
            return DbState.OK
        now = time.monotonic()
        if _cached is not None and (now - _checked_at) < _RECHECK_SECONDS:
            return _cached

    state = check_state(settings)

    with _lock:
        _cached = state
        _checked_at = time.monotonic()
    return state


def reset_cache() -> None:
    """Forget the cached state (tests, and after a successful `db init`)."""
    global _cached, _checked_at
    with _lock:
        _cached = None
        _checked_at = 0.0
