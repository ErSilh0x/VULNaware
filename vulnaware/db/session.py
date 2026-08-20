"""Engine and session factory for Vulnaware.

Usage::

    from vulnaware.config import load_settings
    from vulnaware.db.session import get_engine, get_session_factory

    settings = load_settings()
    engine  = get_engine(settings)
    Session = get_session_factory(settings)

    with Session() as session:
        session.add(some_model)
        session.commit()

Engines are cached per database URL: scheduled jobs and dashboard requests
each open short-lived Sessions, and creating a fresh Engine (with its own
connection pool) per call would leak Postgres connections until GC.  Tests
that need isolation can call :func:`dispose_engines` between cases.
"""
from __future__ import annotations

import threading
from typing import Optional

from sqlalchemy import create_engine
from sqlalchemy.engine import Engine
from sqlalchemy.orm import sessionmaker, Session

from vulnaware.config import Settings

# One Engine (= one connection pool) per database URL for the process
# lifetime.  Keyed by URL so tests pointing at another DB get their own.
# The lock matters at worker startup: every job fires immediately
# (next_run_time=now) on the thread pool, and an unguarded first call
# would build one connection pool per racing thread.
_ENGINE_CACHE: dict[str, Engine] = {}
_ENGINE_LOCK = threading.Lock()


def get_engine(settings: Settings, *, echo: bool = False) -> Engine:
    """Return the process-wide SQLAlchemy Engine for *settings*' database URL.

    The engine is created on first use and cached; subsequent calls with the
    same URL return the same engine (``echo`` only applies on first creation).

    Args:
        settings: Loaded :class:`~vulnaware.config.Settings`.
        echo:     When ``True`` SQLAlchemy logs every SQL statement (debug only).

    Returns:
        A psycopg3-backed engine connected to the configured Postgres database.
    """
    url = settings.database_url()
    with _ENGINE_LOCK:
        engine = _ENGINE_CACHE.get(url)
        if engine is None:
            engine = create_engine(
                url,
                echo=echo,
                pool_pre_ping=True,           # detect stale connections silently
                pool_size=5,
                max_overflow=10,
            )
            _ENGINE_CACHE[url] = engine
    return engine


def dispose_engines() -> None:
    """Dispose and forget all cached engines (test isolation / shutdown)."""
    for engine in _ENGINE_CACHE.values():
        try:
            engine.dispose()
        except Exception:
            pass
    _ENGINE_CACHE.clear()


def get_session_factory(
    settings: Settings,
    engine: Optional[Engine] = None,
    *,
    echo: bool = False,
) -> sessionmaker[Session]:
    """Return a :class:`~sqlalchemy.orm.sessionmaker` bound to *engine*.

    If *engine* is not provided one is created from *settings*.
    """
    if engine is None:
        engine = get_engine(settings, echo=echo)
    return sessionmaker(engine, expire_on_commit=False)


def get_session(settings: Settings) -> Session:
    """Open and return a single SQLAlchemy :class:`~sqlalchemy.orm.Session`.

    Callers must close the session themselves (``session.close()``).
    The dashboard uses this for per-request sessions torn down in teardown.
    """
    factory = get_session_factory(settings)
    return factory()
