"""PostgreSQL advisory-lock based overlap guard for scheduled jobs.

Each job acquires a session-level advisory lock before running.  If the lock
is already held (another instance is running), the job skips gracefully.

Advisory lock key = hashtext(job_name) interpreted as a 64-bit integer split
into two 32-bit halves (Postgres pg_try_advisory_lock signature requires two
int4 args or one int8).  We use pg_try_advisory_lock(int8) via cast.

All SA imports are lazy so this module is importable on Python 3.7 without SA.
"""
from __future__ import annotations

import hashlib
import logging
import struct
from contextlib import contextmanager
from typing import Optional

log = logging.getLogger("vulnaware.scheduling.overlap_guard")

_LOCK_NAMESPACE = 0xAB1E_0000  # namespace prefix, fits in int4


def _job_lock_key(job_name: str) -> int:
    """Deterministic int64 lock key from job name.  Stable across restarts."""
    digest = hashlib.sha256(job_name.encode()).digest()[:8]
    val = struct.unpack(">q", digest)[0]  # signed int64, big-endian
    return val


@contextmanager
def advisory_lock(db_session, job_name: str):
    """Context manager: acquire PG advisory lock or skip if busy.

    Yields ``True`` if lock acquired (run the job), ``False`` if busy **or if
    the lock could not be checked at all** (skip).  Lock is automatically
    released when the context exits.

    The lock is taken on a *dedicated* connection (not through the ORM
    session): session-level advisory locks live on the DB connection, and a
    ``session.commit()`` inside the job would return the session's pooled
    connection — with the lock still on it — to the pool, so the release
    could land on a different connection and the lock would leak, leaving
    every future run skipped as "busy".  The dedicated connection is held
    open for the whole context and closed in ``finally``.
    """
    from sqlalchemy import text
    key = _job_lock_key(job_name)
    conn = None
    try:
        engine = db_session.get_bind()
        conn = engine.connect()
        row = conn.execute(
            text("SELECT pg_try_advisory_lock(:key)"),
            {"key": key},
        ).scalar()
        acquired = bool(row)
        # End the transaction SQLAlchemy autobegan on that execute.  Without
        # this the connection sits "idle in transaction" for the whole job —
        # minutes for an import — which pins xmin cluster-wide so autovacuum
        # cannot reclaim dead tuples from findings/finding_state while any job
        # runs, and a job runs every few minutes.  Worse, a server with
        # idle_in_transaction_session_timeout set would terminate the backend
        # mid-job and release the session-level lock while the job is still
        # going, silently defeating the guard.  The advisory lock is
        # session-scoped, so committing does not drop it.
        conn.commit()
    except Exception as exc:
        log.warning(
            "advisory_lock: could not check lock for %s — skipping this tick: %s",
            job_name, exc,
        )
        if conn is not None:
            try:
                conn.close()
            except Exception:
                pass
            conn = None
        # Fail CLOSED.  Proceeding unguarded here failed open at the worst
        # possible moment: a pool exhaustion or connection blip is exactly when
        # a previous long run is still going, so this is when overlap is most
        # likely, not least.  Two concurrent ScannerImportRunners are not
        # benign — the reconcile deletes findings whose last_seen < run_start,
        # so the slower run can delete rows the faster one just wrote.
        # Jobs re-run every few minutes, so a skipped tick costs nothing.
        acquired = False

    try:
        yield acquired
    finally:
        if conn is not None:
            if acquired:
                try:
                    conn.execute(
                        text("SELECT pg_advisory_unlock(:key)"),
                        {"key": key},
                    )
                except Exception as exc:
                    log.warning("advisory_lock: release failed for %s: %s",
                                job_name, exc)
                    # Make sure the pooled connection doesn't come back
                    # still holding the session-level lock.
                    try:
                        conn.invalidate()
                    except Exception:
                        pass
            try:
                conn.close()
            except Exception:
                pass


def job_lock_key_for_test(job_name: str) -> int:
    """Exported for testing — returns the lock key for a given job name."""
    return _job_lock_key(job_name)
