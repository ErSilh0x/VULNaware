"""Base class for all Vulnaware threat-intelligence feed loaders.

Every concrete feed inherits :class:`BaseFeed` and implements ``_run()``.
``run()`` wraps ``_run()`` with:
  - FeedState update (last_attempt_at, status, is_stale, last_success_at)
  - Structured logging at start, success, and error
  - File-hash check (skip processing when cached file is unchanged)
  - HTTP download helper (urllib, no extra dependency)
  - Batch upsert helper (pg INSERT ... ON CONFLICT DO UPDATE)

The HOLD mechanism lives entirely in ``feed_state.is_stale``.  When a feed
fails, ``is_stale`` is set to ``True``; the Phase 3 prioritisation engine
will not use that feed's data for scoring until the next successful run.
"""
from __future__ import annotations

import gzip
import hashlib
import json
import logging
import ssl
import tempfile
import urllib.error
import urllib.request

from vulnaware import net_proxy
import zipfile
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional, Sequence

log = logging.getLogger("vulnaware.feeds")

_BATCH_SIZE = 500  # rows per INSERT ... ON CONFLICT statement


class FeedConfigError(Exception):
    """Raised when a feed cannot run due to missing/invalid configuration.

    Caught by ``_run()`` implementations and turned into ``is_skipped = True``
    (a config gap, not a HOLD-triggering failure).
    """


class FeedSkip(Exception):
    """Raised when a feed source itself signals "nothing to do this run".

    E.g. VulnCheck returning HTTP 402/403 for an index the account doesn't
    have an entitlement for. Also turned into ``is_skipped = True``.
    """


def _dedup_rows(
    rows: Sequence[dict[str, Any]], key: "str | Sequence[str]",
) -> list[dict[str, Any]]:
    """Drop rows whose *key* value(s) already appeared — the last occurrence
    wins, and rows keep the order of each key's first appearance.

    *key* is a single column name or a sequence of column names (matching a
    composite conflict target such as kev_entries' ``(cve, source)``)."""
    keys = (key,) if isinstance(key, str) else tuple(key)
    seen: dict[Any, dict[str, Any]] = {}
    for row in rows:
        seen[tuple(row.get(k) for k in keys)] = row
    return list(seen.values())


# ---------------------------------------------------------------------------
# Result dataclass
# ---------------------------------------------------------------------------

@dataclass
class FeedRunResult:
    """Outcome of one feed run."""

    feed_name: str
    rows_processed: int = 0
    rows_upserted: int = 0
    started_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    finished_at: Optional[datetime] = None
    elapsed_seconds: Optional[float] = None
    error: Optional[str] = None
    is_skipped: bool = False  # True when file hash unchanged since last run
    # Set (with a human-readable reason) for config/entitlement skips —
    # the feed never fetched anything, so feed_state must not report a
    # success.  Stays None for hash-unchanged skips (those ARE successes).
    skip_reason: Optional[str] = None
    # Set when a run completed cleanly but produced nothing usable — an
    # upstream that answered with valid JSON and an empty catalog.  Distinct
    # from skip_reason (the feed DID fetch) and from error (nothing raised).
    degraded_reason: Optional[str] = None
    file_hash: Optional[str] = None

    def finish(self) -> "FeedRunResult":
        self.finished_at = datetime.now(timezone.utc)
        self.elapsed_seconds = (
            (self.finished_at - self.started_at).total_seconds()
        )
        return self

    def summary(self) -> str:
        if self.error:
            status = "error"
        elif self.is_skipped:
            status = "skipped"
        elif self.degraded_reason:
            status = "degraded"
        else:
            status = "ok"
        # elapsed_seconds is None until finish() — summary() is also logged
        # mid-run, and formatting None would raise (and fail the whole run).
        elapsed = (
            f"{self.elapsed_seconds:.1f}s"
            if self.elapsed_seconds is not None else "-"
        )
        return (
            f"feed={self.feed_name} status={status}"
            f" processed={self.rows_processed} upserted={self.rows_upserted}"
            f" elapsed={elapsed}"
            + (f" error={self.error!r}" if self.error else "")
        )


# ---------------------------------------------------------------------------
# Base class
# ---------------------------------------------------------------------------

class BaseFeed(ABC):
    """Abstract base for all feed loaders.

    Subclasses must set ``feed_name`` (must match the pk in ``feed_state``)
    and implement ``_run(result)``.
    """

    feed_name: str = "unknown"

    def __init__(self, session, settings=None):
        self.session = session
        self.settings = settings

    # -- public entry point ------------------------------------------------

    def run(self) -> FeedRunResult:
        """Execute the feed: download/parse/upsert, update FeedState."""
        result = FeedRunResult(feed_name=self.feed_name)
        log.info(
            "Feed run starting",
            extra={"feed": self.feed_name},
        )
        self._touch_attempt()
        try:
            self._run(result)
            self._flag_empty_catalog(result)
            self._update_state(result, ok=True)
            log.info("Feed run complete", extra={"feed": self.feed_name,
                                                  "summary": result.summary()})
        except Exception as exc:
            result.error = f"{type(exc).__name__}: {exc}"
            # The failure may have aborted the transaction (e.g. a bad
            # upsert); roll back first or the feed_state UPDATE below would
            # itself fail and the feed would never be marked stale.
            try:
                self.session.rollback()
            except Exception:
                log.warning("Rollback after feed failure failed",
                            extra={"feed": self.feed_name})
            self._update_state(result, ok=False)
            log.error(
                "Feed run failed",
                extra={"feed": self.feed_name, "error": result.error},
                exc_info=True,
            )
        finally:
            result.finish()
        return result

    # -- abstract ----------------------------------------------------------

    @abstractmethod
    def _run(self, result: FeedRunResult) -> None:
        """Subclass implements: download/parse/upsert, update result fields."""

    # -- health -------------------------------------------------------------

    @staticmethod
    def _flag_empty_catalog(result: FeedRunResult) -> None:
        """Mark a run that completed cleanly but parsed nothing as degraded.

        An upstream serving valid JSON with an empty catalog — a partial
        deploy, a CDN error page, a schema change — raises nothing, upserts
        nothing, and used to record status='ok' with a fresh last_success_at.
        Scoring survives it (upserts never delete, so existing rows keep
        working), but the feed then stops updating while every health surface
        says it is fine.  The scanner importer refuses to reconcile on a
        zero-finding run for the same reason; this is the feeds' equivalent.

        Deliberately NOT applied to either skip: a hash-unchanged skip really
        is a success (nothing changed upstream), and a config/entitlement skip
        already has its own honest branch in _update_state.
        """
        if result.is_skipped or result.skip_reason or result.error:
            return
        if result.rows_processed == 0:
            result.degraded_reason = (
                "upstream returned an empty catalog (0 entries parsed) — "
                "previously stored data is retained and still scores"
            )

    # -- FeedState helpers -------------------------------------------------

    def _touch_attempt(self) -> None:
        """Record last_attempt_at on the feed_state row (idempotent)."""
        from sqlalchemy import text
        now = datetime.now(timezone.utc)
        self.session.execute(
            text(
                "UPDATE feed_state"
                " SET last_attempt_at = :now, updated_at = :now"
                " WHERE feed_name = :name"
            ),
            {"now": now, "name": self.feed_name},
        )
        self.session.flush()

    def _update_state(self, result: FeedRunResult, ok: bool) -> None:
        from sqlalchemy import text
        now = datetime.now(timezone.utc)
        if ok and result.is_skipped and result.skip_reason:
            # Config/entitlement skip: nothing was fetched.  Keep
            # is_stale=false (a config gap is not a HOLD-triggering
            # failure) but report honest health: status='skipped' with the
            # reason, and do NOT advance last_success_at — a success that
            # never happened must not show up in monitoring.
            self.session.execute(
                text(
                    "UPDATE feed_state SET"
                    " status = 'skipped',"
                    " is_stale = false,"
                    " message = :msg,"
                    " updated_at = :now"
                    " WHERE feed_name = :name"
                ),
                {"now": now, "name": self.feed_name,
                 "msg": result.skip_reason[:500]},
            )
        elif ok and result.degraded_reason:
            # Honest health, no HOLD.  is_stale stays false so scoring is
            # untouched — the stored rows are still good — but last_success_at
            # does NOT advance, because this was not a success.
            #
            # last_file_hash does not advance either, and that part is
            # load-bearing: storing the empty file's hash would make the next
            # run's unchanged-check match, skip the parse, and latch the feed
            # into a permanent silent "success" it could never leave.
            self.session.execute(
                text(
                    "UPDATE feed_state SET"
                    " status = 'degraded',"
                    " is_stale = false,"
                    " message = :msg,"
                    " updated_at = :now"
                    " WHERE feed_name = :name"
                ),
                {"now": now, "name": self.feed_name,
                 "msg": result.degraded_reason[:500]},
            )
        elif ok:
            self.session.execute(
                text(
                    "UPDATE feed_state SET"
                    " status = 'ok',"
                    " is_stale = false,"
                    " last_success_at = :now,"
                    # COALESCE: a skip path with no file hash (e.g. missing
                    # API token → FeedConfigError skip) must not wipe the
                    # stored hash, or the next real run re-parses everything.
                    " last_file_hash = COALESCE(:fhash, last_file_hash),"
                    " message = NULL,"
                    " updated_at = :now"
                    " WHERE feed_name = :name"
                ),
                {"now": now, "name": self.feed_name,
                 "fhash": result.file_hash},
            )
        else:
            self.session.execute(
                text(
                    "UPDATE feed_state SET"
                    " status = 'error',"
                    " is_stale = true,"
                    " message = :msg,"
                    # Re-set here: run() rolled back before calling us, which
                    # discarded _touch_attempt()'s flushed (uncommitted)
                    # UPDATE — without this a persistently-failing feed shows
                    # the last *successful* run as its last attempt.
                    " last_attempt_at = :now,"
                    " updated_at = :now"
                    " WHERE feed_name = :name"
                ),
                {"now": now, "name": self.feed_name,
                 "msg": (result.error or "unknown error")[:500]},
            )
        self.session.commit()

    def _last_file_hash(self) -> Optional[str]:
        """Return the last_file_hash stored for this feed, or None."""
        from sqlalchemy import text
        row = self.session.execute(
            text("SELECT last_file_hash FROM feed_state WHERE feed_name = :name"),
            {"name": self.feed_name},
        ).fetchone()
        if row and row[0]:
            return row[0]
        return None

    # -- file utilities ----------------------------------------------------

    @staticmethod
    def _file_hash(path: Path) -> str:
        """SHA-256 hex digest of *path* contents."""
        h = hashlib.sha256()
        with open(path, "rb") as fh:
            for chunk in iter(lambda: fh.read(65536), b""):
                h.update(chunk)
        return h.hexdigest()

    @staticmethod
    def _dir_hash(directory: Path, pattern: str = "*.json.gz") -> str:
        """SHA-256 of (name, size, content digest) for all matching files.

        Used by NVD++ to detect whether any bulk file changed.  Must be
        content-based, NOT mtime-based: the download path rmtree's and
        re-extracts the archive every run, so mtimes are always fresh and
        an mtime hash would never match ``last_file_hash`` — defeating the
        skip-parse optimization and re-parsing ~357k rows each run.
        Streaming ~181 gz files costs seconds by comparison.
        """
        h = hashlib.sha256()
        for p in sorted(directory.glob(pattern)):
            fh_digest = hashlib.sha256()
            with open(p, "rb") as fh:
                for chunk in iter(lambda: fh.read(65536), b""):
                    fh_digest.update(chunk)
            size = p.stat().st_size
            h.update(f"{p.name}\x00{size}\x00{fh_digest.hexdigest()}\n".encode())
        return h.hexdigest()

    def _download_url(self, url: str, dest: Path, timeout: int = 60) -> None:
        """Download *url* to *dest* atomically (via temp file + rename).

        Raises on HTTP error, timeout, or SSL failure.  Caller should catch
        and let ``run()`` route to the error branch.
        """
        dest.parent.mkdir(parents=True, exist_ok=True)
        ctx = ssl.create_default_context()
        opener = net_proxy.build_opener(self.settings, "feeds", ssl_context=ctx)
        req = urllib.request.Request(
            url,
            headers={"User-Agent": "Vulnaware/1.0 (vulnerability-management)"},
        )
        tmp_fd, tmp_path = tempfile.mkstemp(dir=dest.parent)
        try:
            # Adopt the fd BEFORE opening the connection: if urlopen raises
            # first (DNS/TLS/timeout — the common failure), a bare tmp_fd
            # would leak on every retry in the long-running worker.
            with open(tmp_fd, "wb") as fh:
                with opener.open(req, timeout=timeout) as resp:
                    while True:
                        chunk = resp.read(65536)
                        if not chunk:
                            break
                        fh.write(chunk)
            Path(tmp_path).rename(dest)
        except Exception:
            try:
                Path(tmp_path).unlink()
            except OSError:
                pass
            raise

    def _http_get_json(
        self, url: str, headers: Optional[dict] = None, timeout: int = 60,
    ) -> Any:
        """GET *url* and parse the response body as JSON.

        On an HTTP error, re-raises ``urllib.error.HTTPError`` (has a ``.code``
        attribute) so callers can branch on status codes such as 402/403.
        """
        req = urllib.request.Request(
            url,
            headers={
                "User-Agent": "Vulnaware/1.0 (vulnerability-management)",
                **(headers or {}),
            },
        )
        ctx = ssl.create_default_context()
        opener = net_proxy.build_opener(self.settings, "feeds", ssl_context=ctx)
        with opener.open(req, timeout=timeout) as resp:
            return json.loads(resp.read())

    @staticmethod
    def _extract_zip(archive: Path, dest: Path) -> None:
        """Extract *archive* into *dest*, creating *dest* if needed."""
        dest.mkdir(parents=True, exist_ok=True)
        with zipfile.ZipFile(archive) as zf:
            zf.extractall(dest)

    # -- DB upsert helper --------------------------------------------------

    def _batch_upsert(
        self,
        table: Any,
        rows: Sequence[dict[str, Any]],
        conflict_col: "str | Sequence[str]",
        update_cols: Sequence[str],
        batch_size: int = _BATCH_SIZE,
    ) -> int:
        """INSERT … ON CONFLICT (*conflict_col*) DO UPDATE.

        *conflict_col* is a single column name or a sequence of column names
        for composite conflict targets (e.g. kev_entries' ``(cve, source)``).

        Rows sharing a conflict-key value are deduplicated first (last one
        wins): Postgres rejects a single INSERT … ON CONFLICT DO UPDATE that
        touches the same row twice, and real feed data does contain
        duplicates (e.g. two VulnCheck KEV entries listing the same CVE).

        Returns total rows sent (inserted + updated); does not distinguish
        the two since that would require a pre-SELECT or RETURNING parse.
        """
        from sqlalchemy.dialects.postgresql import insert as pg_insert
        if not rows:
            return 0
        conflict_cols = (
            [conflict_col] if isinstance(conflict_col, str) else list(conflict_col)
        )
        # Clamp BEFORE dedup, not after: truncation can collapse two distinct
        # conflict keys into one ("<30 chars>-1" / "<30 chars>-2"), and a single
        # INSERT … ON CONFLICT DO UPDATE that touches the same row twice is
        # rejected by Postgres ("cannot affect row a second time") — aborting
        # the very feed run the clamp exists to protect.  Deduping the clamped
        # values makes dedup see exactly what Postgres will.
        rows = self._clamp_to_column_limits(table, rows)
        deduped = _dedup_rows(rows, conflict_cols)
        if len(deduped) != len(rows):
            log.debug(
                "Dropped duplicate rows before upsert",
                extra={"feed": self.feed_name,
                       "duplicates": len(rows) - len(deduped),
                       "conflict_col": conflict_cols},
            )
            rows = deduped
        total = 0
        for i in range(0, len(rows), batch_size):
            batch = rows[i : i + batch_size]
            stmt = pg_insert(table).values(batch)
            stmt = stmt.on_conflict_do_update(
                index_elements=conflict_cols,
                set_={c: stmt.excluded[c] for c in update_cols},
            )
            r = self.session.execute(stmt)
            total += r.rowcount
        return total

    def _clamp_to_column_limits(
        self,
        table: Any,
        rows: "Sequence[dict[str, Any]]",
    ) -> "list[dict[str, Any]]":
        """Truncate string values that exceed their column's declared length.

        A safety net, not a substitute for correct mapping: an upstream field
        that unexpectedly grows (FSTEC BDU's cve_id turned out to be a 4,376-
        character reference list) would otherwise raise
        StringDataRightTruncation and abort the entire feed run, marking the
        feed stale and putting dependent findings on HOLD.  Losing the tail of
        one value is strictly better than losing the whole run.

        Only VARCHAR-style columns with a declared length are affected; Text,
        arrays, numbers and None pass through untouched.  Warns once per
        column per call — a bad field can affect thousands of rows, and one
        log line each would bury everything else.
        """
        limits = {}
        for col in table.columns:
            length = getattr(col.type, "length", None)
            if isinstance(length, int) and length > 0:
                limits[col.name] = length
        if not limits:
            return list(rows)

        warned: set[str] = set()
        out = []
        for row in rows:
            new_row = row
            for name, limit in limits.items():
                value = row.get(name)
                if isinstance(value, str) and len(value) > limit:
                    if new_row is row:
                        new_row = dict(row)
                    new_row[name] = value[:limit]
                    if name not in warned:
                        warned.add(name)
                        log.warning(
                            "Truncated over-length value to fit column",
                            extra={"feed": self.feed_name, "column": name,
                                   "limit": limit, "actual": len(value)},
                        )
            out.append(new_row)
        return out

    # -- JSON helpers ------------------------------------------------------

    @staticmethod
    def _load_json(path: Path) -> Any:
        with open(path, encoding="utf-8") as fh:
            return json.load(fh)

    @staticmethod
    def _load_gz_json(path: Path) -> Any:
        with gzip.open(path, "rt", encoding="utf-8") as fh:
            return json.load(fh)
