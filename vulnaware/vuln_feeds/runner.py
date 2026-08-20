"""FeedRunner — orchestrates all Phase 2 threat-intel feed loaders.

Usage from the worker container or a cron job::

    from vulnaware.config import load_settings
    from vulnaware.db.session import get_session_factory
    from vulnaware.vuln_feeds.runner import FeedRunner

    settings = load_settings()
    Session = get_session_factory(settings)
    with Session() as session:
        runner = FeedRunner(session, settings)
        results = runner.run_all()

Feeds are run in a fixed order (cheap/fast first).  Each feed runs in its
own try/except so a single feed failure does not abort the others.

Individual feeds can be run by name::

    runner.run_one("cisa_kev")

``run_due()`` runs only feeds whose cadence has elapsed since
``last_success_at``.  The scheduler (Phase 5) calls this.  A feed left
unhealthy by its last run (``status`` 'error'/'never_run', or ``is_stale``)
gets the shorter ``feeds.retry_minutes`` window instead of its full cadence;
``run_due(force_unhealthy=True)`` — the worker's startup job — retries such a
feed immediately, on every restart.

HOLD state is managed per-feed by ``BaseFeed._update_state()``.  After all
feeds run, ``runner.any_stale()`` returns ``True`` if any feed is stale.  The
Phase 3 prioritisation engine uses this to decide whether to HOLD scoring.
"""
from __future__ import annotations

import logging
from datetime import datetime, timezone
from typing import Optional

from vulnaware.vuln_feeds.base_feed import FeedRunResult

log = logging.getLogger("vulnaware.feeds.runner")

# Run order: cheapest/fastest feeds first
_FEED_ORDER = [
    "cisa_kev",
    "vulncheck_kev",
    "fstec_bdu",
    "vulncheck_nvd",    # last — largest dataset (357k rows)
]

def _feed_classes() -> dict:
    from vulnaware.vuln_feeds.cisa_kev import CisaKevFeed
    from vulnaware.vuln_feeds.vulncheck_kev import VulnCheckKevFeed
    from vulnaware.vuln_feeds.vulncheck_nvd import VulnCheckNvdFeed
    from vulnaware.vuln_feeds.fstec_bdu import FstecBduFeed
    return {
        "cisa_kev": CisaKevFeed,
        "vulncheck_kev": VulnCheckKevFeed,
        "vulncheck_nvd": VulnCheckNvdFeed,
        "fstec_bdu": FstecBduFeed,
    }


class FeedRunner:
    """Orchestrate all configured feed loaders."""

    def __init__(self, session, settings=None):
        self.session = session
        self.settings = settings

    def run_all(self) -> list[FeedRunResult]:
        """Run every enabled feed in priority order."""
        results = []
        for name in _FEED_ORDER:
            if not self._is_enabled(name):
                log.info("Feed disabled — skipping", extra={"feed": name})
                continue
            result = self._run_feed(name)
            results.append(result)
        return results

    def run_one(self, feed_name: str) -> FeedRunResult:
        """Run a single feed by name regardless of enabled flag."""
        classes = _feed_classes()
        if feed_name not in classes:
            raise ValueError(
                f"Unknown feed: {feed_name!r}. "
                f"Known feeds: {list(classes)}"
            )
        return self._run_feed(feed_name)

    def run_due(self, force_unhealthy: bool = False) -> list[FeedRunResult]:
        """Run feeds whose cadence has elapsed since last_success_at.

        ``force_unhealthy``: when True, a feed whose last run left it
        unhealthy (``status`` 'error'/'never_run', or ``is_stale``) runs
        immediately regardless of ``retry_minutes`` — the worker's startup
        pass sets this so a broken feed is retried on every restart rather
        than waiting out its own failed attempt's cooldown. A feed that is
        merely healthy-but-not-due (or degraded/skipped — see ``_is_due``)
        still waits its normal interval; this is not a full re-run.
        """
        results = []
        for name in _FEED_ORDER:
            if not self._is_enabled(name):
                continue
            due, status, remaining_minutes = self._due_check(
                name, force_unhealthy=force_unhealthy,
            )
            if not due:
                log.info(
                    "Feed not due yet — skipping",
                    extra={
                        "feed": name,
                        "status": status,
                        "next_due_in_minutes": (
                            round(remaining_minutes)
                            if remaining_minutes is not None else None
                        ),
                    },
                )
                continue
            results.append(self._run_feed(name))
        if not results:
            log.info("run_due: no feeds were due — nothing to run")
        return results

    def any_stale(self) -> bool:
        """Return True if any enabled feed has is_stale=True in feed_state."""
        from sqlalchemy import text
        enabled = [n for n in _FEED_ORDER if self._is_enabled(n)]
        if not enabled:
            return False
        placeholders = ", ".join(f":f{i}" for i in range(len(enabled)))
        params = {f"f{i}": name for i, name in enumerate(enabled)}
        row = self.session.execute(
            text(
                f"SELECT COUNT(*) FROM feed_state"
                f" WHERE feed_name IN ({placeholders}) AND is_stale = true"
            ),
            params,
        ).fetchone()
        return bool(row and row[0] > 0)

    def stale_feeds(self) -> list[str]:
        """Return names of enabled feeds that are currently stale."""
        from sqlalchemy import text
        enabled = [n for n in _FEED_ORDER if self._is_enabled(n)]
        if not enabled:
            return []
        placeholders = ", ".join(f":f{i}" for i in range(len(enabled)))
        params = {f"f{i}": name for i, name in enumerate(enabled)}
        rows = self.session.execute(
            text(
                f"SELECT feed_name FROM feed_state"
                f" WHERE feed_name IN ({placeholders}) AND is_stale = true"
            ),
            params,
        ).fetchall()
        return [r[0] for r in rows]

    # -- internal ----------------------------------------------------------

    def _run_feed(self, name: str) -> FeedRunResult:
        cls = _feed_classes()[name]
        feed = cls(self.session, self.settings)
        try:
            return feed.run()
        except Exception as exc:
            log.error(
                "Unexpected error running feed",
                extra={"feed": name, "error": str(exc)},
                exc_info=True,
            )
            # Clear any aborted transaction so the next feed in the loop
            # gets a usable session.
            try:
                self.session.rollback()
            except Exception:
                pass
            result = FeedRunResult(feed_name=name)
            result.error = f"{type(exc).__name__}: {exc}"
            result.finish()
            return result

    def _is_enabled(self, name: str) -> bool:
        key = f"feeds.{name}.enabled"
        if self.settings is None:
            return True
        from vulnaware.config import setting_truthy
        return setting_truthy(self.settings.get(key, True))

    def _is_due(self, name: str, force_unhealthy: bool = False) -> bool:
        """Return True when the feed's retry/cadence window has elapsed."""
        return self._due_check(name, force_unhealthy=force_unhealthy)[0]

    def _due_check(
        self, name: str, force_unhealthy: bool = False,
    ) -> tuple[bool, Optional[str], Optional[float]]:
        """Return ``(due, status, remaining_minutes)``.

        ``remaining_minutes`` is how much longer the feed must wait, or
        ``None`` when it is already due / has no prior run. Split out of
        ``_is_due`` so ``run_due()`` can log *why* a feed was skipped.
        """
        cadence_hours = None
        if self.settings:
            cadence_hours = self.settings.get(f"feeds.{name}.cadence_hours")
        if not cadence_hours:
            return True, None, None
        try:
            # A hand-edited config.yaml can hold cadence_hours: "6" — the
            # comparison below would raise and kill the whole run_due() pass.
            cadence_hours = float(cadence_hours)
        except (TypeError, ValueError):
            log.warning(
                "Invalid cadence_hours — treating feed as due",
                extra={"feed": name, "value": repr(cadence_hours)},
            )
            return True, None, None

        from sqlalchemy import text
        row = self.session.execute(
            text(
                "SELECT last_success_at, last_attempt_at, status, is_stale"
                " FROM feed_state WHERE feed_name = :name"
            ),
            {"name": name},
        ).fetchone()
        if not row:
            return True, None, None

        last_success_at, last_attempt_at, status, is_stale = row

        # A feed left 'error'/'never_run'/stale by its last run gets its own,
        # much shorter retry window (feeds.retry_minutes) instead of the full
        # per-feed cadence_hours — otherwise the failed attempt's own fresh
        # last_attempt_at (see base_feed._update_state's error branch) blocks
        # its own recovery for up to cadence_hours. 'degraded' and 'skipped'
        # are deliberately NOT unhealthy here: both keep is_stale=false and
        # neither will fix itself by retrying sooner — a degraded catalogue
        # (partial/empty upstream) would just re-download a multi-GB archive
        # every retry_minutes for as long as upstream stayed broken (this is
        # the exact regression the cadence-on-last_attempt_at fix below
        # already guards against for the normal case), and a skip (missing
        # API token / no entitlement) is a config gap, not a transient fault.
        unhealthy = bool(is_stale) or status in ("never_run", "error")
        if unhealthy:
            if force_unhealthy:
                return True, status, None
            retry_minutes = None
            if self.settings:
                retry_minutes = self.settings.get("feeds.retry_minutes")
            try:
                threshold_hours = float(retry_minutes) / 60.0 if retry_minutes else 0.5
            except (TypeError, ValueError):
                threshold_hours = 0.5
        else:
            threshold_hours = cadence_hours

        # A degraded run deliberately does NOT advance last_success_at (that is
        # what stops a broken catalogue latching a false success), so gating on
        # it alone made a broken feed due on every tick: vulncheck_nvd re-
        # downloaded and re-extracted a multi-GB archive on each 6-hour tick
        # for as long as upstream stayed broken. The attempt stamp holds the
        # cadence while the success stamp stays honest.
        stamps = [s for s in (last_success_at, last_attempt_at) if s is not None]
        if not stamps:
            return True, status, None

        now = datetime.now(timezone.utc)
        remaining = None
        for stamp in stamps:
            if stamp.tzinfo is None:
                stamp = stamp.replace(tzinfo=timezone.utc)
            elapsed_hours = (now - stamp).total_seconds() / 3600
            if elapsed_hours < threshold_hours:
                wait = (threshold_hours - elapsed_hours) * 60
                remaining = wait if remaining is None else max(remaining, wait)
        if remaining is not None:
            return False, status, remaining
        return True, status, None
