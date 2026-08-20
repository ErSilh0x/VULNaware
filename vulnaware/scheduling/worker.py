"""APScheduler worker — runs the Vulnaware pipeline on a cron schedule.

Architecture
------------
- One ``BlockingScheduler`` per worker container process.
- Jobs run in a ThreadPoolExecutor (I/O-bound, not CPU-bound).
- Each job opens its own DB session and releases it on completion.
- ``max_instances=1`` + ``coalesce=True`` per job prevents pile-up.
- PostgreSQL advisory locks (overlap_guard.py) add belt-and-suspenders safety.

Schedule (from config.yaml)
---------------------------
- Scanner import: every ``scheduling.scanner_import_interval_minutes`` minutes (default 5).
- Feeds:          every ``feeds.<name>.cadence_hours`` hours per enabled feed.
- Prioritise:     every ``scheduling.prioritise_interval_minutes`` minutes (default 60).
- Notify:         every ``scheduling.notify_interval_hours`` hours (default 1).
- ITSM:           every ``scheduling.itsm_interval_hours`` hours (default 4); skips if disabled.

The last two are registered only when ``mode`` is ``auto``.  Under
``mode: manual`` nothing is dispatched on a timer — the analyst sends from the
dashboard's vulnerability card — while the first three run exactly as they do
in auto mode, so scoring and the ranked queue stay current.

All times are in ``timezone`` (default UTC) — the same setting that drives log
timestamps and every rendered timestamp.

Usage::

    from vulnaware.scheduling.worker import start
    from vulnaware.config import load_settings
    start(load_settings())
"""
from __future__ import annotations

import logging
import signal
import sys
from datetime import datetime, timedelta, timezone
from typing import Optional

log = logging.getLogger("vulnaware.scheduling.worker")

_DEFAULT_SCANNER_INTERVAL_MIN = 5
_DEFAULT_PRIORITISE_INTERVAL_MIN = 60
_DEFAULT_NOTIFY_INTERVAL_H = 1
_DEFAULT_ITSM_INTERVAL_H = 4


def _get(settings, key: str, default):
    if settings is None:
        return default
    val = settings.get(key, default)
    return val if val is not None else default


def _get_int(settings, key: str, default: int) -> int:
    """Read a positive interval setting, falling back to *default*.

    Every value here becomes an APScheduler interval, and APScheduler does NOT
    reject a non-positive one: ``hours=0`` is silently reinterpreted as a
    *one-second* interval, and a negative value yields a negative timedelta.
    Either turns a scheduled job into a tight loop that opens a DB session and
    contends for an advisory lock every tick.  config.py's _v_int_positive
    guards the run_config.py path, but a hand-edited config.yaml bypasses
    validation entirely — so clamp here too.
    """
    try:
        value = int(_get(settings, key, default))
    except (TypeError, ValueError):
        log.warning("Invalid %s — using default %d", key, default)
        return default
    if value < 1:
        log.warning(
            "%s=%d is not a positive interval — using default %d",
            key, value, default,
        )
        return default
    return value


def _build_scheduler(settings):
    """Lazy import APScheduler and construct a BlockingScheduler."""
    from apscheduler.schedulers.blocking import BlockingScheduler
    from apscheduler.executors.pool import ThreadPoolExecutor

    from vulnaware.logging_setup import resolve_tz

    # resolve_tz, not the raw string: APScheduler raises ZoneInfoNotFoundError
    # on an unknown name, which would kill the worker at startup over a typo in
    # a hand-edited config.yaml.  The console validator only guards `set`.
    # Falling back to UTC keeps the pipeline running — cron drifts by the
    # offset, which is visible and recoverable; a dead worker is neither.
    tz = resolve_tz(_get(settings, "timezone", "UTC"))
    executors = {"default": ThreadPoolExecutor(max_workers=4)}
    job_defaults = {
        "coalesce": True,
        "max_instances": 1,
        "misfire_grace_time": 300,
    }
    scheduler = BlockingScheduler(
        executors=executors,
        job_defaults=job_defaults,
        timezone=tz,
    )
    return scheduler


def _add_jobs(scheduler, settings) -> None:
    """Register all pipeline jobs on the scheduler."""
    from vulnaware.scheduling.jobs import (
        job_import_scanner,
        job_run_feeds,
        job_prioritise,
        job_notify,
        job_itsm,
    )

    # Interval triggers fire only after the first full interval has elapsed;
    # without an explicit next_run_time the pipeline would sit idle for hours
    # after every worker (re)start (feeds: min cadence, prioritise: 60 min).
    #
    # Staggered rather than all at once: the jobs hold *per-job* advisory locks
    # (job:import_scanner, job:notify, …), which do not exclude each other, and
    # the executor runs four at a time.  Firing them simultaneously let the
    # importer's escalation reset (telegram_sent = false) commit after a
    # concurrent notify had committed its sent-mark, wiping it and re-sending
    # the card next tick — duplicate notifications on every restart.  The
    # offsets run the pipeline in dependency order instead, while keeping the
    # "everything runs once on start" behaviour the README relies on.
    #
    # Feeds get an extra one-shot job on top of this (see below): a feed left
    # 'error'/stale by its last run should retry on every restart, not wait
    # out cadence_hours — but a *healthy* feed must not be force-run just
    # because the worker restarted (see FeedRunner._due_check).
    first_run = datetime.now(timezone.utc)

    def _startup(seconds: int) -> datetime:
        return first_run + timedelta(seconds=seconds)

    # -- Scanner import (interval) ------------------------------------------
    scanner_min = _get_int(settings, "scheduling.scanner_import_interval_minutes",
                           _DEFAULT_SCANNER_INTERVAL_MIN)
    scheduler.add_job(
        job_import_scanner,
        "interval",
        minutes=scanner_min,
        args=[settings],
        id="import_scanner",
        name="Scanner import",
        next_run_time=_startup(0),
    )
    log.info("scheduled: import_scanner every %d min", scanner_min)

    # -- Feeds (one interval job per enabled feed) --------------------------
    feed_cadences = {
        "cisa_kev":     _get_int(settings, "feeds.cisa_kev.cadence_hours", 6),
        "vulncheck_kev": _get_int(settings, "feeds.vulncheck_kev.cadence_hours", 12),
        "vulncheck_nvd": _get_int(settings, "feeds.vulncheck_nvd.cadence_hours", 12),
        "fstec_bdu":    _get_int(settings, "feeds.fstec_bdu.cadence_hours", 12),
    }
    # Use the minimum cadence across all enabled feeds as the check interval.
    # setting_truthy, not an inline re-implementation: its docstring is explicit
    # that every enabled-flag check must go through it so the feed runner, the
    # feed modules and the prioritisation engine agree on what "disabled" means.
    # The open-coded copy here differed on whitespace-padded values.
    from vulnaware.config import setting_truthy
    enabled_cadences = []
    for feed_name, hours in feed_cadences.items():
        if setting_truthy(_get(settings, f"feeds.{feed_name}.enabled", True)):
            enabled_cadences.append(hours)

    if enabled_cadences:
        min_cadence = min(enabled_cadences)
        # One-shot: force-retry any feed left unhealthy by its last run
        # (status 'error'/'never_run', or is_stale) — see job_run_feeds's
        # force_unhealthy. This is what makes a broken feed actually recover
        # on a restart, instead of silently re-hitting its own retry cooldown.
        scheduler.add_job(
            job_run_feeds,
            "date",
            run_date=_startup(5),
            args=[settings, True],
            id="run_feeds_startup",
            name="Feed ingestion (startup retry)",
        )
        # Periodic: normal cadence-gated pass. First fire is pushed out by one
        # full interval — the one-shot above already covers t=0, so firing
        # both at the same next_run_time would run the pass twice 5s apart.
        scheduler.add_job(
            job_run_feeds,
            "interval",
            hours=min_cadence,
            args=[settings],
            id="run_feeds",
            name="Feed ingestion",
            next_run_time=_startup(5) + timedelta(hours=min_cadence),
        )
        log.info("scheduled: run_feeds every %d h (min cadence across enabled feeds)", min_cadence)

    # -- Prioritisation (interval) -----------------------------------------
    prio_min = _get_int(settings, "scheduling.prioritise_interval_minutes",
                        _DEFAULT_PRIORITISE_INTERVAL_MIN)
    scheduler.add_job(
        job_prioritise,
        "interval",
        minutes=prio_min,
        args=[settings],
        id="prioritise",
        name="Prioritisation engine",
        next_run_time=_startup(10),
    )
    log.info("scheduled: prioritise every %d min", prio_min)

    # AI enrichment has no job of its own: it runs at the tail of the
    # prioritise job above.  A separate timer could always lose the race
    # against notify, and a finding sent unenriched is marked sent and never
    # re-sent — the analysis would be missed permanently.  See jobs.py.

    # -- Dispatch jobs (notify + ITSM), auto mode only ----------------------
    # In manual mode the analyst sends from the dashboard, so neither job has
    # anything to do.  Not registering them beats registering a job that
    # no-ops every hour: the operator gets one clear line at startup instead
    # of inferring the mode from silence, and the worker skips the DB session
    # and advisory lock each tick would otherwise take.  Both dispatchers
    # decline independently (see their run()), so a direct call is still safe.
    from vulnaware.config import engine_mode
    mode = engine_mode(settings)
    if mode == "manual":
        log.info(
            "scheduled: notify + itsm skipped — mode=manual; "
            "import, feeds and prioritisation are unaffected"
        )
        return

    notify_h = _get_int(settings, "scheduling.notify_interval_hours",
                         _DEFAULT_NOTIFY_INTERVAL_H)
    scheduler.add_job(
        job_notify,
        "interval",
        hours=notify_h,
        args=[settings],
        id="notify",
        name="Notifications",
        next_run_time=_startup(15),
    )
    log.info("scheduled: notify every %d h", notify_h)

    # Enablement is per-platform (itsm.<platform>.enabled) rather than a
    # single itsm.enabled — see config.active_itsm_platform.  Zero enabled
    # means "no job this tick"; ambiguous (2+ enabled) still REGISTERS the
    # job — job_itsm's own dispatch (_do_itsm) resolves the same ambiguity
    # every tick and raises an ops-channel health alert, which is the actual
    # "announced" signal every other broken-ITSM-config scenario gets.  Not
    # registering at all would mean the operator gets one easy-to-miss
    # startup log line and nothing further, ever — inconsistent with every
    # other "wrongly staying quiet" case in this codebase.
    from vulnaware.config import active_itsm_platform
    itsm_platform, itsm_err = active_itsm_platform(settings)
    if itsm_err:
        log.warning("scheduled: itsm config is ambiguous — %s", itsm_err)
    if itsm_platform or itsm_err:
        itsm_h = _get_int(settings, "scheduling.itsm_interval_hours", _DEFAULT_ITSM_INTERVAL_H)
        scheduler.add_job(
            job_itsm,
            "interval",
            hours=itsm_h,
            args=[settings],
            id="itsm",
            name="ITSM ticketing",
            next_run_time=_startup(20),
        )
        log.info("scheduled: itsm (%s) every %d h", itsm_platform or "ambiguous", itsm_h)
    else:
        log.info("scheduled: itsm disabled — no job registered")


def start(settings=None) -> None:
    """Build and start the blocking APScheduler.

    Blocks until SIGTERM / SIGINT.  Registers shutdown hooks to drain
    running jobs before exit.
    """
    log.info("vulnaware worker starting")
    scheduler = _build_scheduler(settings)
    _add_jobs(scheduler, settings)

    def _shutdown(signum, frame):
        log.info("worker received signal %s — shutting down scheduler", signum)
        scheduler.shutdown(wait=True)
        sys.exit(0)

    signal.signal(signal.SIGTERM, _shutdown)
    signal.signal(signal.SIGINT, _shutdown)

    log.info("worker started — %d job(s) registered", len(scheduler.get_jobs()))
    scheduler.start()


def main() -> None:
    """Container entrypoint: ``python -m vulnaware.scheduling.worker``."""
    from vulnaware.config import load_settings
    from vulnaware.logging_setup import configure as configure_logging

    settings = load_settings()
    configure_logging(settings)
    start(settings)


if __name__ == "__main__":
    main()
