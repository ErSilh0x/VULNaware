"""Individual scheduled job functions.

Each function is a self-contained unit of work:
  1. Open DB session
  2. Acquire advisory lock (skip if busy)
  3. Run the pipeline component
  4. Log result
  5. Send a health alert on failure, or a recovery notice once a
     previously-alerted condition clears (see _health_alert /
     _health_recovered — each ops event_type alerts once and stays silent
     until it clears, rather than repeating on a timer)
  6. Close session

All heavy imports are lazy so the module loads without SA or APScheduler.
"""
from __future__ import annotations

import logging
import time

log = logging.getLogger("vulnaware.scheduling.jobs")

# Once-per-episode ops alerting: an event_type is "active" from the moment it
# alerts until something observes the condition has cleared (_health_recovered
# / _clear_alert). While active, repeat _health_alert calls are no-ops — no
# time-based re-alerting, because a permanent condition (a bad API key, a
# renamed scan folder) has no natural re-alert cadence that isn't either noisy
# or too slow. In-process state — a worker restart forgets it, which just
# means one extra alert.
_ACTIVE_ALERTS: dict = {}


def _open_session(settings):
    from vulnaware.db.session import get_session
    return get_session(settings)


def _safe_rollback(session) -> None:
    """Roll back an (possibly aborted) transaction so follow-up statements
    on the same session — e.g. the health-alert insert — can run."""
    try:
        session.rollback()
    except Exception as exc:
        log.warning("rollback failed: %s", exc)


def _delivered(result) -> bool:
    """Did a health-alert send reach at least one ops channel?

    ``health_sent`` counts per-channel successes; ``errors`` is appended to
    per-channel failure. A send that reached one of two configured channels
    (health_sent=1, errors=["health email send failed"]) still counts as
    delivered — a human sees it, and the failing channel gets a WARNING log
    line rather than making the whole alert retry forever. Only "attempted
    every configured channel and every one failed" (health_sent=0 with
    errors non-empty) means nothing got out and the next tick should retry.
    No channel configured at all also counts as delivered — there was
    nothing to fail, and that gap is its own, separately-alerted problem.
    """
    if result is None:
        return False
    if getattr(result, "health_sent", 0):
        return True
    return not (result.error or result.errors)


def _health_alert(settings, db_session, event_type: str, message: str, affected_feeds=None):
    """Fire a health alert via the notification dispatcher, once per episode.

    A no-op while *event_type* is already active (see _ACTIVE_ALERTS above).
    Marked active only once the message actually reaches at least one ops
    channel (see _delivered) — stamping on a totally failed send would
    silence the very outage the ops channel exists to report. The failure
    class that hits this hardest is a DB error, whose str() carries the full
    SQL and bound parameters and routinely exceeds Telegram's 4096-char cap.
    """
    if event_type in _ACTIVE_ALERTS:
        log.info(
            "health_alert: suppressed repeat %r (already active): %s",
            event_type, message,
        )
        return
    try:
        from vulnaware.notification.dispatcher import NotificationDispatcher
        d = NotificationDispatcher(session=db_session, settings=settings)
        result = d.send_health_alert(
            event_type,
            message=_truncate_alert(message),
            affected_feeds=affected_feeds or [],
        )
        if not _delivered(result):
            log.error(
                "health_alert: not delivered — %s",
                result.summary() if result is not None else "no result",
            )
            return
        if result.errors:
            log.warning("health_alert: partially delivered — %s", result.summary())
        _ACTIVE_ALERTS[event_type] = time.monotonic()
    except Exception as exc:
        log.error("health_alert: failed to send: %s", exc)


def _health_recovered(settings, db_session, event_type: str, message: str, affected_feeds=None):
    """Announce that a previously-alerted condition has cleared.

    A no-op when *event_type* was never active — a pipeline that has always
    been healthy stays silent, it doesn't narrate its own health. The active
    state is cleared unconditionally, even if the recovery notice itself
    fails to send: the state machine must never wedge on a flaky channel, and
    a missed "we're fine now" message costs far less than an alert that can
    never fire again.
    """
    if event_type not in _ACTIVE_ALERTS:
        return
    del _ACTIVE_ALERTS[event_type]
    try:
        from vulnaware.notification.dispatcher import NotificationDispatcher
        d = NotificationDispatcher(session=db_session, settings=settings)
        result = d.send_health_alert(
            event_type,
            message=_truncate_alert(message),
            affected_feeds=affected_feeds or [],
            recovered=True,
        )
        if result is not None and (result.error or result.errors):
            log.warning(
                "health_recovered: notice not fully delivered — %s", result.summary(),
            )
    except Exception as exc:
        log.error("health_recovered: failed to send: %s", exc)


def _clear_alert(event_type: str) -> None:
    """Silently drop *event_type*'s active state — the condition it tracked
    stopped applying (a source got disabled, AI got switched off), which is
    not the same claim as "recovered". No notice is sent; the next failure
    alerts again from a clean slate."""
    _ACTIVE_ALERTS.pop(event_type, None)


# Telegram rejects a message over 4096 characters outright, and a SQLAlchemy
# DBAPI error stringifies to the statement plus every bound parameter.  Leave
# room for the template's own wrapping around this body.
_ALERT_MAX_CHARS = 3500


def _truncate_alert(message: str) -> str:
    if not message or len(message) <= _ALERT_MAX_CHARS:
        return message
    return message[:_ALERT_MAX_CHARS] + "… [truncated]"


# ---------------------------------------------------------------------------
# Scanner import job
# ---------------------------------------------------------------------------

def job_import_scanner(settings) -> None:
    """Check import_dir for new CSV files and import them."""
    session = _open_session(settings)
    try:
        from vulnaware.scheduling.overlap_guard import advisory_lock
        with advisory_lock(session, "job:import_scanner") as acquired:
            if not acquired:
                log.info("job_import_scanner: busy, skipping")
                return
            _do_import_scanner(session, settings)
        # Reached only if the run above didn't raise. scanner_import_error
        # has no result-based check of its own (unlike e.g. notification_error
        # below) — an unhandled exception is the only way it becomes active —
        # so recovering unconditionally here can't race a same-tick alert.
        _health_recovered(
            settings, session, "scanner_import_error",
            "Scanner import job is running again without error.",
        )
    except Exception as exc:
        log.exception("job_import_scanner: unhandled error")
        _safe_rollback(session)
        _health_alert(settings, session, "scanner_import_error", str(exc))
    finally:
        session.close()


def _do_import_scanner(session, settings) -> None:
    """Run the full scanner import stage: MaxPatrol + Nessus + Greenbone API
    export (if enabled), then import the MaxPatrol, custom-CSV, Nessus and
    Greenbone drop folders.
    See vulnaware/vuln_scanners/runner.py::ScannerImportRunner."""
    try:
        from vulnaware.vuln_scanners.runner import ScannerImportRunner
    except ImportError:
        log.warning("job_import_scanner: vuln_scanners.runner not available")
        return

    runner = ScannerImportRunner(session, settings)
    summary = runner.run()
    log.info("job_import_scanner: %s", summary.summary())

    # One alert per API exporter that actually ran and failed outright, plus
    # a separate, lower-noise alert when it ran but only partially (some
    # units exported, some didn't — Nessus and Greenbone, one scan/task per
    # unit). Each source's event_type is distinct (not a shared
    # "scanner_export_error") so a persistently-failing MaxPatrol credential
    # cannot throttle away the very next tick's alert about an unrelated
    # Nessus or Greenbone failure — before Nessus existed there was only one
    # scanner-export alert, so this cross-source collision could not happen.
    for label, export_result, default_msg in (
        ("MaxPatrol", summary.export_result, "MaxPatrol API export failed"),
        ("Nessus", summary.nessus_export_result, "Nessus API export failed"),
        ("Greenbone", summary.greenbone_export_result, "Greenbone API export failed"),
    ):
        key = label.lower()
        error_event = f"scanner_export_error_{key}"
        partial_event = f"scanner_export_partial_{key}"
        if export_result is None:
            # The exporter module itself failed to import — nothing about
            # this source's health was observed this tick, so neither alert
            # nor clear anything.
            continue
        if export_result.skipped:
            # Disabled, not failed. A prior alert for this source no longer
            # applies — clear it silently rather than "recovering" it, since
            # nothing was fixed, the source was just turned off.
            _clear_alert(error_event)
            _clear_alert(partial_event)
            continue
        if not export_result.ok:
            _health_alert(
                settings, session, error_event,
                f"{label}: {export_result.error or default_msg}",
            )
            continue
        _health_recovered(
            settings, session, error_event,
            f"{label}: API export succeeded again.",
        )
        if getattr(export_result, "partial", False):
            # partial is the one export outcome that changes pipeline
            # behaviour — it suppresses the stale-finding reconcile for that
            # source (see ScannerImportRunner.run()) — so it deserves more
            # than a WARNING line an operator has to go looking for. Kept
            # separate from the outright-failure alert above so a routinely
            # partial folder (one scan mid-run every tick) doesn't add noise
            # to the alert that means "this source is fully broken".
            _health_alert(
                settings, session, partial_event,
                f"{label}: export partially failed this tick — some units "
                "did not export; the stale-finding reconcile is paused for "
                "this source until a full export succeeds.",
            )
        else:
            _health_recovered(
                settings, session, partial_event,
                f"{label}: export is complete again — the stale-finding "
                "reconcile is active.",
            )


# ---------------------------------------------------------------------------
# Feed ingestion job
# ---------------------------------------------------------------------------

def job_run_feeds(settings, force_unhealthy: bool = False) -> None:
    """Run all due feed updates.

    ``force_unhealthy``: passed through to ``FeedRunner.run_due`` — the
    worker's one-shot startup job sets this so a feed left 'error'/stale by
    its last run is retried immediately on every restart, instead of waiting
    out its own failed attempt's retry cooldown (feeds.retry_minutes).
    """
    session = _open_session(settings)
    try:
        from vulnaware.scheduling.overlap_guard import advisory_lock
        with advisory_lock(session, "job:run_feeds") as acquired:
            if not acquired:
                log.info("job_run_feeds: busy, skipping")
                return
            _do_run_feeds(session, settings, force_unhealthy=force_unhealthy)
        # Like scanner_import_error, this event_type has no result-based
        # check of its own — only an unhandled exception sets it — so
        # recovering unconditionally after a clean run can't race an alert
        # from the same tick.
        _health_recovered(
            settings, session, "feed_run_error",
            "Feed ingestion job is running again without error.",
        )
    except Exception as exc:
        log.exception("job_run_feeds: unhandled error")
        _safe_rollback(session)
        _health_alert(settings, session, "feed_run_error", str(exc))
    finally:
        session.close()


def _do_run_feeds(session, settings, force_unhealthy: bool = False) -> None:
    try:
        from vulnaware.vuln_feeds.runner import FeedRunner
    except ImportError:
        log.warning("job_run_feeds: vuln_feeds.runner not available")
        return

    runner = FeedRunner(session, settings)
    results = runner.run_due(force_unhealthy=force_unhealthy)
    degraded = []
    for r in results:
        summary = r.summary() if hasattr(r, "summary") else str(r)
        if getattr(r, "error", None):
            log.error("job_run_feeds: %s", summary)
        elif getattr(r, "degraded_reason", None):
            log.warning("job_run_feeds: %s", summary)
            degraded.append(getattr(r, "feed_name", "?"))
        else:
            log.info("job_run_feeds: %s", summary)

    # A feed that answered with an empty catalog is not stale — its stored data
    # still scores — so the stale alert below will not catch it.  Without its
    # own alert the feed would quietly stop updating while every surface
    # reported healthy, which is the whole point of tracking it.
    if degraded:
        _health_alert(
            settings, session,
            "feed_degraded",
            f"{len(degraded)} feed(s) returned an empty catalog — "
            f"stored data is retained, but they are no longer updating",
            affected_feeds=degraded,
        )
    else:
        _health_recovered(
            settings, session, "feed_degraded",
            "All feeds are returning non-empty catalogs again.",
        )

    # Check for stale feeds and alert ops
    try:
        stale = runner.stale_feeds()
        if stale:
            log.warning("job_run_feeds: stale feeds: %s", stale)
            _health_alert(
                settings, session,
                "feed_stale",
                f"{len(stale)} feed(s) are stale — findings on HOLD",
                affected_feeds=stale,
            )
        else:
            _health_recovered(
                settings, session, "feed_stale",
                "No feeds are stale — HOLD is fully lifted.",
            )
    except Exception as exc:
        log.warning("job_run_feeds: stale check failed: %s", exc)

    # Re-score immediately when fresh intel landed, rather than waiting for
    # the hourly prioritise tick.  A CVE that just entered KEV does not change
    # whether it is in *scope* — scope is severity plus "a CVSS exists from
    # some source", and there is no CVSS floor (see prioritisation/scope.py).
    # What it changes is the *action* gate: the finding gains an exploitation
    # signal, so it becomes notifiable and ticketable, and an already-notified
    # one needs its notification gate re-opened.  A feed row can also move the
    # chosen CVSS, which changes the ranking.
    # job_prioritise takes its own session and the separate job:prioritise
    # advisory lock, so holding job:run_feeds here is not a contention risk.
    #
    # Gated on rows_upserted, NOT on "ran without error": a feed whose file
    # hash is unchanged sets is_skipped and returns with error=None and zero
    # rows, and entitlement/config skips do the same.  Triggering on those
    # would re-score the entire findings table every feed cadence for data
    # that did not move.  Any upserted feed row can shift a CVSS or a KEV
    # flag, so this is the true precondition for a re-score.
    upserted = sum(getattr(r, "rows_upserted", 0) or 0 for r in results)
    if upserted:
        log.info(
            "job_run_feeds: %d feed row(s) updated — triggering prioritisation",
            upserted,
        )
        job_prioritise(settings)


# ---------------------------------------------------------------------------
# Prioritisation job
# ---------------------------------------------------------------------------

def job_prioritise(settings) -> None:
    """Run the deterministic prioritisation engine."""
    session = _open_session(settings)
    try:
        from vulnaware.scheduling.overlap_guard import advisory_lock
        with advisory_lock(session, "job:prioritise") as acquired:
            if not acquired:
                log.info("job_prioritise: busy, skipping")
                return
            _do_prioritise(session, settings)
    except Exception as exc:
        log.exception("job_prioritise: unhandled error")
        _safe_rollback(session)
        _health_alert(settings, session, "prioritisation_error", str(exc))
    finally:
        session.close()


def _do_prioritise(session, settings) -> None:
    try:
        from vulnaware.prioritisation.engine import PrioritisationEngine
    except ImportError:
        log.warning("job_prioritise: prioritisation.engine not available")
        return

    engine = PrioritisationEngine(session, settings)
    result = engine.run()
    log.info("job_prioritise: %s", result.summary())
    if result.error:
        _health_alert(settings, session, "prioritisation_error", result.error)
    else:
        _health_recovered(
            settings, session, "prioritisation_error",
            "Prioritisation is running again without error.",
        )

    # AI enrichment rides the scoring pass rather than a timer of its own.
    #
    # Both dispatchers INNER JOIN finding_priority, so a finding cannot be
    # notified or ticketed until prioritisation has written its row.  Running
    # enrichment here means nothing can reach a send path without having been
    # offered AI text first — which a separate schedule could never guarantee:
    # it would sometimes lose the race to notify, and a finding sent unenriched
    # is marked sent and never re-sent, so that analysis is missed for good.
    #
    # It is also the earliest point with the full picture.  At import time
    # there is no finding_priority row at all, so the prompt would have no
    # priority score, no KEV/ransomware/exploit flags and no CVSS vector.
    #
    # Guarded rather than trusted: the scores are already committed above, and
    # an optional layer must never fail the run that produced them.
    try:
        _do_ai_enrich(session, settings)
    except Exception as exc:
        log.exception("job_prioritise: AI enrichment failed — scores are unaffected")
        _safe_rollback(session)
        _health_alert(settings, session, "ai_error", str(exc))


# ---------------------------------------------------------------------------
# Notification job
# ---------------------------------------------------------------------------

def job_notify(settings) -> None:
    """Send Telegram + email notifications for newly prioritised findings.

    Not registered at all in manual mode (see worker._add_jobs); the
    dispatcher declines a second time if something calls this anyway.
    """
    session = _open_session(settings)
    try:
        from vulnaware.scheduling.overlap_guard import advisory_lock
        with advisory_lock(session, "job:notify") as acquired:
            if not acquired:
                log.info("job_notify: busy, skipping")
                return
            _do_notify(session, settings)
    except Exception as exc:
        log.exception("job_notify: unhandled error")
        _safe_rollback(session)
        _health_alert(settings, session, "notification_error", str(exc))
    finally:
        session.close()


def _do_notify(session, settings) -> None:
    try:
        from vulnaware.notification.dispatcher import NotificationDispatcher
    except ImportError:
        log.warning("job_notify: notification.dispatcher not available")
        return

    dispatcher = NotificationDispatcher(session, settings)
    result = dispatcher.run()
    log.info("job_notify: %s", result.summary())
    if result.is_skipped:
        # Manual mode declined the run — nothing about dispatch health was
        # observed this tick, so leave any active alert exactly as it was.
        return
    # Per-send failures never set the scalar .error, so alerting on it alone let
    # a run that delivered nothing pass as healthy.  See _do_itsm.
    if result.error or result.errors:
        _health_alert(
            settings, session, "notification_error",
            result.error or "; ".join(str(e) for e in result.errors[:10]),
        )
    else:
        _health_recovered(
            settings, session, "notification_error",
            "Notification run completed cleanly.",
        )


# ---------------------------------------------------------------------------
# ITSM / Jira job
# ---------------------------------------------------------------------------

def job_itsm(settings) -> None:
    """Create ITSM tickets for prioritised findings, on whichever platform is
    enabled (see :func:`vulnaware.config.active_itsm_platform`).

    Not registered in manual mode — same arrangement as :func:`job_notify`.
    """
    session = _open_session(settings)
    try:
        from vulnaware.scheduling.overlap_guard import advisory_lock
        with advisory_lock(session, "job:itsm") as acquired:
            if not acquired:
                log.info("job_itsm: busy, skipping")
                return
            _do_itsm(session, settings)
    except Exception as exc:
        log.exception("job_itsm: unhandled error")
        _safe_rollback(session)
        _health_alert(settings, session, "itsm_error", str(exc))
    finally:
        session.close()


def _do_itsm(session, settings) -> None:
    from vulnaware.itsm_integrations import get_dispatcher
    dispatcher, err = get_dispatcher(session, settings)
    if err:
        # More than one itsm.<platform>.enabled, or the resolved platform's
        # module failed to load — surfaced through the same health-alert path
        # a failed run would use, not swallowed like "no platform enabled".
        log.error("job_itsm: %s", err)
        _health_alert(settings, session, "itsm_error", err)
        return
    if dispatcher is None:
        log.info("job_itsm: no ITSM platform enabled — nothing to do")
        return

    result = dispatcher.run()
    log.info("job_itsm: %s", result.summary())
    if getattr(result, "is_skipped", False):
        # Manual mode — nothing about ticketing health was observed this
        # tick, so leave any active alert exactly as it was.
        return
    # A host whose Jira ticket was deleted upstream fails per-host forever:
    # ok=False, findings_skipped += 57, errors.append(...) — and .error stays
    # None.  Alerting only on .error meant those findings were never ticketed
    # and nobody was told, which the design contract explicitly forbids.
    if result.error or result.errors:
        _health_alert(
            settings, session, "itsm_error",
            result.error or "; ".join(str(e) for e in result.errors[:10]),
        )
    else:
        _health_recovered(
            settings, session, "itsm_error",
            "ITSM run completed cleanly.",
        )


# ---------------------------------------------------------------------------
# AI enrichment job (optional, ai.enabled)
# ---------------------------------------------------------------------------

def _do_ai_enrich(session, settings, *, identity_fps=None, missing_only=False) -> None:
    """Generate and store the LLM analysis.  Never raises.

    Has no job or cadence of its own.  It is called from two places:

    - the tail of :func:`_do_prioritise`, for everything that needs it;
    - the head of a notify / ITSM run, to top up that run's own batch.

    A no-op when ``ai.enabled`` is false: the enricher checks and returns.
    """
    try:
        from vulnaware.ai.enricher import AiEnricher
    except ImportError:
        log.warning("ai_enrich: ai.enricher not available")
        return

    result = AiEnricher(session, settings).run(
        identity_fps=identity_fps, missing_only=missing_only,
    )
    if result.is_skipped:
        # The layer is off — the default.  Saying so on every pass would bury
        # the pipeline's real lines under noise about a disabled feature.
        # Silently clear rather than "recover": nothing was fixed, AI was
        # just switched off, so the next real failure should alert fresh.
        log.debug("ai_enrich: %s", result.summary())
        _clear_alert("ai_error")
        _clear_alert("ai_degraded")
        return
    log.info("ai_enrich: %s", result.summary())

    if result.error:
        _health_alert(settings, session, "ai_error", result.error)
        return
    _health_recovered(
        settings, session, "ai_error",
        "AI enrichment is running again without a systemic error.",
    )

    # Only a *systemic* failure is worth an alert.  The validator rejecting one
    # response is the guard working as designed; a tripped breaker or a run
    # where nothing at all succeeded means the model is unreachable, wrong, or
    # producing garbage — and the operator is silently getting no AI text.
    if result.degraded:
        _health_alert(
            settings, session, "ai_degraded",
            (
                f"AI enrichment produced no usable text: {result.failed} "
                f"failure(s), {result.generated} generated of "
                f"{result.considered} finding(s). Last failure: "
                f"{result.last_failure or 'unknown'}. Notifications and "
                f"tickets are still being sent, without AI analysis."
            ),
        )
    else:
        _health_recovered(
            settings, session, "ai_degraded",
            "AI enrichment is producing usable text again.",
        )
