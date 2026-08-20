"""Notification dispatcher — Phase 4 entry point.

Loads all scope-eligible, unnotified findings from the DB, renders
Telegram cards + email digest, sends via the configured channels, and
marks each finding's notification state in ``finding_state``.

All SQLAlchemy imports are lazy so the module can be imported on the dev
machine without SA installed.
"""
from __future__ import annotations

import logging
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Optional

log = logging.getLogger("vulnaware.notification.dispatcher")

# Rows marked per commit when recording a delivered email digest.  Bounds how
# much bookkeeping a mid-loop DB failure can cost — see the email arm in _run.
_MARK_COMMIT_CHUNK = 200


# ---------------------------------------------------------------------------
# Result type
# ---------------------------------------------------------------------------

@dataclass
class DispatchResult:
    findings_sent_telegram: int = 0
    findings_sent_email: int = 0
    findings_skipped: int = 0
    # The run never happened — currently only because the engine is in manual
    # mode.  Distinct from "ran and sent nothing": without it, a suppressed run
    # logs the same clean `status=ok telegram=0` line as a healthy one with an
    # empty queue, and an operator wondering why nothing arrived has nothing to
    # go on.  Mirrors FeedRunResult.is_skipped.
    is_skipped: bool = False
    skip_reason: Optional[str] = None
    errors: list = field(default_factory=list)
    # Health-alert only: how many of the configured ops channels actually
    # delivered the message. jobs.py's once-per-episode state machine only
    # retries an alert when EVERY channel failed — one delivered channel is
    # enough for a human to see it, and marking the episode "sent" on a
    # partial delivery is what fixes the old bug where one broken channel
    # (e.g. ops email) re-sent the same alert on every job tick forever,
    # because `errors` alone can't tell "nothing got out" from "one channel
    # out of two got out".
    health_sent: int = 0
    started_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    finished_at: Optional[datetime] = None
    elapsed_seconds: Optional[float] = None
    error: Optional[str] = None

    def finish(self) -> "DispatchResult":
        self.finished_at = datetime.now(timezone.utc)
        self.elapsed_seconds = (self.finished_at - self.started_at).total_seconds()
        return self

    def summary(self) -> str:
        # None-safe: elapsed_seconds is None until finish().
        elapsed = (
            f"{self.elapsed_seconds:.1f}s"
            if self.elapsed_seconds is not None else "-"
        )
        if self.is_skipped:
            return f"dispatch status=skipped reason={self.skip_reason!r} elapsed={elapsed}"
        status = "error" if self.error else "ok"
        base = (
            f"dispatch status={status} "
            f"telegram={self.findings_sent_telegram} "
            f"email={self.findings_sent_email} "
            f"skipped={self.findings_skipped} "
            f"elapsed={elapsed}"
        )
        # Per-send failures (health alert delivery, single-row send errors)
        # don't set the scalar .error — surface them or a failed run logs
        # as a clean "status=ok" line.
        if self.errors:
            base += f" errors={len(self.errors)}"
        if self.error:
            base += f" error={self.error!r}"
        return base


# ---------------------------------------------------------------------------
# Dispatcher
# ---------------------------------------------------------------------------

class NotificationDispatcher:
    """Orchestrates loading, rendering, sending, and state-updating.

    Parameters
    ----------
    session:
        SQLAlchemy Session.
    settings:
        ``vulnaware.config.Settings`` instance (may be None for testing).
    """

    def __init__(self, session, settings=None) -> None:
        self._session = session
        self._settings = settings

    # -- public API ----------------------------------------------------------

    def run(self) -> DispatchResult:
        """Send every unnotified, signalled finding.  The scheduled path.

        In manual mode this does nothing at all: the analyst decides what
        leaves the system, using the single-finding methods below.  The gate
        sits here rather than only in the worker so that no caller — the
        notify job today, anything added later — can dispatch on a schedule
        while the operator has asked for manual control.
        """
        result = DispatchResult()
        from vulnaware.config import is_manual_mode
        if is_manual_mode(self._settings):
            result.is_skipped = True
            result.skip_reason = "manual mode — dispatch is by hand from the dashboard"
            log.info("notification dispatch skipped: engine is in manual mode")
            return result.finish()
        try:
            self._run(result)
        except Exception as exc:
            log.exception("NotificationDispatcher.run failed")
            result.error = str(exc)
        return result.finish()

    def send_health_alert(
        self,
        event_type: str,
        *,
        message: str = "",
        affected_feeds: Optional[list] = None,
        held_count: Optional[int] = None,
        recovered: bool = False,
    ) -> DispatchResult:
        """Send an ops-health alert to the ops recipients.

        Deliberately outside the manual-mode gate on :meth:`run`.  These
        report a broken *pipeline* — a stale feed, a failed import — not a
        finding, and they go to the ops recipients rather than the vuln
        channel.  Silencing them in manual mode would hide exactly the
        failures that make hand triage unreliable.

        ``recovered=True`` renders the same template with a "fixed" heading
        instead of a warning one — jobs.py sends exactly one of these when a
        previously-alerted condition clears, so silence afterward reads as
        "still fine", not "we stopped checking".
        """
        result = DispatchResult()
        try:
            self._send_health(result, event_type, message, affected_feeds or [], held_count, recovered)
        except Exception as exc:
            log.exception("send_health_alert failed")
            result.error = str(exc)
        return result.finish()

    # -- manual, single-finding sends (dashboard buttons) --------------------
    #
    # These deliberately ignore both filters the scheduled path applies: the
    # unsent flags and the exploitation-signal gate.  The dashboard lists
    # untagged findings precisely so a human can judge them, and an analyst
    # clicking "Notify" has made that judgement — the automatic path is
    # unchanged.  Every send is marked sent (or the scheduled run would send
    # it again on the next tick) and audited with the operator's username
    # rather than "system", so the override is on record.
    #
    # They are also outside the manual-mode gate on run(), because in manual
    # mode they ARE the dispatch path — gating them would leave no way to send
    # anything.  The per-channel `enabled` flags still apply: those mean "this
    # channel is not configured", which no amount of clicking can fix.

    def send_telegram_now(self, identity_fp: str, actor: str) -> str:
        """Send one finding's card to Telegram now.  Returns a result code."""
        from vulnaware.notification.renderer import render

        if not self._get_bool("notifications.telegram.enabled", False):
            return "tg_disabled"
        row = self._load_one(identity_fp)
        if row is None:
            return "not_found"

        hide_assets = self._get_hidden("notifications.telegram.hide_assets", False)
        notifier = self._make_tg_notifier(hide_assets)
        chat_ids = self._vuln_chat_ids()
        if not notifier or not chat_ids:
            return "tg_unconfigured"

        ctx = self._finding_to_ctx(row, hide_assets=hide_assets)
        ctx["ai_analysis"] = self._ai_analysis_now(row)
        text_body = render("telegram/vuln_card.j2", ctx)

        delivered = 0
        for chat_id in chat_ids:
            if notifier.send_message(chat_id, text_body):
                delivered += 1
        if not delivered:
            return "tg_failed"

        # One audit row, written by _mark_telegram_sent and attributed to the
        # operator.  Auditing again here would file the same send twice, once
        # as "system" — and the actor column is already what distinguishes a
        # manual send from a scheduled one (see db/models/audit.py).
        self._mark_telegram_sent(row, actor=actor)
        self._session.commit()
        return "tg_sent"

    def send_email_now(self, identity_fp: str, actor: str) -> str:
        """Send one finding as a single-row digest now.  Returns a result code."""
        from vulnaware.notification.renderer import render

        if not self._get_bool("notifications.email.enabled", False):
            return "email_disabled"
        row = self._load_one(identity_fp)
        if row is None:
            return "not_found"

        notifier = self._make_email_notifier()
        recipients = self._get_list("notifications.email.to_addresses")
        if not notifier or not recipients:
            return "email_unconfigured"

        hide = self._get_hidden(
            "notifications.email.hide_assets",
            self._get_hidden("notifications.telegram.hide_assets", False),
        )
        html = render(
            "email/vuln_digest.html.j2",
            {
                "findings": [self._row_to_email_ctx(
                    row, ai_summary=self._ai_analysis_now(row),
                )],
                "generated_at": self._now_display(),
                "hide_assets": hide,
            },
        )
        subject = f"Vulnaware Alert: {row.get('cve') or 'finding'} on {row.get('asset_key').replace("|", " ")}"
        if not notifier.send(recipients, subject, html):
            return "email_failed"

        # One audit row, attributed to the operator — see send_telegram_now.
        self._mark_email_sent(row, actor=actor)
        self._session.commit()
        return "email_sent"

    def _load_one(self, identity_fp: str) -> Optional[dict]:
        """One finding by fingerprint, with no eligibility filtering at all.

        Mirrors _load_unnotified's column list so the same renderers work, but
        applies neither the sent flags nor the signal gate — see the note
        above.  Scope-ineligible findings are reachable too: the card is
        linkable directly, so if it can be viewed it can be sent.
        """
        from sqlalchemy import text
        row = self._session.execute(
            text("""
                SELECT
                    f.identity_fp, f.cve, f.asset_key, f.ip, f.hostname, f.fqdn,
                    f.severity, f.vulnerable_component, f.description, f.patch,
                    f.first_seen, f.bdu_ids, f.content_hash, f.is_bdu_only,
                    fp.priority_score, fp.is_kev, fp.is_trending, fp.kev_sources,
                    fp.known_ransomware, fp.has_exploit, fp.cvss_score,
                    fp.cvss_version, fp.cvss_source, fp.stale_feeds,
                    COALESCE(fs.telegram_sent, false) AS telegram_sent,
                    COALESCE(fs.email_sent, false)    AS email_sent
                FROM all_findings f
                LEFT JOIN finding_priority fp ON f.identity_fp = fp.identity_fp
                LEFT JOIN finding_state fs ON f.identity_fp = fs.identity_fp
                WHERE f.identity_fp = :fp
            """),
            {"fp": identity_fp},
        ).mappings().first()
        return dict(row) if row else None

    # -- internal ------------------------------------------------------------

    def _run(self, result: DispatchResult) -> None:
        from vulnaware.notification.renderer import render
        from vulnaware.notification.rate_limiter import TokenBucketLimiter

        settings = self._settings
        tg_enabled = self._get_bool("notifications.telegram.enabled", False)
        email_enabled = self._get_bool("notifications.email.enabled", False)
        hide_assets = self._get_hidden("notifications.telegram.hide_assets", False)

        if not tg_enabled and not email_enabled:
            log.info("notification.dispatcher: all channels disabled — nothing to send")
            return

        findings = self._load_unnotified(
            tg_enabled=tg_enabled, email_enabled=email_enabled,
        )
        if not findings:
            log.info("notification.dispatcher: no unnotified eligible findings")
            return

        log.info("notification.dispatcher: %d findings to notify", len(findings))

        self._top_up_ai_text(findings)
        # One query for the batch, after the top-up has filled any gaps.
        ai_texts = self._load_ai_texts(findings)

        # -- Telegram --
        # Send only rows this channel hasn't handled yet — a row may be in
        # the batch solely because the *other* channel is still pending, and
        # re-sending it here would duplicate the alert every run.
        if tg_enabled:
            limiter = TokenBucketLimiter(
                rate_per_minute=self._get_int("notifications.telegram.rate_limit_per_minute", 20)
            )
            notifier = self._make_tg_notifier(hide_assets)
            chat_ids = self._vuln_chat_ids()
            if notifier and chat_ids:
                for row in findings:
                    if row.get("telegram_sent"):
                        continue
                    ctx = self._finding_to_ctx(row, hide_assets=hide_assets)
                    ctx["ai_analysis"] = self._ai_analysis(row, ai_texts)
                    text = render("telegram/vuln_card.j2", ctx)
                    # One send per destination. The rate limit is per bot, not
                    # per chat, so each destination consumes its own token.
                    delivered = 0
                    for chat_id in chat_ids:
                        limiter.acquire()
                        if notifier.send_message(chat_id, text):
                            delivered += 1
                        else:
                            log.warning(
                                "tg_send failed cve=%s chat_id=%s",
                                row.get("cve"), chat_id,
                            )
                            result.errors.append(
                                f"tg_send failed for {row.get('cve')} "
                                f"to chat_id={chat_id}"
                            )
                    # Marked on partial success by design: holding the row back
                    # because one destination is broken would re-send the card
                    # to the working one on every tick, forever.
                    if delivered:
                        result.findings_sent_telegram += 1
                        try:
                            self._mark_telegram_sent(row)
                            # Commit per finding: the rate limiter can stretch a
                            # big backlog over many minutes, and losing
                            # uncommitted sent-marks on a worker restart would
                            # re-send every already-delivered card next run.
                            self._session.commit()
                        except Exception as exc:
                            # The card IS delivered; only the bookkeeping failed.
                            # Letting this escape aborted the whole run and left
                            # every later finding unsent, so roll back to keep
                            # the session usable and carry on. The duplicate
                            # next tick is now audible rather than silent —
                            # result.errors raises a health alert.
                            self._rollback_quietly()
                            log.error(
                                "tg mark failed after delivery cve=%s: %s",
                                row.get("cve"), exc,
                            )
                            result.errors.append(
                                f"telegram sent but not marked for "
                                f"{row.get('cve')} — will re-send: {exc}"
                            )
            else:
                log.warning(
                    "telegram enabled but bot_token or chat_id/group_chat_id "
                    "missing — skipping"
                )
                result.findings_skipped += sum(
                    1 for r in findings if not r.get("telegram_sent")
                )

        # -- Email --
        if email_enabled:
            email_notifier = self._make_email_notifier()
            recipients = self._get_list("notifications.email.to_addresses")
            unsent = [r for r in findings if not r.get("email_sent")]
            if email_notifier and recipients and unsent:
                now_str = self._now_display()
                # Per-channel override; falls back to the telegram toggle so
                # existing single-toggle configs behave the same.
                email_hide = self._get_hidden(
                    "notifications.email.hide_assets",
                    self._get_hidden("notifications.telegram.hide_assets", False),
                )
                html = render(
                    "email/vuln_digest.html.j2",
                    {
                        "findings": [
                            self._row_to_email_ctx(
                                r, ai_summary=self._ai_analysis(r, ai_texts),
                            )
                            for r in unsent
                        ],
                        "generated_at": now_str,
                        "hide_assets": email_hide,
                    },
                )
                count = len(unsent)
                subject = f"Vulnaware Alert: {count} new finding(s)"
                ok = email_notifier.send(recipients, subject, html)
                if ok:
                    result.findings_sent_email += count
                    # Chunked, not one commit at the end. The digest is already
                    # delivered, and marking every row then committing once
                    # meant a failure on row 800 of 2000 rolled back ALL of it —
                    # so the entire digest, every finding in it, was mailed
                    # again next tick. Committing in chunks bounds a failure to
                    # the current chunk instead of the whole run.
                    marked = 0
                    try:
                        for row in unsent:
                            self._mark_email_sent(row)
                            marked += 1
                            if marked % _MARK_COMMIT_CHUNK == 0:
                                self._session.commit()
                        self._session.commit()
                    except Exception as exc:
                        self._rollback_quietly()
                        log.error(
                            "email marks failed after delivery (%d/%d marked): %s",
                            marked, count, exc,
                        )
                        result.errors.append(
                            f"email digest sent but only {marked}/{count} marked "
                            f"— the rest will re-send: {exc}"
                        )
                else:
                    result.errors.append("email digest send failed")
            elif not unsent:
                log.info("email: nothing new to send")
            else:
                log.warning("email enabled but smtp_host or to_addresses missing — skipping")
                result.findings_skipped += len(unsent)

        # Commit state changes
        self._session.commit()

    def _send_health(
        self,
        result: DispatchResult,
        event_type: str,
        message: str,
        affected_feeds: list,
        held_count: Optional[int],
        recovered: bool = False,
    ) -> None:
        from vulnaware.notification.renderer import render

        now_str = self._now_display()
        ctx = {
            "event_type": event_type,
            "event_time": now_str,
            "message": message,
            "affected_feeds": affected_feeds,
            "held_count": held_count,
            "recovered": recovered,
        }
        subject_verb = "Recovered" if recovered else "Alert"

        tg_enabled = self._get_bool("notifications.telegram.enabled", False)
        if tg_enabled:
            ops_chat_id = self._get_secret("notifications.telegram.ops_chat_id")
            if ops_chat_id:
                notifier = self._make_tg_notifier(hide_assets=False)
                if notifier:
                    text = render("telegram/health_alert.j2", ctx)
                    if notifier.send_message(ops_chat_id, text):
                        result.health_sent += 1
                    else:
                        result.errors.append("health telegram send failed")

        email_enabled = self._get_bool("notifications.email.enabled", False)
        if email_enabled:
            ops_recipients = self._get_list("notifications.email.ops_to_addresses")
            if ops_recipients:
                notifier = self._make_email_notifier()
                if notifier:
                    html = render("email/health_alert.html.j2", ctx)
                    if notifier.send(
                        ops_recipients,
                        f"Vulnaware System {subject_verb}: {event_type}",
                        html,
                    ):
                        result.health_sent += 1
                    else:
                        result.errors.append("health email send failed")

    # -- DB helpers ----------------------------------------------------------

    def _load_unnotified(
        self, *, tg_enabled: bool = True, email_enabled: bool = True,
    ) -> list:
        """Return rows from findings + finding_priority + finding_state that
        are in scope, carry an exploitation signal, and haven't been sent yet
        by an *enabled* channel.

        The signal gate is what keeps the SOC channel actionable: a severe
        finding no feed ties to exploitation stays scored and visible on the
        dashboard, but nobody is paged for it.  See prioritisation/scope.py.

        A disabled channel's flag must not hold rows in the batch — otherwise
        (e.g. email permanently off) every already-telegram'd finding is
        re-fetched forever.
        """
        from sqlalchemy import text
        from vulnaware.prioritisation.scope import SIGNAL_SQL
        pending = []
        if tg_enabled:
            pending.append("COALESCE(fs.telegram_sent, false) = false")
        if email_enabled:
            pending.append("COALESCE(fs.email_sent, false) = false")
        if not pending:
            return []
        sql = text(f"""
            SELECT
                f.identity_fp, f.cve, f.asset_key, f.ip, f.hostname, f.fqdn,
                f.severity, f.vulnerable_component, f.description, f.patch,
                f.first_seen, f.bdu_ids, f.content_hash, f.is_bdu_only,
                fp.priority_score, fp.is_kev, fp.is_trending, fp.kev_sources,
                fp.known_ransomware, fp.has_exploit, fp.cvss_score,
                fp.cvss_version, fp.cvss_source, fp.stale_feeds,
                COALESCE(fs.telegram_sent, false) AS telegram_sent,
                COALESCE(fs.email_sent, false)    AS email_sent
            FROM all_findings f
            JOIN finding_priority fp ON f.identity_fp = fp.identity_fp
            LEFT JOIN finding_state fs ON f.identity_fp = fs.identity_fp
            WHERE fp.scope_eligible = true
              AND {SIGNAL_SQL}
              AND ({" OR ".join(pending)})
            ORDER BY fp.priority_score DESC
            LIMIT :batch
        """)
        rows = self._session.execute(
            sql, {"batch": self._notify_batch_size()}
        ).mappings().all()
        return [dict(r) for r in rows]

    # Highest-priority findings first, so a capped run still sends the ones that
    # matter most and the rest arrive on the next tick.
    _DEFAULT_NOTIFY_BATCH = 200

    def _notify_batch_size(self) -> int:
        """Cap on findings per notify run.

        Unbounded, the first tick after a real estate's initial import built one
        multi-megabyte email from thousands of rows; if the relay rejected it on
        size, nothing was marked sent and the next tick rebuilt a strictly
        larger message — a digest that could never get through and never got
        smaller.  On the Telegram side the same batch held the job lock for
        hours at the default rate limit, so APScheduler dropped every later tick
        under max_instances=1.

        Capping is safe precisely because the sent flags make a partial run
        idempotent: whatever is left is simply still unsent next time.
        """
        n = self._get_int("notifications.batch_size", self._DEFAULT_NOTIFY_BATCH)
        return n if n > 0 else self._DEFAULT_NOTIFY_BATCH

    # The INSERT arm of both markers below fires only when a findings row has
    # no finding_state row yet (a partially-failed prior import).  It must seed
    # the row's REAL content_hash: seeding '' made the next scanner import
    # compare '' against the true hash, classify the finding as changed, and
    # reset every sent flag — re-notifying something that never changed.

    def _mark_telegram_sent(self, row: dict, *, actor: str = "system") -> None:
        from sqlalchemy import text
        fp = row["identity_fp"]
        self._session.execute(
            text("""
                INSERT INTO finding_state (identity_fp, content_hash, telegram_sent, notified_at)
                VALUES (:fp, :ch, true, now())
                ON CONFLICT (identity_fp) DO UPDATE
                SET telegram_sent = true,
                    notified_at = COALESCE(finding_state.notified_at, now())
            """),
            {"fp": fp, "ch": row.get("content_hash") or ""},
        )
        self._audit(
            fp, "notified_telegram", f"score={row.get('priority_score')}",
            actor=actor,
        )

    def _mark_email_sent(self, row: dict, *, actor: str = "system") -> None:
        from sqlalchemy import text
        fp = row["identity_fp"]
        self._session.execute(
            text("""
                INSERT INTO finding_state (identity_fp, content_hash, email_sent, notified_at)
                VALUES (:fp, :ch, true, now())
                ON CONFLICT (identity_fp) DO UPDATE
                SET email_sent = true,
                    notified_at = COALESCE(finding_state.notified_at, now())
            """),
            {"fp": fp, "ch": row.get("content_hash") or ""},
        )
        self._audit(
            fp, "notified_email", f"score={row.get('priority_score')}",
            actor=actor,
        )

    def _audit(
        self, identity_fp: str, action: str, message: str, *, actor: str = "system",
    ) -> None:
        """Append an audit row.

        *actor* defaults to "system" for the scheduled path; the dashboard's
        manual sends pass the operator's username so a human override is
        distinguishable from an automatic send in the trail.
        """
        from sqlalchemy import text
        self._session.execute(
            text("""
                INSERT INTO audit_log (identity_fp, actor, action, message)
                VALUES (:fp, :actor, :action, :msg)
            """),
            {"fp": identity_fp, "actor": actor, "action": action, "msg": message},
        )

    # -- context builders ----------------------------------------------------

    def _finding_to_ctx(self, row: dict, *, hide_assets: bool) -> dict:
        return {
            "cve": row.get("cve"),
            "severity": row.get("severity") or "unknown",
            "priority_score": row.get("priority_score") or 0.0,
            "asset_key": "[HIDDEN]" if hide_assets else (row.get("asset_key") or ""),
            "hostname": "[HIDDEN]" if hide_assets else (row.get("hostname") or ""),
            "fqdn": "[HIDDEN]" if hide_assets else (row.get("fqdn") or ""),
            "ip": "[HIDDEN]" if hide_assets else (row.get("ip") or ""),
            "vulnerable_component": row.get("vulnerable_component") or "",
            "description": row.get("description") or "",
            "patch": row.get("patch") or "",
            "is_kev": bool(row.get("is_kev")),
            "is_trending": bool(row.get("is_trending")),
            "kev_sources": list(row.get("kev_sources") or []),
            # BDU is an identifier, never a flag: an analyst needs the id to
            # look the advisory up, and "this has a BDU" is not actionable.
            "bdu_ids": _alias_bdu_ids(row),
            "known_ransomware": bool(row.get("known_ransomware")),
            "has_exploit": bool(row.get("has_exploit")),
            "tags": _card_tags(row),
            "hide_assets": hide_assets,
        }

    def _row_to_email_ctx(
        self, row: dict, *, ai_summary: Optional[str] = None,
    ) -> "EmailFindingRow":
        return EmailFindingRow(
            ai_summary=ai_summary,
            cve=row.get("cve") or "",
            severity=row.get("severity") or "unknown",
            priority_score=float(row.get("priority_score") or 0),
            asset_key=row.get("asset_key") or "",
            ip=row.get("ip") or "",
            hostname=row.get("hostname") or "",
            fqdn=row.get("fqdn") or "",
            vulnerable_component=row.get("vulnerable_component") or "",
            is_kev=bool(row.get("is_kev")),
            is_trending=bool(row.get("is_trending")),
            kev_sources=list(row.get("kev_sources") or []),
            bdu_ids=_alias_bdu_ids(row),
            known_ransomware=bool(row.get("known_ransomware")),
            has_exploit=bool(row.get("has_exploit")),
            first_seen=self._localise(row.get("first_seen")),
        )

    def _display_tz(self):
        """The configured display zone, resolved once per dispatcher.

        Cached rather than resolved per row: resolve_tz prints to stderr on an
        unknown name, and _localise runs for every finding in every digest —
        one typo would otherwise emit one line per finding.
        """
        tz = getattr(self, "_tz_cache", None)
        if tz is None:
            from vulnaware.logging_setup import resolve_tz
            tz = resolve_tz(self._get_str("timezone", "UTC"))
            self._tz_cache = tz
        return tz

    def _now_display(self) -> str:
        """'Generated at' stamped in the configured display zone.

        first_seen is localised through _localise, but this was hardcoded UTC at
        all three call sites — so with timezone: Europe/Moscow one digest read
        "Generated: 21:30 UTC" beside a First Seen column already shifted +03:00.
        The contract is a single top-level `timezone` that every displayed time
        follows, and the offset is rendered rather than a literal "UTC" so the
        reader can tell which zone they are looking at.
        """
        from datetime import datetime as _dt, timezone as _tz
        now = _dt.now(_tz.utc)
        local = self._localise(now) or now
        stamp = local.strftime("%Y-%m-%d %H:%M")
        # %Z is empty for a fixed-offset tzinfo, so fall back to the numeric
        # offset rather than emitting a bare time with nothing to anchor it.
        zone = local.strftime("%Z") or local.strftime("%z")
        return f"{stamp} {zone}".strip()

    def _localise(self, value):
        """Convert a stored UTC timestamp into the configured display zone.

        The digest prints first_seen as a bare date, so without this a
        finding first seen at 23:30 UTC reads as the following day in any
        eastern zone — disagreeing with the dashboard for the same event.
        """
        if value is None:
            return None
        try:
            from datetime import timezone as _tz
            if getattr(value, "tzinfo", None) is None:
                value = value.replace(tzinfo=_tz.utc)
            return value.astimezone(self._display_tz())
        except Exception:
            return value

    # -- AI enrichment (optional, ai.enabled) --------------------------------

    # A dashboard button is a synchronous user action: the page cannot sit for
    # ai.timeout_seconds (30s by default) waiting on optional prose.  The
    # scheduled run has no user watching and keeps the configured timeout.
    _MANUAL_AI_TIMEOUT = 10

    def _make_analyst(self, *, timeout: Optional[int] = None):
        """Build the optional AI layer, or None.

        VulnAnalyst.__init__ does bare int()/float() on ai.max_tokens /
        ai.temperature / ai.timeout_seconds, which a hand-edited config.yaml
        can make raise — that must degrade to "no AI", never abort the whole
        notification run.
        """
        try:
            from vulnaware.ai.analyst import VulnAnalyst
            return VulnAnalyst(self._settings, timeout_override=timeout)
        except Exception as exc:
            log.error("AI layer unavailable — sending without it: %s", exc)
            return None

    # Wall-clock cap on the pre-send top-up.  The call cap and the breaker do
    # not bound a runner that is alive but slow — 50 successful calls at 8s
    # each is seven minutes of a dispatch waiting on optional prose.
    _TOP_UP_DEADLINE_SECONDS = 60

    def _top_up_ai_text(self, findings: list) -> None:
        """Generate AI text for any finding in this batch that has none yet.

        The prioritise tail is what normally fills the table, but a pass that
        hit ``ai.max_calls_per_run`` leaves the remainder scored and unenriched
        — and this run would then send them with no analysis and mark them
        sent, so they would never get one.  This is the last chance to fix
        that, and the reason enrichment is worth a little latency here.

        Bounded four ways: only rows *missing* text are considered (stale prose
        waits for the next prioritise pass), the enricher's call budget caps the
        work, its breaker gives up after three useless responses, and the
        deadline above caps the wall clock whatever happens.  Optional prose
        must never hold up a real alert.

        Calls the enricher directly rather than the scheduling layer's job
        wrapper: health alerting belongs to the background pass that sweeps
        everything, not to a send that sees one batch.  Firing an ops alert
        from in here would also mean building a second dispatcher on this
        session mid-run.
        """
        try:
            from vulnaware.ai.enricher import AiEnricher
            result = AiEnricher(self._session, self._settings).run(
                identity_fps=[f["identity_fp"] for f in findings],
                missing_only=True,
                deadline_seconds=self._TOP_UP_DEADLINE_SECONDS,
            )
            if result.generated:
                log.info("notification.dispatcher: AI top-up generated %d",
                         result.generated)
        except Exception as exc:
            log.warning("AI top-up skipped — sending without it: %s", exc)
            self._rollback_quietly()

    def _rollback_quietly(self) -> None:
        """Clear a failed statement so the rest of the run can still use the
        session.  Every AI touch-point on the send path goes through this."""
        try:
            self._session.rollback()
        except Exception as exc:
            log.warning("rollback after AI failure failed: %s", exc)

    def _stored_ai_text(self, identity_fp: str) -> Optional[str]:
        """The AI analysis generated for this finding, or None.

        A plain lookup — the enricher is what generates and stores it.  No LLM
        call happens on the scheduled send path, so a slow or hung model runner
        cannot delay a notification, and one text serves every channel.

        Defensive by design: this is the only place an optional feature touches
        the database during a send.  A missing table or a statement timeout must
        cost the paragraph, never the alert — so the error is swallowed *and*
        rolled back, leaving the session usable for the send that follows.
        """
        from sqlalchemy import text
        try:
            row = self._session.execute(
                text("SELECT text FROM finding_ai_text WHERE identity_fp = :fp"),
                {"fp": identity_fp},
            ).first()
        except Exception as exc:
            log.warning("AI text lookup failed for %s: %s", identity_fp[:12], exc)
            self._rollback_quietly()
            return None
        return row[0] if row and row[0] else None

    def _load_ai_texts(self, findings: list) -> dict:
        """Every stored analysis for this batch, in one query.

        The channel loops below ask per finding, and asking the database per
        finding meant one round trip each — 200 for a 200-row batch, straight
        after the top-up had already read the same rows.

        Returns an empty dict on any failure: the AI layer is optional, so a
        broken lookup costs the paragraphs, not the run.
        """
        if not findings:
            return {}
        from sqlalchemy import text
        try:
            rows = self._session.execute(
                text(
                    "SELECT identity_fp, text FROM finding_ai_text "
                    "WHERE identity_fp = ANY(:fps)"
                ),
                {"fps": [f["identity_fp"] for f in findings]},
            ).all()
        except Exception as exc:
            log.warning("AI text batch lookup failed: %s", exc)
            self._rollback_quietly()
            return {}
        return {fp: txt for fp, txt in rows if txt}

    def _ai_analysis(self, row: dict, texts: Optional[dict] = None) -> Optional[str]:
        """Optional AI prose for one finding — None when there is none stored.

        Deliberately *augments* the rendered card/row rather than replacing it:
        with ai.enabled false (the default) output is byte-identical to having
        no AI layer at all, and a finding the enricher has not reached yet
        degrades to exactly that same output.

        *texts* is the batch map from :meth:`_load_ai_texts`; without it this
        falls back to a single-row lookup, which is what the manual sends use.

        No ``hide_assets`` handling here: the stored text is generated from a
        prompt that carries no asset identifiers at all (see
        prompt_builder.build_fact_block), which is what makes one row safe on
        a channel that hides assets and one that does not.
        """
        if texts is not None:
            return texts.get(row["identity_fp"])
        return self._stored_ai_text(row["identity_fp"])

    def _ai_analysis_now(self, row: dict) -> Optional[str]:
        """AI prose for a dashboard send, generating it if the cache is cold.

        Only the manual path does this.  An analyst who just imported a finding
        and pressed Notify should not have to wait for the next enrichment tick
        to get the analysis they can already see is missing — but a scheduled
        run must never block on the model, so it takes what is stored or
        nothing.  Bounded by ``_MANUAL_AI_TIMEOUT`` so the page cannot hang.
        """
        cached = self._stored_ai_text(row["identity_fp"])
        if cached:
            return cached
        analyst = self._make_analyst(timeout=self._MANUAL_AI_TIMEOUT)
        if analyst is None:
            return None
        text = analyst.analysis(row)
        if text:
            self._store_ai_text(row["identity_fp"], text)
        return text

    def _store_ai_text(self, identity_fp: str, ai_text: str) -> None:
        """Persist a cold-cache generation so the next read is free.

        Written without a prompt_hash: this row was built from the send-path
        projection, not the enricher's feed-joined one, so it must not look
        current to the enricher — leaving the hash empty guarantees the next
        ai_enrich run regenerates it with the full context.
        """
        from sqlalchemy import text
        try:
            self._session.execute(
                text("""
                    INSERT INTO finding_ai_text
                        (identity_fp, text, prompt_hash, model, language)
                    VALUES (:fp, :txt, '', :model, :lang)
                    ON CONFLICT (identity_fp) DO UPDATE
                       SET text = EXCLUDED.text,
                           prompt_hash = '',
                           generated_at = now()
                """),
                {
                    "fp": identity_fp, "txt": ai_text,
                    "model": str(self._get_str("ai.model", "") or "")[:100],
                    "lang": str(self._get_str("ai.language", "en") or "en")[:5],
                },
            )
        except Exception as exc:
            # Caching is an optimisation; failing to cache must not fail a send
            # that has otherwise succeeded.  The rollback is the part that makes
            # that true: without it the aborted transaction would reject the
            # _mark_*_sent write and commit that follow, and the card would go
            # out without ever being marked sent.
            log.warning("could not store AI text for %s: %s", identity_fp[:12], exc)
            self._rollback_quietly()

    # -- factory helpers -----------------------------------------------------

    def _make_tg_notifier(self, hide_assets: bool):
        token = self._get_secret("notifications.telegram.bot_token")
        if not token:
            return None
        from vulnaware import net_proxy
        from vulnaware.notification.telegram.notifier import TelegramNotifier
        return TelegramNotifier(
            token,
            hide_assets=hide_assets,
            opener=net_proxy.build_opener(self._settings, "telegram"),
        )

    def _vuln_chat_ids(self) -> list:
        """Telegram destinations for vuln cards, in order, de-duplicated.

        Two optional keys — a channel and a group — so one card reaches both.
        De-duplicated because pointing both settings at the same chat should
        send one message, not two.  ops_chat_id is deliberately absent: health
        alerts are a different message class, not a second copy of the card.
        """
        seen: set = set()
        out: list = []
        for key in ("notifications.telegram.chat_id",
                     "notifications.telegram.group_chat_id"):
            chat_id = (self._get_secret(key) or "").strip()
            if chat_id and chat_id not in seen:
                seen.add(chat_id)
                out.append(chat_id)
        return out

    def _make_email_notifier(self):
        host = self._get_str("notifications.email.smtp_host", "")
        if not host:
            return None
        from vulnaware.notification.email.notifier import EmailNotifier
        return EmailNotifier(
            smtp_host=host,
            smtp_port=self._get_int("notifications.email.smtp_port", 587),
            smtp_user=self._get_str("notifications.email.smtp_user", ""),
            smtp_password=self._get_secret("notifications.email.smtp_password") or "",
            from_address=self._get_str("notifications.email.from_address", ""),
            tls_mode=self._get_str("notifications.email.tls_mode", "starttls"),
            tls_ca_path=self._get_str("notifications.email.tls_ca_path", ""),
            tls_verify=self._get_bool("notifications.email.tls_verify", True),
            tls_check_hostname=self._get_bool(
                "notifications.email.tls_check_hostname", True
            ),
        )

    # -- settings helpers ----------------------------------------------------

    def _get_bool(self, key: str, default: bool) -> bool:
        """Read an ``enabled``-style flag, failing CLOSED.

        An unrecognised value resolves to False, i.e. "not configured, send
        nothing" — the recoverable error for a switch that gates outbound
        traffic.  Redaction flags need the opposite default and must go through
        :meth:`_get_hidden` instead.
        """
        if not self._settings:
            return default
        val = self._settings.get(key, default)
        if isinstance(val, bool):
            return val
        return str(val).strip().lower() in {"true", "yes", "1", "on"}

    def _get_hidden(self, key: str, default: bool) -> bool:
        """Read a ``hide_assets`` flag, failing to REDACT.  See config.setting_hidden."""
        if not self._settings:
            return default
        from vulnaware.config import setting_hidden
        return setting_hidden(self._settings.get(key, default), default)

    def _get_int(self, key: str, default: int) -> int:
        if not self._settings:
            return default
        try:
            return int(self._settings.get(key, default))
        except (TypeError, ValueError):
            return default

    def _get_str(self, key: str, default: str) -> str:
        if not self._settings:
            return default
        val = self._settings.get(key, default)
        return str(val).strip() if val is not None else default

    def _get_list(self, key: str) -> list:
        if not self._settings:
            return []
        val = self._settings.get(key, [])
        if isinstance(val, list):
            return [str(v) for v in val if v]
        return []

    def _get_secret(self, key: str) -> Optional[str]:
        if not self._settings:
            return None
        try:
            return self._settings.get_secret(key)
        except Exception:
            return None


# ---------------------------------------------------------------------------
# Row helper (avoids passing raw dicts to Jinja2 as objects)
# ---------------------------------------------------------------------------

def _alias_bdu_ids(row: dict) -> list:
    """The row's BDU ids minus the one it is keyed on.

    A BDU-keyed finding already shows its primary id where a CVE would be, so
    repeating it in the alias line below says the same thing twice.  What is
    left is the genuinely additional ids, which is what the line is for.
    """
    ids = list(row.get("bdu_ids") or [])
    if row.get("is_bdu_only"):
        primary = row.get("cve")
        return [b for b in ids if b != primary]
    return ids


def _card_tags(row: dict) -> list:
    """Telegram card tags, in display order, each icon + label.

    Built here rather than in the template because Telegram renders plain
    text: the old chain of inline conditionals carried the separator *inside*
    each branch, so a finding with no KEV tag produced a line starting with
    two stray spaces.  HTML collapses that, a chat message does not.

    KEV is two distinct facts — CISA's federal catalogue (which carries
    remediation due dates) and VulnCheck's broader list — so a CVE on both
    gets both tags.  Exploit follows KEV membership from either source, since
    "known exploited" is what KEV means; the VulnCheck XDB ``has_exploit``
    flag still drives the score, but no longer the tag.
    """
    sources = row.get("kev_sources") or []
    tags = []
    if "cisa_kev" in sources:
        tags.append("‼️ CISA KEV")
    if "vulncheck_kev" in sources:
        tags.append("🧨 KEV")
    if row.get("is_kev"):
        tags.append("💣 Exploit")
    if row.get("is_trending"):
        tags.append("📈 Trending")
    if row.get("known_ransomware"):
        tags.append("💀 Ransomware")
    return tags


class EmailFindingRow:
    """Attribute-accessible row for email template rendering."""

    def __init__(
        self,
        cve: str,
        severity: str,
        priority_score: float,
        asset_key: str,
        ip: str,
        hostname: str,
        fqdn: str,
        vulnerable_component: str,
        is_kev: bool,
        is_trending: bool,
        known_ransomware: bool,
        has_exploit: bool,
        first_seen,
        bdu_ids: Optional[list] = None,
        kev_sources: Optional[list] = None,
        ai_summary: Optional[str] = None,
    ) -> None:
        # Optional LLM prose (ai.enabled); None renders nothing in the digest.
        self.ai_summary = ai_summary
        self.cve = cve
        self.severity = severity
        self.priority_score = priority_score
        self.asset_key = asset_key
        self.ip = ip
        self.hostname = hostname
        self.fqdn = fqdn
        self.vulnerable_component = vulnerable_component
        self.is_kev = is_kev
        self.is_trending = is_trending
        self.bdu_ids = bdu_ids or []
        self.kev_sources = kev_sources or []
        self.known_ransomware = known_ransomware
        self.has_exploit = has_exploit
        self.first_seen = first_seen
