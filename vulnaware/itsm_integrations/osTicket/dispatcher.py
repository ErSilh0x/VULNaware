"""osTicket ticket dispatcher — ITSM entry point for the osTicket platform.

Groups actionable, unticket'd findings by asset_key (host), same unit Jira
uses.  All SA imports are lazy.

**Why this is "one ticket per host, ever", unlike Jira's create-then-update:**
osTicket's stock REST API supports exactly one operation — ``POST
/tickets.json`` — with no update, no comment, and no lookup-by-number
(``3rdResources/ITSMs/osTicket/setup/doc/api/tickets.md:3-6`` says so
outright; confirmed against the vendored dispatcher, which registers no other
ticket route). So:

1.  Load all scope-eligible findings where ``finding_state.itsm_sent = false``
    joined with any existing ``ticket_id`` for the host (from a finding that
    was already ticketed in a prior run) — same query shape as Jira's.
2.  Group by ``asset_key``.
3.  For each host:
    - If any finding in the group already has a ``ticket_id``: the findings
      are marked ticketed against that SAME number and a ``ticket_linked``
      audit row is written.  **Nothing is sent to osTicket** — there is
      nothing to send it to.  This is the one place this dispatcher diverges
      from Jira's, and it is announced loudly (INFO log, distinct audit
      action, distinct dashboard banner) rather than passing as an ordinary
      ticketed finding, because a new exploited finding on an
      already-ticketed host will not itself reach the service desk.
    - Otherwise: CREATE a new ticket and record the ``ticket_id`` (the
      osTicket ticket **number**, e.g. ``"123456"``) on all findings.
4.  Mark each finding ``itsm_sent=true``, ``ticketed_at=now()``,
    ``ticket_id=<number>`` in ``finding_state``.
5.  Write ``audit_log`` entries.

``ITSMResult.tickets_updated`` is therefore always 0 on this platform — that
is expected, not a bug.
"""
from __future__ import annotations

import logging
from typing import Optional

from vulnaware.itsm_integrations.base import ITSMResult

log = logging.getLogger("vulnaware.itsm.osticket.dispatcher")

# Distinguishes "this host's existing-ticket lookup raised" from "this host
# genuinely has no ticket" (None) in the existing_by_host map _run() builds.
# A bare object() is truthy, so callers must check `is _LOOKUP_FAILED`
# explicitly — a plain truthiness check would treat it as a real ticket
# number and try to link/audit against it.
_LOOKUP_FAILED = object()


class OsTicketDispatcher:
    """Creates osTicket tickets for prioritised findings.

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

    # -- Public API --------------------------------------------------------- #

    def run(self) -> ITSMResult:
        """Raise host tickets for signalled findings.  Scheduled path.

        In manual mode this does nothing: the analyst decides which hosts get
        a ticket, using :meth:`push_host_now` from the vulnerability card —
        same gate, same reasoning, as JiraDispatcher.run.
        """
        result = ITSMResult()
        from vulnaware.config import is_manual_mode
        if is_manual_mode(self._settings):
            result.is_skipped = True
            result.skip_reason = "manual mode — ticketing is by hand from the dashboard"
            log.info("itsm dispatch skipped: engine is in manual mode")
            return result.finish()
        try:
            self._run(result)
        except Exception as exc:
            log.exception("OsTicketDispatcher.run failed")
            result.error = str(exc)
        return result.finish()

    # -- Manual push from the dashboard ------------------------------------- #

    def push_host_now(self, identity_fp: str, actor: str) -> str:
        """Create the ticket for this finding's host, or link to an existing
        one.  Returns a code.

        **The ticket unit is the host**, not the CVE — mirrors
        ``JiraDispatcher.push_host_now``.  Unlike the scheduled path it does
        not require an exploitation signal: an analyst looking at an untagged
        finding has made that call.

        The existing-ticket check runs *before* the client / submitter-
        identity checks, deliberately: linking makes no HTTP call and needs
        no name/email, so a temporarily broken base_url or API key must not
        turn a legitimate link into a spurious ``itsm_unconfigured`` for a
        host that never needed the network at all.

        Outside the manual-mode gate on :meth:`run`, because in manual mode
        this *is* the ticketing path.  ``itsm.osTicket.enabled`` still
        applies: false means "osTicket is not the active platform", which
        clicking cannot change.
        """
        if not self._get_bool("itsm.osTicket.enabled", False):
            return "itsm_disabled"

        row = self._load_finding_for_push(identity_fp)
        if row is None:
            return "not_found"

        asset_key = row["asset_key"]

        try:
            existing = self._existing_ticket_for_host(asset_key)
            if existing:
                # Linking needs no client, no submitter identity and no AI
                # text — nothing is ever sent to osTicket for an
                # already-ticketed host, so none of that is worth requiring
                # (or, for AI text, worth generating) here.
                self._link_to_existing_ticket([row], existing, actor=actor)
                self._mark_ticketed(
                    identity_fp, existing, content_hash=row.get("content_hash"),
                )
                self._session.commit()
                return "itsm_linked"

            client = self._make_client()
            if client is None:
                return "itsm_unconfigured"

            name = self._get_str("itsm.osTicket.from_name", "").strip()
            email = self._get_str("itsm.osTicket.from_email", "").strip()
            if not name or not email:
                return "itsm_unconfigured"

            # Before the payload is built, not after — same reasoning as
            # Jira's push_host_now: the analysis is a field in the ticket
            # body, and the two "send now" buttons must not disagree about
            # whether a fresh finding gets one.  Only reached on the create
            # path: a linked host's ticket body is never rendered, so
            # generating this earlier would waste the call.
            if not row.get("ai_text"):
                row["ai_text"] = self._generate_ai_text_now(row)

            ok, ticket_number = self._create_ticket(
                client, asset_key, [row], name, email,
                self._get_str("itsm.osTicket.topic_id", ""),
                self._get_str("itsm.osTicket.priority_ids", ""),
                actor=actor,
            )
            if not ok or not ticket_number:
                return "itsm_failed"

            self._mark_ticketed(
                identity_fp, ticket_number, content_hash=row.get("content_hash"),
            )
            # No second audit row: _create_ticket already wrote one, and it
            # now carries *actor* — same convention as Jira's.
            self._session.commit()
            return "itsm_sent"
        except Exception as exc:
            log.error("itsm.osticket: manual push failed for %s: %s", identity_fp, exc)
            self._session.rollback()
            return "itsm_failed"

    def _load_finding_for_push(self, identity_fp: str) -> Optional[dict]:
        """One finding, with no eligibility filtering — same columns the
        batch loader reads."""
        from sqlalchemy import text
        row = self._session.execute(
            text("""
                SELECT
                    f.identity_fp, f.cve, f.asset_key, f.ip, f.hostname, f.fqdn,
                    f.severity, f.vulnerable_component, f.content_hash,
                    f.description, f.patch, f.how_to_fix,
                    f.bdu_ids, f.cwe_ids, f.ghsa_ids, f.pt_ids,
                    f.pysec_ids, f.vendor_ids, f.other_ids,
                    fp.priority_score, fp.is_kev, fp.is_trending, fp.kev_sources,
                    fp.known_ransomware, fp.has_exploit,
                    fat.text AS ai_text
                FROM all_findings f
                LEFT JOIN finding_priority fp ON f.identity_fp = fp.identity_fp
                LEFT JOIN finding_ai_text fat ON f.identity_fp = fat.identity_fp
                WHERE f.identity_fp = :fp
            """),
            {"fp": identity_fp},
        ).mappings().first()
        return dict(row) if row else None

    # -- Internal ----------------------------------------------------------- #

    def _run(self, result: ITSMResult) -> None:
        if not self._get_bool("itsm.osTicket.enabled", False):
            log.info("itsm.osticket: disabled — skipping")
            return

        client = self._make_client()
        if client is None:
            log.error("itsm.osticket: client could not be built (missing base_url / api key)")
            result.error = "osTicket client not configured"
            return

        name = self._get_str("itsm.osTicket.from_name", "").strip()
        email = self._get_str("itsm.osTicket.from_email", "").strip()
        if not name or not email:
            log.error("itsm.osticket: itsm.osTicket.from_name / from_email not set")
            result.error = "itsm.osTicket.from_name / from_email not configured"
            return

        topic_id = self._get_str("itsm.osTicket.topic_id", "")
        priority_ids = self._get_str("itsm.osTicket.priority_ids", "")

        groups = self._load_findings_by_host()
        if not groups:
            log.info("itsm.osticket: no unticket'd eligible findings")
            return

        log.info("itsm.osticket: %d host(s) to process", len(groups))

        # Resolved once per host, up front — reused below both to skip the
        # AI top-up for hosts that will only be linked (a linked ticket body
        # is never rendered or sent, so generating and storing an analysis
        # for it wastes a call that ai.max_calls_per_run could otherwise
        # spend on a host that IS about to be created) and inside the loop,
        # rather than querying the same thing twice per host.
        #
        # Each lookup is isolated in its own try/except — a comprehension
        # calling _existing_ticket_for_host for every host with no per-host
        # guard would let one failing lookup raise out of this whole method,
        # aborting every host's processing including ones already resolved
        # successfully.  That is exactly the resilience the per-host
        # try/except in the loop below exists to give create/link failures;
        # the lookup deserves the same isolation.
        existing_by_host: dict = {}
        for ak in groups:
            try:
                existing_by_host[ak] = self._existing_ticket_for_host(ak)
            except Exception as exc:
                self._rollback_quietly()
                log.error("itsm.osticket: existing-ticket lookup failed for host %s: %s", ak, exc)
                result.errors.append(f"{ak}: {exc}")
                result.findings_skipped += len(groups[ak])
                existing_by_host[ak] = _LOOKUP_FAILED

        to_create = {
            ak: fs for ak, fs in groups.items() if existing_by_host[ak] is None
        }
        self._top_up_ai_text(to_create)

        for asset_key, findings in groups.items():
            existing_ticket = existing_by_host[asset_key]
            if existing_ticket is _LOOKUP_FAILED:
                continue  # already recorded as an error above

            try:
                if existing_ticket:
                    self._link_to_existing_ticket(findings, existing_ticket)
                    for f in findings:
                        self._mark_ticketed(
                            f["identity_fp"], existing_ticket,
                            content_hash=f.get("content_hash"),
                        )
                        result.findings_ticketed += 1
                    self._session.commit()
                    continue

                ok, ticket_number = self._create_ticket(
                    client, asset_key, findings, name, email, topic_id, priority_ids,
                )
                if ok and ticket_number:
                    result.tickets_created += 1
                    for f in findings:
                        self._mark_ticketed(
                            f["identity_fp"], ticket_number,
                            content_hash=f.get("content_hash"),
                        )
                        result.findings_ticketed += 1
                    # Commit per host: the ticket already exists in osTicket,
                    # and losing the uncommitted ticket_id on a worker restart
                    # would create a duplicate ticket next run.
                    self._session.commit()
                else:
                    result.findings_skipped += len(findings)
                    result.errors.append(f"Failed for host: {asset_key}")
            except Exception as exc:
                # Roll back FIRST — same reasoning as Jira's: without it a DB
                # error on one host leaves the session unusable, and every
                # remaining host still creates a real osTicket ticket over
                # HTTP while failing to record its number, duplicating every
                # remaining host's ticket on the next run.
                self._rollback_quietly()
                log.error("itsm.osticket: error processing host %s: %s", asset_key, exc)
                result.errors.append(f"{asset_key}: {exc}")
                result.findings_skipped += len(findings)

        self._session.commit()

    def _create_ticket(
        self, client, asset_key: str, findings: list, name: str, email: str,
        topic_id: str, priority_ids: str, *, actor: str = "system",
    ):
        from vulnaware.itsm_integrations.osTicket.payload_builder import build_create_payload
        payload = build_create_payload(
            asset_key, findings, name=name, email=email,
            topic_id=topic_id, priority_ids=priority_ids,
        )
        ok, ticket_number, error = client.create_ticket(payload)
        if ok and ticket_number:
            log.info(
                "osticket: created #%s for host=%s findings=%d",
                ticket_number, asset_key, len(findings),
            )
            self._audit_all(
                findings, "ticket_created", f"ticket={ticket_number}", actor=actor,
            )
            return True, ticket_number
        log.error("osticket: create failed for host=%s: %s", asset_key, error)
        return False, None

    def _link_to_existing_ticket(
        self, findings: list, ticket_number: str, *, actor: str = "system",
    ) -> None:
        """Attach *findings* to a host's existing ticket without sending
        anything to osTicket — see the module docstring for why this
        dispatcher cannot update a ticket it has already created.
        """
        log.info(
            "osticket: host already has ticket #%s — linking %d finding(s) "
            "without notifying osTicket (no update endpoint)",
            ticket_number, len(findings),
        )
        self._audit_all(
            findings, "ticket_linked",
            f"ticket={ticket_number} (osTicket has no update endpoint; "
            "attached without notifying the desk)",
            actor=actor,
        )

    # -- Optional AI comment (ai.enabled) ----------------------------------- #

    # Wall-clock cap on the pre-ticket top-up — see JiraDispatcher's constant
    # of the same name for why calls alone are not enough.
    _TOP_UP_DEADLINE_SECONDS = 60

    def _top_up_ai_text(self, groups: dict) -> None:
        """Generate AI text for anything in this run that has none yet.

        Same reasoning and shape as ``JiraDispatcher._top_up_ai_text``: a
        prioritise pass that hit ``ai.max_calls_per_run`` leaves findings
        scored but unenriched, and once a ticket is raised the finding is
        marked ticketed and never revisited.
        """
        try:
            from vulnaware.ai.enricher import AiEnricher
            missing = [
                f for findings in groups.values() for f in findings
                if not f.get("ai_text")
            ]
            AiEnricher(self._session, self._settings).run(
                identity_fps=[
                    f["identity_fp"] for findings in groups.values() for f in findings
                ],
                missing_only=True,
                deadline_seconds=self._TOP_UP_DEADLINE_SECONDS,
            )
            self._attach_ai_text(missing)
        except Exception as exc:
            log.warning("itsm.osticket: AI top-up skipped: %s", exc)
            self._rollback_quietly()

    def _attach_ai_text(self, findings: list) -> None:
        """Fill ``ai_text`` on *findings* from the table, in one query.

        Never raises: the analyses are optional and a ticket must go out
        regardless, so a failure here costs the prose, not the run.
        """
        if not findings:
            return
        from sqlalchemy import text as sql_text
        try:
            rows = self._session.execute(
                sql_text(
                    "SELECT identity_fp, text FROM finding_ai_text "
                    "WHERE identity_fp = ANY(:fps)"
                ),
                {"fps": [f["identity_fp"] for f in findings]},
            ).all()
        except Exception as exc:
            log.warning("itsm.osticket: AI text read-back failed: %s", exc)
            self._rollback_quietly()
            return
        texts = {fp: txt for fp, txt in rows if txt}
        for f in findings:
            text = texts.get(f["identity_fp"])
            if text:
                f["ai_text"] = text

    # A dashboard button has a user waiting on it — same budget as Jira's
    # _MANUAL_AI_TIMEOUT.
    _MANUAL_AI_TIMEOUT = 10

    def _generate_ai_text_now(self, finding: dict) -> Optional[str]:
        """Generate and store the analysis for one finding, or return None.

        Used only when a manual push finds a cold cache.  Goes through the
        enricher so the prompt is built from the same feed-joined context the
        scheduled path uses.
        """
        try:
            from vulnaware.ai.enricher import AiEnricher
            result = AiEnricher(self._session, self._settings).run(
                identity_fps=[finding["identity_fp"]],
                missing_only=True,
                deadline_seconds=self._MANUAL_AI_TIMEOUT,
            )
            if not result.generated:
                return None
            from sqlalchemy import text as sql_text
            row = self._session.execute(
                sql_text("SELECT text FROM finding_ai_text WHERE identity_fp = :fp"),
                {"fp": finding["identity_fp"]},
            ).first()
            return row[0] if row else None
        except Exception as exc:
            log.warning("itsm.osticket: cold-cache AI generation failed: %s", exc)
            self._rollback_quietly()
            return None

    def _rollback_quietly(self) -> None:
        """Clear a failed statement so the run can keep using the session."""
        try:
            self._session.rollback()
        except Exception as exc:
            log.warning("itsm.osticket: rollback after AI failure failed: %s", exc)

    # -- DB helpers --------------------------------------------------------- #

    def _load_findings_by_host(self) -> dict:
        """Return {asset_key: [finding_dict, …]} for unticket'd actionable
        findings.

        Actionable = in scope AND carrying an exploitation signal — identical
        gate to JiraDispatcher._load_findings_by_host, held in step by
        tests/test_itsm_osticket.py's SQL-parity assertions.
        """
        from sqlalchemy import text
        from vulnaware.prioritisation.scope import SIGNAL_SQL
        rows = self._session.execute(
            text(f"""
                SELECT
                    f.identity_fp, f.cve, f.asset_key, f.ip, f.hostname, f.fqdn,
                    f.severity, f.vulnerable_component, f.content_hash,
                    f.description, f.patch, f.how_to_fix,
                    f.bdu_ids, f.cwe_ids, f.ghsa_ids, f.pt_ids,
                    f.pysec_ids, f.vendor_ids, f.other_ids,
                    fp.priority_score, fp.is_kev, fp.is_trending, fp.kev_sources,
                    fp.known_ransomware, fp.has_exploit,
                    fat.text AS ai_text,
                    COALESCE(fs.itsm_sent, false) AS itsm_sent,
                    fs.ticket_id
                FROM all_findings f
                JOIN finding_priority fp ON f.identity_fp = fp.identity_fp
                LEFT JOIN finding_state fs ON f.identity_fp = fs.identity_fp
                LEFT JOIN finding_ai_text fat ON f.identity_fp = fat.identity_fp
                WHERE fp.scope_eligible = true
                  AND {SIGNAL_SQL}
                  AND COALESCE(fs.itsm_sent, false) = false
                ORDER BY fp.priority_score DESC
            """)
        ).mappings().all()

        groups: dict = {}
        for row in rows:
            d = dict(row)
            groups.setdefault(d["asset_key"], []).append(d)
        return groups

    def _existing_ticket_for_host(self, asset_key: str) -> Optional[str]:
        """Return an existing ticket_id for *asset_key*, or None.

        Same two invariants as JiraDispatcher's: must NOT also require
        itsm_sent=true (an escalated finding gets that flag reset, and if it
        is the host's only finding the lookup would miss the existing ticket
        and create a duplicate), and ORDER BY keeps it deterministic.
        """
        from sqlalchemy import text
        row = self._session.execute(
            text("""
                SELECT fs.ticket_id
                FROM finding_state fs
                JOIN all_findings f ON fs.identity_fp = f.identity_fp
                WHERE f.asset_key = :ak
                  AND fs.ticket_id IS NOT NULL
                ORDER BY fs.ticket_id
                LIMIT 1
            """),
            {"ak": asset_key},
        ).mappings().first()
        return row["ticket_id"] if row else None

    def _mark_ticketed(
        self, identity_fp: str, ticket_number: str, *,
        content_hash: Optional[str] = None,
    ) -> None:
        # Same shape as JiraDispatcher._mark_ticketed, including seeding the
        # REAL content_hash on the INSERT arm — seeding '' would make the
        # next scanner import see a hash change and reset every sent flag,
        # re-ticketing something unchanged.
        from sqlalchemy import text
        self._session.execute(
            text("""
                INSERT INTO finding_state
                    (identity_fp, content_hash, itsm_sent, ticketed_at, ticket_id)
                VALUES (:fp, :ch, true, now(), :tk)
                ON CONFLICT (identity_fp) DO UPDATE
                SET itsm_sent    = true,
                    ticketed_at  = COALESCE(finding_state.ticketed_at, now()),
                    ticket_id    = :tk
            """),
            {"fp": identity_fp, "tk": ticket_number, "ch": content_hash or ""},
        )

    def _audit_all(
        self, findings: list, action: str, message: str, *, actor: str = "system",
    ) -> None:
        from sqlalchemy import text
        for f in findings:
            self._session.execute(
                text("""
                    INSERT INTO audit_log (identity_fp, actor, action, message)
                    VALUES (:fp, :actor, :action, :msg)
                """),
                {"fp": f["identity_fp"], "actor": actor,
                 "action": action, "msg": message},
            )

    # -- Settings helpers --------------------------------------------------- #

    def _make_client(self):
        base_url = self._get_str("itsm.osTicket.base_url", "")
        api_key = self._get_secret("itsm.osTicket.api")
        if not base_url or not api_key:
            return None
        from vulnaware import net_proxy
        from vulnaware.itsm_integrations.osTicket.client import OsTicketClient
        return OsTicketClient(
            base_url, api_key,
            opener=net_proxy.build_opener(self._settings, "itsm"),
        )

    def _get_bool(self, key: str, default: bool) -> bool:
        if not self._settings:
            return default
        val = self._settings.get(key, default)
        if isinstance(val, bool):
            return val
        return str(val).strip().lower() in {"true", "yes", "1", "on"}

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

    def _get_secret(self, key: str) -> Optional[str]:
        if not self._settings:
            return None
        try:
            return self._settings.get_secret(key)
        except Exception:
            return None
