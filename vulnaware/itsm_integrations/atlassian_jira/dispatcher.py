"""Jira Service Management ticket dispatcher — Phase 5 ITSM entry point.

Groups actionable, unticket'd findings by asset_key (host), then creates or
updates one JSM customer request per host.  All SA imports are lazy.

Which API does what
-------------------
New tickets go through ``POST /rest/servicedeskapi/request`` so they carry a
**request type** — that is what puts them in the portal and the queue and
starts the SLA clock.  Updates go through the platform API, because the
Service Desk API has no update endpoint.  The service desk and request type
ids are resolved from the configured project key and request type *name* once
per run.

Ticket dedup logic
------------------
1.  Load all scope-eligible findings where ``finding_state.itsm_sent = false``
    joined with any existing ``ticket_id`` for the host (from a finding that
    was already ticketed in a prior run).
2.  Group by ``asset_key``.
3.  For each host:
    - If any finding in the group already has a ``ticket_id``: UPDATE that
      ticket's description + add a comment listing new CVEs.
    - Otherwise: CREATE a new ticket and record the ``ticket_id`` on all
      findings.
4.  Mark each finding ``itsm_sent=true``, ``ticketed_at=now()``,
    ``ticket_id=<key>`` in ``finding_state``.
5.  Write ``audit_log`` entries.
"""
from __future__ import annotations

import logging
from typing import Optional

from vulnaware.itsm_integrations.base import ITSMResult

log = logging.getLogger("vulnaware.itsm.jira.dispatcher")


class JiraDispatcher:
    """Creates / updates Jira issues for prioritised findings.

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
        """Raise or refresh host tickets for signalled findings.  Scheduled path.

        In manual mode this does nothing: the analyst decides which hosts get
        a ticket, using :meth:`push_host_now` from the vulnerability card.  The
        gate is here, not only in the worker, so no caller can raise tickets on
        a schedule while the operator has asked for manual control.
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
            log.exception("JiraDispatcher.run failed")
            result.error = str(exc)
        return result.finish()

    # -- Manual push from the dashboard ------------------------------------- #

    def push_host_now(self, identity_fp: str, actor: str) -> str:
        """Create or update the ticket for this finding's host.  Returns a code.

        **The ticket unit is the host**, not the CVE — so this raises or
        refreshes the one ticket covering the finding's ``asset_key``, exactly
        as the scheduled run would.  Clicking it on a second finding for the
        same host updates that ticket rather than opening another.

        Unlike the scheduled path it does not require an exploitation signal:
        an analyst looking at an untagged finding has made that call.  It stays
        in the ticket afterwards — ``_load_all_findings_for_host`` keeps
        anything already carrying a ``ticket_id``, so the next scheduled
        rebuild of the description does not quietly drop it.

        Outside the manual-mode gate on :meth:`run`, because in manual mode
        this *is* the ticketing path.  ``itsm.jira.enabled`` still applies:
        false means "Jira is not the active platform", which clicking cannot
        change.
        """
        if not self._get_bool("itsm.jira.enabled", False):
            return "itsm_disabled"

        row = self._load_finding_for_push(identity_fp)
        if row is None:
            return "not_found"

        client = self._make_client()
        if client is None:
            return "itsm_unconfigured"

        project_key = self._get_str("itsm.jira.project_key", "")
        if not project_key:
            return "itsm_unconfigured"

        _sd, _rt, err = self._resolve_jsm_ids(client, project_key)
        if err:
            log.error("itsm.jira: %s", err)
            return "itsm_resolve_failed"

        asset_key = row["asset_key"]

        # Before the payload is built, not after: the analysis is a field in
        # the description now.  Reaching here with nothing stored means a Push
        # to ITSM on a finding the enricher has not seen yet — manual Notify
        # generates in that situation, and the two buttons must not disagree
        # about whether a fresh finding gets an analysis.
        if not row.get("ai_text"):
            row["ai_text"] = self._generate_ai_text_now(row)

        try:
            existing = self._existing_ticket_for_host(asset_key)
            if existing:
                ok, key = self._update_ticket(
                    client, existing, asset_key, [row],
                    self._get_int("itsm.jira.api_version", 3),
                    always_include=[row], actor=actor,
                )
            else:
                ok, key = self._create_ticket(
                    client, asset_key, [row], _sd, _rt, actor=actor,
                )
            if not ok or not key:
                return "itsm_failed"

            self._mark_ticketed(
                identity_fp, key, content_hash=row.get("content_hash"),
            )
            # No second audit row: _create_ticket / _update_ticket already wrote
            # one, and it now carries *actor* — which is what distinguishes a
            # manual push from a scheduled one.  See db/models/audit.py.
            self._session.commit()
            return "itsm_sent"
        except Exception as exc:
            log.error("itsm.jira: manual push failed for %s: %s", identity_fp, exc)
            self._session.rollback()
            return "itsm_failed"

    def _load_finding_for_push(self, identity_fp: str) -> Optional[dict]:
        """One finding, with no eligibility filtering — same columns the
        ticket builders read from the batch loaders."""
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
        if not self._get_bool("itsm.jira.enabled", False):
            log.info("itsm.jira: disabled — skipping")
            return

        client = self._make_client()
        if client is None:
            log.error("itsm.jira: client could not be built (missing base_url / credentials)")
            result.error = "Jira client not configured"
            return

        project_key = self._get_str("itsm.jira.project_key", "")
        if not project_key:
            log.error("itsm.jira: itsm.jira.project_key not set")
            result.error = "itsm.jira.project_key not configured"
            return

        api_version = self._get_int("itsm.jira.api_version", 3)

        # Resolve the JSM ids before touching any finding.  A request type
        # that cannot be resolved must abort the whole run rather than let
        # every host fail one at a time — and the operator needs the list of
        # valid names, which is the one thing they cannot easily discover.
        service_desk_id, request_type_id, resolve_err = self._resolve_jsm_ids(
            client, project_key,
        )
        if resolve_err:
            log.error("itsm.jira: %s", resolve_err)
            result.error = resolve_err
            return

        # Load all unticket'd findings + any existing ticket_id per host
        groups = self._load_findings_by_host()
        if not groups:
            log.info("itsm.jira: no unticket'd eligible findings")
            return

        log.info("itsm.jira: %d host(s) to process", len(groups))

        self._top_up_ai_text(groups)

        for asset_key, findings in groups.items():
            # Find existing ticket (may be on a previously-ticketed sibling)
            existing_ticket_id = self._existing_ticket_for_host(asset_key)

            try:
                if existing_ticket_id:
                    ok, ticket_key = self._update_ticket(
                        client, existing_ticket_id, asset_key, findings, api_version
                    )
                    if ok:
                        result.tickets_updated += 1
                else:
                    ok, ticket_key = self._create_ticket(
                        client, asset_key, findings,
                        service_desk_id, request_type_id,
                    )
                    if ok:
                        result.tickets_created += 1

                if ok and ticket_key:
                    for f in findings:
                        self._mark_ticketed(
                            f["identity_fp"], ticket_key,
                            content_hash=f.get("content_hash"),
                        )
                        result.findings_ticketed += 1
                    # Commit per host: the ticket already exists in Jira, and
                    # losing the uncommitted ticket_id marks on a worker
                    # restart would create a duplicate ticket next run.
                    self._session.commit()
                else:
                    result.findings_skipped += len(findings)
                    if ok is False:
                        result.errors.append(f"Failed for host: {asset_key}")
            except Exception as exc:
                # Roll back FIRST.  Without it a DB error on one host left the
                # session deactivated, so every remaining host still created a
                # real Jira ticket over HTTP and then failed to record its
                # ticket_id — and _existing_ticket_for_host found nothing next
                # run, so the whole tail of the fleet got duplicate tickets,
                # every run, forever.  Rolling back keeps the loop's remaining
                # hosts on a usable session.
                self._rollback_quietly()
                log.error("jira: error processing host %s: %s", asset_key, exc)
                result.errors.append(f"{asset_key}: {exc}")
                result.findings_skipped += len(findings)

        self._session.commit()

    def _resolve_jsm_ids(self, client, project_key: str):
        """Resolve (service_desk_id, request_type_id, error) for this run.

        Config names things the way the operator sees them — a project key and
        a request type *name* — and the ids are looked up here.  The numeric
        ids are only visible in JSM admin URLs, so asking for them in config
        would make a correct setup hard to reach.
        """
        request_type_name = self._get_str("itsm.jira.request_type", "").strip()
        if not request_type_name:
            return None, None, "itsm.jira.request_type not configured"

        desks = client.get_service_desks()
        if not desks:
            return None, None, (
                "no service desks returned — is this a Jira Service Management "
                "project, and does the API account have agent access?"
            )
        wanted = project_key.strip().lower()
        desk = next(
            (d for d in desks if str(d.get("projectKey", "")).lower() == wanted), None,
        )
        if desk is None:
            available = ", ".join(sorted(str(d.get("projectKey")) for d in desks))
            return None, None, (
                f"project key {project_key!r} is not a service desk "
                f"(available: {available})"
            )
        service_desk_id = desk.get("id")

        types = client.get_request_types(service_desk_id)
        wanted_type = request_type_name.lower()
        rt = next(
            (t for t in types if str(t.get("name", "")).lower() == wanted_type), None,
        )
        if rt is None:
            available = ", ".join(sorted(str(t.get("name")) for t in types)) or "none"
            return None, None, (
                f"request type {request_type_name!r} not found on service desk "
                f"{project_key} (available: {available})"
            )

        log.info(
            "jira: resolved service_desk=%s request_type=%s (%s)",
            service_desk_id, rt.get("id"), request_type_name,
        )
        return service_desk_id, rt.get("id"), None

    def _create_ticket(
        self, client, asset_key: str, findings: list,
        service_desk_id, request_type_id, *, actor: str = "system",
    ):
        from vulnaware.itsm_integrations.atlassian_jira.payload_builder import (
            build_create_request_payload,
        )
        payload = build_create_request_payload(
            asset_key, findings,
            service_desk_id=service_desk_id,
            request_type_id=request_type_id,
        )
        resp = client.create_request(payload)
        # CustomerRequestDTO carries issueKey — the platform API's "key" does
        # not exist here, and reading it would store None as the ticket_id and
        # re-create the ticket on every tick.
        ticket_key = (resp or {}).get("issueKey")
        if ticket_key:
            log.info("jira: created %s for host=%s findings=%d", ticket_key, asset_key, len(findings))
            self._apply_priority(client, ticket_key, findings)
            self._audit_all(
                findings, "ticket_created", f"ticket={ticket_key}", actor=actor,
            )
            return True, ticket_key
        return False, None

    def _apply_priority(
        self, client, ticket_key: str, findings: list, *, with_labels: bool = True,
    ) -> None:
        """Set priority (and optionally labels) on a ticket. Never raises.

        Neither the JSM create nor the platform update can carry these safely:
        ``requestFieldValues`` rejects any field absent from the request type's
        form, and a platform PUT fails *in its entirety* if one field is off the
        edit screen.  So they travel in their own request — and if the project
        does not carry them at all, the ticket is still a perfectly good ticket,
        so the failure is logged and dropped rather than surfaced.

        ``with_labels`` is False on the update path: Jira replaces the whole
        label array, so re-sending ours every tick would strip labels an agent
        added by hand.
        """
        try:
            from vulnaware.itsm_integrations.atlassian_jira.payload_builder import (
                build_priority_payload,
            )
            payload = build_priority_payload(findings, include_labels=with_labels)
            if not client.update_issue(ticket_key, payload):
                log.warning(
                    "jira: priority/labels not applied to %s "
                    "(likely not on the project's edit screen) — ticket is unaffected",
                    ticket_key,
                )
        except Exception as exc:
            log.warning("jira: priority/labels skipped for %s: %s", ticket_key, exc)

    def _update_ticket(
        self, client, ticket_key: str, asset_key: str, findings: list,
        api_version: int, *, always_include: Optional[list] = None,
        actor: str = "system",
    ):
        from vulnaware.itsm_integrations.atlassian_jira.payload_builder import (
            build_update_payload, build_comment_text
        )
        # Load ALL findings for this host (including already-ticketed) for full description
        all_findings = self._load_all_findings_for_host(asset_key)
        # A manually pushed finding may carry no exploitation signal, and the
        # loader above is signal-gated — without this it would be marked
        # ticketed while never appearing in the ticket it was pushed to.
        if always_include:
            seen = {f["identity_fp"] for f in all_findings}
            all_findings += [
                f for f in always_include if f["identity_fp"] not in seen
            ]
        payload = build_update_payload(asset_key, all_findings, api_version=api_version)
        ok = client.update_issue(ticket_key, payload)
        if ok:
            # Priority in its own request, and without labels — see
            # _apply_priority.  Driven by the whole host, not just the new
            # findings, because the ticket covers the host.
            self._apply_priority(
                client, ticket_key, all_findings, with_labels=False,
            )
            new_cves = [f.get("cve") or "—" for f in findings if f.get("cve")]
            if new_cves:
                # Plain text at every api_version: the comment goes through
                # the Service Desk API, which does not take ADF.
                client.add_request_comment(ticket_key, build_comment_text(new_cves))
            log.info("jira: updated %s for host=%s new_findings=%d", ticket_key, asset_key, len(findings))
            self._audit_all(
                findings, "ticket_updated", f"ticket={ticket_key}", actor=actor,
            )
            return True, ticket_key
        return False, None

    # -- Optional AI comment (ai.enabled) ----------------------------------- #

    # Wall-clock cap on the pre-ticket top-up — see the notification
    # dispatcher's constant of the same name for why calls alone are not enough.
    _TOP_UP_DEADLINE_SECONDS = 60

    def _top_up_ai_text(self, groups: dict) -> None:
        """Generate AI text for anything in this run that has none yet.

        Same reasoning as the notification dispatcher's top-up: a prioritise
        pass that hit ``ai.max_calls_per_run`` leaves findings scored but
        unenriched, and once a ticket is raised the finding is marked ticketed
        and never revisited.

        Every finding in the run, not one per host: the ticket body carries an
        "AI analysis" field inside each finding's detail block, so all of them
        can end up in front of a reader.

        A safety net, not the mechanism.  The deadline below covers only a
        handful of findings on a cold cache, and the background sweep at the
        prioritise tail is what actually fills ``finding_ai_text`` — this
        catches the remainder of a pass that hit ``ai.max_calls_per_run``.

        Calls the enricher directly rather than the scheduling layer's job
        wrapper: health alerting belongs to the background pass that sweeps
        everything, not to a ticketing run that sees one batch.

        **Then writes the result back onto the finding dicts.**  ``groups`` was
        read before this ran, so every finding the enricher just generated for
        still carries ``ai_text = None`` in memory — and ``_create_ticket``
        renders straight from these dicts.  Without the write-back a new ticket
        would omit the very analyses this method just paid for, then mark the
        findings ticketed so they are never revisited.  ``_update_ticket`` is
        unaffected because it re-queries, which is exactly why the gap was
        invisible on the update path.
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
            log.warning("itsm.jira: AI top-up skipped: %s", exc)
            self._rollback_quietly()

    def _attach_ai_text(self, findings: list) -> None:
        """Fill ``ai_text`` on *findings* from the table, in one query.

        Only the findings that arrived without text are asked for, so a warm
        cache costs nothing.  Same shape as
        ``NotificationDispatcher._load_ai_texts`` — one round trip for the
        batch rather than one per finding.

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
            log.warning("itsm.jira: AI text read-back failed: %s", exc)
            self._rollback_quietly()
            return
        texts = {fp: txt for fp, txt in rows if txt}
        for f in findings:
            text = texts.get(f["identity_fp"])
            if text:
                f["ai_text"] = text

    # A dashboard button has a user waiting on it, so it cannot sit for
    # ai.timeout_seconds (30s by default) on optional prose.  Mirrors
    # NotificationDispatcher._MANUAL_AI_TIMEOUT.
    _MANUAL_AI_TIMEOUT = 10

    def _generate_ai_text_now(self, finding: dict) -> Optional[str]:
        """Generate and store the analysis for one finding, or return None.

        Used only when a manual push finds a cold cache.  Goes through the
        enricher so the prompt is built from the same feed-joined context the
        scheduled path uses — calling VulnAnalyst directly here would hand it
        the ticketing projection, which has no NVD or KEV columns and would
        produce a visibly poorer analysis than the same finding gets elsewhere.

        Must be called *before* the ticket payload is built: the analysis is a
        field in the description now, not a comment posted afterwards.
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
            log.warning("itsm.jira: cold-cache AI generation failed: %s", exc)
            self._rollback_quietly()
            return None

    def _rollback_quietly(self) -> None:
        """Clear a failed statement so the run can keep using the session."""
        try:
            self._session.rollback()
        except Exception as exc:
            log.warning("itsm.jira: rollback after AI failure failed: %s", exc)

    # -- DB helpers --------------------------------------------------------- #

    def _load_findings_by_host(self) -> dict:
        """Return {asset_key: [finding_dict, …]} for unticket'd actionable findings.

        Actionable = in scope AND carrying an exploitation signal.  A host
        whose findings are all untagged raises no ticket at all.
        """
        from sqlalchemy import text
        from vulnaware.prioritisation.scope import SIGNAL_SQL
        rows = self._session.execute(
            text(f"""
                SELECT
                    f.identity_fp, f.cve, f.asset_key, f.ip, f.hostname, f.fqdn,
                    f.severity, f.vulnerable_component, f.content_hash,
                    -- Rendered into the ticket body by payload_builder; patch
                    -- and how_to_fix also feed the AI prompt (prompt_builder
                    -- reads "patch or how_to_fix").
                    f.description, f.patch, f.how_to_fix,
                    f.bdu_ids, f.cwe_ids, f.ghsa_ids, f.pt_ids,
                    f.pysec_ids, f.vendor_ids, f.other_ids,
                    fp.priority_score, fp.is_kev, fp.is_trending, fp.kev_sources,
                    fp.known_ransomware, fp.has_exploit,
                    -- One "AI analysis" field per finding in the ticket body.
                    -- LEFT JOIN, never a filter: a finding the enricher has
                    -- not reached still gets ticketed, just without prose.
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

    def _load_all_findings_for_host(self, asset_key: str) -> list:
        """All actionable findings for *asset_key* (for ticket description rebuild).

        Applies the same signal gate as :meth:`_load_findings_by_host` — the
        two must agree.  Without it a ticket raised for one known-exploited
        finding would list every untagged finding on the host in its body,
        re-introducing through the description exactly the noise the gate
        exists to keep out.

        **Plus anything already on a ticket**, whatever its signals.  This
        query re-renders the WHOLE description on every update, so a
        signal-only gate silently *removes* rows the ticket already carries:
        a finding pushed by hand from the dashboard (which needs no signal),
        or one whose KEV flag was zeroed by the stale-feed HOLD rule, would
        vanish from an open ticket while ``finding_state`` still claims it was
        ticketed.  Once a finding is in the ticket it stays in the ticket.
        """
        from sqlalchemy import text
        from vulnaware.prioritisation.scope import SIGNAL_SQL
        rows = self._session.execute(
            text(f"""
                SELECT
                    f.identity_fp, f.cve, f.severity, f.vulnerable_component,
                    -- Must stay in step with _load_findings_by_host: this
                    -- query re-renders the WHOLE description on every update,
                    -- so a column missing here silently strips detail the
                    -- ticket was created with.
                    f.description, f.patch, f.how_to_fix,
                    f.bdu_ids, f.cwe_ids, f.ghsa_ids, f.pt_ids,
                    f.pysec_ids, f.vendor_ids, f.other_ids,
                    fp.priority_score, fp.is_kev, fp.is_trending, fp.kev_sources,
                    fp.known_ransomware, fp.has_exploit,
                    fat.text AS ai_text
                FROM all_findings f
                JOIN finding_priority fp ON f.identity_fp = fp.identity_fp
                LEFT JOIN finding_state fs ON f.identity_fp = fs.identity_fp
                LEFT JOIN finding_ai_text fat ON f.identity_fp = fat.identity_fp
                WHERE f.asset_key = :ak AND fp.scope_eligible = true
                  AND ({SIGNAL_SQL} OR fs.ticket_id IS NOT NULL)
                ORDER BY fp.priority_score DESC
            """),
            {"ak": asset_key},
        ).mappings().all()
        return [dict(r) for r in rows]

    def _existing_ticket_for_host(self, asset_key: str) -> Optional[str]:
        """Return an existing ticket_id for *asset_key*, or None."""
        from sqlalchemy import text
        # ticket_id alone identifies the host ticket — do NOT also require
        # itsm_sent=true: an escalated finding gets its itsm_sent flag reset
        # (re-ticket gate), and if it is the host's only finding the lookup
        # would miss the existing ticket and create a duplicate.
        row = self._session.execute(
            text("""
                SELECT fs.ticket_id
                FROM finding_state fs
                JOIN all_findings f ON fs.identity_fp = f.identity_fp
                WHERE f.asset_key = :ak
                  AND fs.ticket_id IS NOT NULL
                -- Deterministic: LIMIT 1 with no ORDER BY let a host carrying
                -- two ticket ids update an arbitrary one, and a different one
                -- across runs. Oldest wins, so the original host ticket stays
                -- the canonical one.
                ORDER BY fs.ticket_id
                LIMIT 1
            """),
            {"ak": asset_key},
        ).mappings().first()
        return row["ticket_id"] if row else None

    def _mark_ticketed(
        self, identity_fp: str, ticket_key: str, *,
        content_hash: Optional[str] = None,
    ) -> None:
        # The INSERT arm fires only when a findings row has no finding_state
        # row yet (a partially-failed prior import).  It must seed the row's
        # REAL content_hash: seeding '' made the next scanner import compare ''
        # against the true hash, classify the finding as changed, and reset
        # every sent flag — re-ticketing and re-notifying something unchanged.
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
            {"fp": identity_fp, "tk": ticket_key, "ch": content_hash or ""},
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
        base_url = self._get_str("itsm.jira.base_url", "")
        user = self._get_str("itsm.jira.user", "")
        token = self._get_secret("itsm.jira.api_token")
        if not base_url or not user or not token:
            return None
        from vulnaware import net_proxy
        from vulnaware.itsm_integrations.atlassian_jira.client import JiraClient
        return JiraClient(
            base_url, user, token,
            api_version=self._get_int("itsm.jira.api_version", 3),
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
