"""GLPI ticket dispatcher — ITSM entry point for the GLPI platform.

Groups actionable, unticket'd findings by asset_key (host), same unit every
other platform uses, and follows Jira's/Znuny's create-then-update model:
GLPI's v2 API supports appending a real followup to an existing ticket,
unlike osTicket's create-only API.

No dual-identifier column pair, unlike Znuny
-----------------------------------------------
GLPI's ticket id is a single plain integer, and it's the same value an agent
sees in the URL (``/front/ticket.form.php?id=N``) — there's no separate
"handle vs display" split the way Znuny's ``TicketID``/``TicketNumber`` are.
``finding_state.ticket_id`` holds it; ``ticket_ref`` stays NULL for GLPI,
same as Jira and osTicket.

**No reconciliation call, ever.** Per the standing decision already applied
to every platform, Vulnaware only talks to an ITSM from inside a ticketing
run (this dispatcher) or a user action (``push_host_now``) — never a
background sync. This dispatcher does not look a ticket up by
``external_id`` (which it does set on create, purely for a human admin
tracing a ticket back to Vulnaware) and does not detect a ticket deleted on
the GLPI side.

Ticket dedup logic
-------------------
1.  Load all scope-eligible findings where ``finding_state.itsm_sent = false``
    joined with any existing ``ticket_id`` for the host (from a finding that
    was already ticketed in a prior run) — same query shape as every sibling.
2.  Group by ``asset_key``.
3.  For each host:
    - If any finding in the group already has a ``ticket_id``: POST a new
      followup to that ticket listing the new CVEs.
    - Otherwise: POST a new ticket and record its id on all findings.
4.  Mark each finding ``itsm_sent=true``, ``ticketed_at=now()``,
    ``ticket_id=<id>`` in ``finding_state``.
5.  Write ``audit_log`` entries.

No config-error abort, unlike Znuny
-------------------------------------
Znuny's dispatcher aborts the whole run on the first
``TicketCreate.InvalidParameter``/``MissingParameter``, because a bad
queue/state/customer_user name fails every host identically and Znuny
*rejects* the create outright. GLPI has no equivalent single "this is
definitely a config problem" signal — no Ticket field is schema-required
(confirmed against the live OpenAPI spec), so a bad ``itilcategories_id`` or
``entities_id`` is far more likely to silently no-op (GLPI writes the ticket
anyway, just uncategorized / in the wrong entity) than to be rejected. So
there is deliberately no config-abort logic here — a create/followup failure
is always treated as a per-host failure, and any GLPI-side
``additional_messages`` are folded into the error Vulnaware records.
"""
from __future__ import annotations

import logging
from typing import Optional

from vulnaware.itsm_integrations.base import ITSMResult

log = logging.getLogger("vulnaware.itsm.glpi.dispatcher")

# Distinguishes "this host's existing-ticket lookup raised" from "this host
# genuinely has no ticket" (None) in the existing_by_host map _run() builds.
# A bare object() is truthy, so callers must check `is _LOOKUP_FAILED`
# explicitly. Same pattern as osTicket's/Znuny's sentinel of the same name,
# and for the same reason — built in from the start here rather than
# retrofitted after a live incident, the way it was for Znuny.
_LOOKUP_FAILED = object()


def _audit_ticket_message(ticket_id) -> str:
    return f"ticket={ticket_id}"


class GlpiDispatcher:
    """Creates / updates GLPI tickets for prioritised findings.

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

    # -- Public API ----------------------------------------------------- #

    def run(self) -> ITSMResult:
        """Raise or refresh host tickets for signalled findings. Scheduled path.

        In manual mode this does nothing: the analyst decides which hosts get
        a ticket, using :meth:`push_host_now` from the vulnerability card.
        The gate is here, not only in the worker, so no caller can raise
        tickets on a schedule while the operator has asked for manual
        control.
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
            log.exception("GlpiDispatcher.run failed")
            result.error = str(exc)
        return result.finish()

    # -- Manual push from the dashboard ---------------------------------- #

    def push_host_now(self, identity_fp: str, actor: str) -> str:
        """Create or update the ticket for this finding's host. Returns a code.

        **The ticket unit is the host**, not the CVE — so this raises or
        refreshes the one ticket covering the finding's ``asset_key``, exactly
        as the scheduled run would. Clicking it on a second finding for the
        same host updates that ticket rather than opening another.

        Unlike the scheduled path it does not require an exploitation signal:
        an analyst looking at an untagged finding has made that call.

        Outside the manual-mode gate on :meth:`run`, because in manual mode
        this *is* the ticketing path. ``itsm.glpi.enabled`` still applies:
        false means "GLPI is not the active platform", which clicking cannot
        change.
        """
        if not self._get_bool("itsm.glpi.enabled", False):
            return "itsm_disabled"

        row = self._load_finding_for_push(identity_fp)
        if row is None:
            return "not_found"

        client = self._make_client()
        if client is None:
            return "itsm_unconfigured"

        asset_key = row["asset_key"]

        try:
            existing_id = self._existing_ticket_for_host(asset_key)

            # Before the payload is built, not after: the analysis is a
            # field in the ticket content now. Reaching here with nothing
            # stored means a Push to ITSM on a finding the enricher has not
            # seen yet — manual Notify generates in that situation, and the
            # two buttons must not disagree about whether a fresh finding
            # gets an analysis. Resolved to *after* the existing-ticket
            # lookup and skipped entirely when one is found: a followup body
            # (build_followup_html) never renders ai_text — only a create's
            # full body (build_content_html) does — so generating one here
            # for a host that is about to get a followup would make the
            # analyst wait on a synchronous LLM call for prose nothing will
            # ever show, exactly the reasoning _run's _top_up_ai_text
            # already applies to the scheduled path.
            if not existing_id and not row.get("ai_text"):
                row["ai_text"] = self._generate_ai_text_now(row)

            if existing_id:
                ok, ticket_id, _err = self._update_ticket(
                    client, existing_id, asset_key, [row], actor=actor,
                )
            else:
                ok, ticket_id, _err = self._create_ticket(
                    client, asset_key, [row], actor=actor,
                )
            if not ok or not ticket_id:
                return "itsm_failed"

            self._mark_ticketed(
                identity_fp, ticket_id, content_hash=row.get("content_hash"),
            )
            # No second audit row: _create_ticket / _update_ticket already
            # wrote one, and it now carries *actor* — which is what
            # distinguishes a manual push from a scheduled one.
            self._session.commit()
            return "itsm_sent"
        except Exception as exc:
            log.error("itsm.glpi: manual push failed for %s: %s", identity_fp, exc)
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

    # -- Internal --------------------------------------------------------- #

    def _run(self, result: ITSMResult) -> None:
        if not self._get_bool("itsm.glpi.enabled", False):
            log.info("itsm.glpi: disabled — skipping")
            return

        client = self._make_client()
        if client is None:
            log.error("itsm.glpi: client could not be built (missing base_url / credentials)")
            result.error = "GLPI client not configured"
            return

        groups = self._load_findings_by_host()
        if not groups:
            log.info("itsm.glpi: no unticket'd eligible findings")
            return

        log.info("itsm.glpi: %d host(s) to process", len(groups))

        # Resolved once per host, up front — each lookup isolated in its own
        # try/except. A comprehension calling _existing_ticket_for_host for
        # every host with no per-host guard would let one failing lookup (a
        # DB hiccup) raise out of this whole method, aborting every host's
        # processing including ones already resolved successfully.
        existing_by_host: dict = {}
        for ak in groups:
            try:
                existing_by_host[ak] = self._existing_ticket_for_host(ak)
            except Exception as exc:
                self._rollback_quietly()
                log.error(
                    "itsm.glpi: existing-ticket lookup failed for host %s: %s",
                    ak, exc,
                )
                result.errors.append(f"{ak}: {exc}")
                result.findings_skipped += len(groups[ak])
                existing_by_host[ak] = _LOOKUP_FAILED

        # AI top-up only for hosts about to get a brand-new ticket: a
        # followup's body (build_followup_html) never renders ai_text — only
        # a create's full body (build_content_html) does — so generating and
        # storing an analysis for a followup-bound finding spends
        # ai.max_calls_per_run on prose nothing will ever show.
        to_create = {
            ak: fs for ak, fs in groups.items()
            if existing_by_host[ak] is not _LOOKUP_FAILED and existing_by_host[ak] is None
        }
        self._top_up_ai_text(to_create)

        for asset_key, findings in groups.items():
            existing_id = existing_by_host[asset_key]
            if existing_id is _LOOKUP_FAILED:
                continue  # already recorded as an error above

            try:
                if existing_id:
                    ok, ticket_id, err = self._update_ticket(client, existing_id, asset_key, findings)
                    if ok:
                        result.tickets_updated += 1
                else:
                    ok, ticket_id, err = self._create_ticket(client, asset_key, findings)
                    if ok:
                        result.tickets_created += 1

                if ok and ticket_id:
                    for f in findings:
                        self._mark_ticketed(
                            f["identity_fp"], ticket_id, content_hash=f.get("content_hash"),
                        )
                        result.findings_ticketed += 1
                    # Commit per host: the ticket already exists in GLPI, and
                    # losing the uncommitted ticket_id marks on a worker
                    # restart would create a duplicate ticket next run.
                    self._session.commit()
                else:
                    result.findings_skipped += len(findings)
                    if err:
                        result.errors.append(f"{asset_key}: {err}")
                    else:
                        result.errors.append(f"Failed for host: {asset_key}")
            except Exception as exc:
                # Roll back FIRST. Without it a DB error on one host left the
                # session deactivated, so every remaining host still created
                # a real GLPI ticket over HTTP and then failed to record its
                # ticket_id — and _existing_ticket_for_host found nothing
                # next run, so the whole tail of the fleet got duplicate
                # tickets, every run, forever. Rolling back keeps the loop's
                # remaining hosts on a usable session.
                self._rollback_quietly()
                log.error("glpi: error processing host %s: %s", asset_key, exc)
                result.errors.append(f"{asset_key}: {exc}")
                result.findings_skipped += len(findings)

        self._session.commit()

    def _create_ticket(
        self, client, asset_key: str, findings: list, *, actor: str = "system",
    ):
        from vulnaware.itsm_integrations.glpi.payload_builder import build_create_payload
        itilcategories_id = self._get_optional_int("itsm.glpi.itilcategories_id")
        payload = build_create_payload(
            asset_key, findings,
            type_name=self._get_str("itsm.glpi.type", ""),
            urgency_names=self._get_str("itsm.glpi.urgency_names", ""),
            itilcategories_id=itilcategories_id,
        )
        entities_id = self._get_optional_int("itsm.glpi.entities_id")
        ok, data, err = client.create_ticket(payload, entities_id=entities_id)
        if not ok:
            return False, None, err

        ticket_id = (data or {}).get("id")
        if ticket_id is not None:
            log.info(
                "glpi: created ticket_id=%s for host=%s findings=%d",
                ticket_id, asset_key, len(findings),
            )
            ticket_id = str(ticket_id)
            self._audit_all(
                findings, "ticket_created", _audit_ticket_message(ticket_id), actor=actor,
            )
            return True, ticket_id, None
        return False, None, "Ticket create returned no id"

    def _update_ticket(
        self, client, ticket_id, asset_key: str, findings: list, *, actor: str = "system",
    ):
        from vulnaware.itsm_integrations.glpi.payload_builder import build_followup_payload
        # Only the findings new to THIS run go in the followup — see
        # payload_builder.build_followup_html's docstring for why an update
        # does not re-render the whole host, unlike Jira's description PUT.
        payload = build_followup_payload(asset_key, findings)
        ok, data, err = client.add_followup(ticket_id, payload)
        if ok:
            log.info(
                "glpi: updated ticket_id=%s for host=%s new_findings=%d",
                ticket_id, asset_key, len(findings),
            )
            self._audit_all(
                findings, "ticket_updated", _audit_ticket_message(ticket_id), actor=actor,
            )
            return True, str(ticket_id), None
        log.error("glpi: update failed for ticket_id=%s: %s", ticket_id, err)
        return False, None, err

    # -- Optional AI top-up (ai.enabled) ---------------------------------- #

    # Wall-clock cap on the pre-ticket top-up — see the notification
    # dispatcher's constant of the same name for why calls alone are not
    # enough.
    _TOP_UP_DEADLINE_SECONDS = 60

    def _top_up_ai_text(self, groups: dict) -> None:
        """Generate AI text for anything in this run that has none yet.

        Same reasoning as every sibling dispatcher's top-up: a prioritise
        pass that hit ``ai.max_calls_per_run`` leaves findings scored but
        unenriched, and once a ticket is raised the finding is marked
        ticketed and never revisited.

        Every finding in the run, not one per host: the ticket body carries
        an "AI analysis" field inside each finding's detail block.

        Then writes the result back onto the finding dicts — ``groups`` was
        read before this ran, so a finding the enricher just generated for
        still carries ``ai_text = None`` in memory, and ``_create_ticket``
        renders straight from these dicts.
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
            log.warning("itsm.glpi: AI top-up skipped: %s", exc)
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
            log.warning("itsm.glpi: AI text read-back failed: %s", exc)
            self._rollback_quietly()
            return
        texts = {fp: txt for fp, txt in rows if txt}
        for f in findings:
            t = texts.get(f["identity_fp"])
            if t:
                f["ai_text"] = t

    # A dashboard button has a user waiting on it, so it cannot sit for
    # ai.timeout_seconds (30s by default) on optional prose. Mirrors every
    # sibling dispatcher's _MANUAL_AI_TIMEOUT.
    _MANUAL_AI_TIMEOUT = 10

    def _generate_ai_text_now(self, finding: dict) -> Optional[str]:
        """Generate and store the analysis for one finding, or return None.

        Used only when a manual push finds a cold cache. Goes through the
        enricher so the prompt is built from the same feed-joined context
        the scheduled path uses.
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
            log.warning("itsm.glpi: cold-cache AI generation failed: %s", exc)
            self._rollback_quietly()
            return None

    def _rollback_quietly(self) -> None:
        """Clear a failed statement so the run can keep using the session."""
        try:
            self._session.rollback()
        except Exception as exc:
            log.warning("itsm.glpi: rollback after AI failure failed: %s", exc)

    # -- DB helpers --------------------------------------------------------- #

    def _load_findings_by_host(self) -> dict:
        """Return {asset_key: [finding_dict, …]} for unticket'd actionable findings.

        Actionable = in scope AND carrying an exploitation signal. A host
        whose findings are all untagged raises no ticket at all. Same SQL
        shape as JiraDispatcher._load_findings_by_host — a parity test keeps
        the two from drifting.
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

        Same two invariants as every sibling dispatcher's: must NOT also
        require itsm_sent=true (an escalated finding gets that flag reset,
        and if it is the host's only finding the lookup would miss the
        existing ticket and create a duplicate), and ORDER BY keeps it
        deterministic.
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
        self, identity_fp: str, ticket_id: str, *, content_hash: Optional[str] = None,
    ) -> None:
        # The INSERT arm fires only when a findings row has no finding_state
        # row yet (a partially-failed prior import). It must seed the row's
        # REAL content_hash: seeding '' made the next scanner import compare
        # '' against the true hash, classify the finding as changed, and
        # reset every sent flag — re-ticketing and re-notifying something
        # unchanged.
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
            {"fp": identity_fp, "tk": ticket_id, "ch": content_hash or ""},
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
        base_url = self._get_str("itsm.glpi.base_url", "")
        client_id = self._get_secret("itsm.glpi.client_id")
        client_secret = self._get_secret("itsm.glpi.client_secret")
        user = self._get_str("itsm.glpi.user", "")
        password = self._get_secret("itsm.glpi.password")
        if not base_url or not client_id or not client_secret or not user or not password:
            return None
        from vulnaware import net_proxy
        from vulnaware.itsm_integrations.glpi.client import GlpiClient
        # Only build a TLS context for an https:// target — an http:// one
        # never reaches HTTPSHandler regardless of what context exists, so
        # building one anyway is pointless work, and a tls_verify: false
        # context would log a "certificate verification DISABLED" warning
        # that's simply false for a connection that was never encrypted at
        # all. Fixed for Znuny after it shipped; built in from the start here.
        ctx = None
        if base_url.lower().startswith("https://"):
            from vulnaware.tls import build_ssl_context
            ctx = build_ssl_context(
                self._get_str("itsm.glpi.tls_ca_path", ""),
                self._get_bool("itsm.glpi.tls_verify", True),
                self._get_bool("itsm.glpi.tls_check_hostname", True),
                log_prefix="itsm.glpi.tls",
                target=base_url,
            )
        return GlpiClient(
            base_url, client_id, client_secret, user, password,
            opener=net_proxy.build_opener(self._settings, "itsm", ssl_context=ctx),
        )

    def _get_bool(self, key: str, default: bool) -> bool:
        if not self._settings:
            return default
        val = self._settings.get(key, default)
        if isinstance(val, bool):
            return val
        return str(val).strip().lower() in {"true", "yes", "1", "on"}

    def _get_str(self, key: str, default: str) -> str:
        if not self._settings:
            return default
        val = self._settings.get(key, default)
        return str(val).strip() if val is not None else default

    def _get_optional_int(self, key: str) -> Optional[int]:
        """None when unset (the validator's "" sentinel — see
        config._v_int_non_negative_or_empty) or when settings is None,
        otherwise the configured non-negative int."""
        if not self._settings:
            return None
        val = self._settings.get(key, "")
        if val is None or val == "":
            return None
        try:
            return int(val)
        except (TypeError, ValueError):
            return None

    def _get_secret(self, key: str) -> Optional[str]:
        if not self._settings:
            return None
        try:
            return self._settings.get_secret(key)
        except Exception:
            return None
