"""Vulnaware Phase 6 — AI text generation, decoupled from sending.

Generates one canonical analysis per finding and stores it in
``finding_ai_text``.  The Telegram card, the email digest row, the Jira ticket body
and the dashboard card all read that row, so a finding costs one LLM call
instead of three and the analyst reads on the card exactly what will be sent.

When this runs
--------------
At the **tail of the prioritise job**, not on a cadence of its own.  Both
dispatchers INNER JOIN ``finding_priority``, so a finding cannot be notified or
ticketed until prioritisation has written its row — generating here means
nothing can reach a send path without having been offered AI text first.  A
separate timer could not promise that: it would sometimes lose the race to
notify, and a finding sent unenriched is marked sent and never re-sent, so its
analysis would be missed permanently.

It is also the earliest point with the full picture.  During the scanner import
there is no ``finding_priority`` row yet, so the prompt would carry no priority
score, no KEV / ransomware / exploit flags and no CVSS vector.

A notify or ITSM run then **tops up its own batch** before sending
(``identity_fps=…, missing_only=True``), which closes the one remaining gap: a
prioritise pass that hit ``ai.max_calls_per_run`` leaves the rest scored but
unenriched.

Runs in **both** engine modes.  Manual mode stops scheduled *dispatch*; it does
not stop the pipeline that prepares what an analyst reads (import, feeds,
scoring — and this).

Prompt context
--------------
The loader joins the feeds, so the prompt gets NVD's authoritative description,
severity and CVSS vector plus KEV's canonical vulnerability name — not the
scanner's one-line summary.  BDU-keyed findings match no CVE-indexed feed and
fall back to the scanner's description with no special-casing.
"""
from __future__ import annotations

import hashlib
import logging
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Optional

log = logging.getLogger("vulnaware.ai.enricher")

# Scope-eligible findings, with the feed context the prompt needs.
#
# kev_entries is keyed (cve, source): CISA and VulnCheck each own a row for the
# same CVE.  CISA first — its vulnerabilityName is the canonical one — with the
# LATERAL picking exactly one so the join cannot duplicate findings.
_LOAD_SQL = """
    SELECT
        f.identity_fp, f.cve, f.severity, f.vulnerable_component,
        f.description, f.patch, f.how_to_fix, f.bdu_ids, f.is_bdu_only,
        fp.priority_score, fp.is_kev, fp.is_trending,
        fp.known_ransomware, fp.has_exploit,
        fp.cvss_score, fp.cvss_version, fp.cvss_source,
        nvd.description_en          AS nvd_description,
        nvd.severity                AS nvd_severity,
        COALESCE(nvd.cvss3_vector, nvd.cvss2_vector) AS cvss_vector,
        kev.vulnerability_name      AS kev_name,
        kev.description             AS kev_description,
        kev.vendor_project, kev.product,
        fat.prompt_hash             AS stored_prompt_hash,
        fat.identity_fp IS NOT NULL AS has_stored_text
    FROM all_findings f
    JOIN finding_priority fp ON f.identity_fp = fp.identity_fp
    LEFT JOIN nvd_cve_cvss nvd ON nvd.cve = f.cve
    LEFT JOIN LATERAL (
        SELECT k.vulnerability_name, k.description, k.vendor_project, k.product
          FROM kev_entries k
         WHERE k.cve = f.cve
         ORDER BY (k.source = 'cisa_kev') DESC, k.source
         LIMIT 1
    ) kev ON true
    LEFT JOIN finding_ai_text fat ON fat.identity_fp = f.identity_fp
    WHERE fp.scope_eligible = true
"""

# Appended when a caller names the findings it cares about — a notify or ITSM
# run topping up its own batch, rather than sweeping the whole table.
#
# Concatenated rather than str.format()-ed: SQL is full of braces the moment
# anyone adds a JSON operator or an array literal, and a stray one turns into a
# KeyError at runtime rather than a syntax error at import.
_FP_FILTER = "\n      AND f.identity_fp = ANY(:fps)"

# Never-enriched findings first, then by priority.  The plain priority ordering
# was fine while _load was unbounded, but the sweep now carries a LIMIT (see
# _LOAD_CAP) and a naive cap would starve: if the top N all had current text the
# run would skip every one of them as `unchanged` and never reach a finding that
# has no text at all.  Sorting "no stored text" to the front means the cap
# always spends itself on findings that need work, highest priority first within
# each group.
_LOAD_ORDER = (
    "\n    ORDER BY (fat.identity_fp IS NULL) DESC, fp.priority_score DESC"
)

# Ceiling on one sweep's working set.  Unbounded, the background pass
# materialised every scope-eligible row joined to its NVD and KEV descriptions —
# on a real estate that is hundreds of MB of Python dicts, plus a fact block and
# a SHA-256 for each, once an hour, to make at most ai.max_calls_per_run calls.
# The cap is deliberately far above that call budget so the run still has plenty
# of candidates to skip past.
_LOAD_CAP = "\n    LIMIT :cap"

_UPSERT_SQL = """
    INSERT INTO finding_ai_text
        (identity_fp, text, prompt_hash, model, language, generated_at)
    VALUES (:fp, :text, :hash, :model, :lang, :now)
    ON CONFLICT (identity_fp) DO UPDATE
       SET text = EXCLUDED.text,
           prompt_hash = EXCLUDED.prompt_hash,
           model = EXCLUDED.model,
           language = EXCLUDED.language,
           generated_at = EXCLUDED.generated_at
"""


@dataclass
class EnrichResult:
    """Outcome of one ai_enrich run."""

    considered: int = 0
    generated: int = 0
    unchanged: int = 0
    failed: int = 0
    is_skipped: bool = False
    skip_reason: Optional[str] = None
    # True when the breaker tripped — three consecutive responses with nothing
    # usable.  This is what raises a health alert; one rejected response is the
    # validator working, not a fault.
    degraded: bool = False
    last_failure: Optional[str] = None
    error: Optional[str] = None

    def summary(self) -> str:
        if self.is_skipped:
            return f"ai_enrich status=skipped reason={self.skip_reason!r}"
        status = "error" if self.error else ("degraded" if self.degraded else "ok")
        return (
            f"ai_enrich status={status} considered={self.considered} "
            f"generated={self.generated} unchanged={self.unchanged} "
            f"failed={self.failed}"
        )


def prompt_fingerprint(fact_block: str, model: str, language: str) -> str:
    """Hash identifying the exact input a stored text was generated from.

    Covers the fact block (so scanner edits and late-arriving NVD/KEV data both
    invalidate), the model and the language.  Comparing this is the whole
    staleness mechanism — there is no separate bookkeeping.
    """
    payload = "\x00".join((fact_block, model or "", language or ""))
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


class AiEnricher:
    """Fills ``finding_ai_text`` for scope-eligible findings."""

    def __init__(self, session, settings=None) -> None:
        self._session = session
        self._settings = settings

    def run(
        self,
        *,
        identity_fps=None,
        missing_only: bool = False,
        deadline_seconds: Optional[float] = None,
    ) -> EnrichResult:
        """Generate what is missing or stale.  Never raises.

        Parameters
        ----------
        identity_fps:
            Restrict to these findings.  ``None`` sweeps every scope-eligible
            finding — what the prioritise tail does.  A notify or ITSM run
            passes its own batch instead, so a top-up costs one bounded query
            rather than a full table scan.
        missing_only:
            Consider only findings with no stored text at all, skipping the
            prompt-hash staleness check.  Used by the send-path top-up:
            regenerating merely-stale prose while a dispatch waits is not worth
            the latency, and the next prioritise tail will do it anyway.
        deadline_seconds:
            Wall-clock cap.  The call cap and the breaker together do not bound
            a runner that is *alive but slow* — 50 successful calls at 8 s each
            is seven minutes with nothing failing.  A caller with a dispatch
            waiting on it passes a deadline; the background pass does not.
        """
        result = EnrichResult()
        if identity_fps is not None and not identity_fps:
            # An empty batch is not a swept table — asking for "nothing" must
            # not be read as "everything".
            return result
        try:
            self._run(
                result, identity_fps=identity_fps, missing_only=missing_only,
                deadline_seconds=deadline_seconds,
            )
        except Exception as exc:
            log.exception("AiEnricher.run failed")
            result.error = str(exc)
            # Undo the failure before handing the session back.  This runs
            # inside someone else's transaction — the prioritise job's, or a
            # dispatcher's mid-run — and Postgres refuses every statement after
            # a failed one until it is rolled back.  Swallowing the error
            # without rolling back would make an optional feature take down the
            # notification or ticketing run that called it.
            self._rollback()
        return result

    def _rollback(self) -> None:
        try:
            self._session.rollback()
        except Exception as exc:
            log.warning("ai_enrich: rollback failed: %s", exc)

    def _run(
        self, result: EnrichResult, *, identity_fps=None, missing_only: bool = False,
        deadline_seconds=None,
    ) -> None:
        from vulnaware.config import setting_truthy
        from vulnaware.ai.analyst import VulnAnalyst, AIBudget
        from vulnaware.ai.prompt_builder import build_fact_block

        enabled = setting_truthy(self._get("ai.enabled", False))
        if not enabled:
            result.is_skipped = True
            result.skip_reason = "ai.enabled is false"
            # DEBUG, not INFO: this fires on every prioritise pass and every
            # dispatch, and the layer is off by default — at a 4-minute cadence
            # that is hundreds of lines a day about a feature nobody enabled.
            log.debug("ai_enrich: skipped — ai.enabled is false")
            return

        analyst = VulnAnalyst(self._settings)
        budget = AIBudget(
            self._get_int("ai.max_calls_per_run", 50),
            deadline_seconds=deadline_seconds,
        )
        language = str(self._get("ai.language", "en")).lower()
        model = str(self._get("ai.model", ""))

        rows = self._load(identity_fps)
        result.considered = len(rows)
        if not rows:
            log.info("ai_enrich: nothing to consider")
            return

        for row in rows:
            if missing_only and row.get("has_stored_text"):
                result.unchanged += 1
                continue

            fact_block = build_fact_block(row, language)
            fingerprint = prompt_fingerprint(fact_block, model, language)
            if row.get("stored_prompt_hash") == fingerprint:
                result.unchanged += 1
                continue

            if not budget.allow():
                # Out of budget or breaker tripped — the rest keep whatever
                # they have and get picked up next run.
                break

            text = analyst.analysis(row)
            budget.spend()
            budget.record(bool(text))

            if not text:
                result.failed += 1
                result.last_failure = row.get("cve") or row.get("identity_fp", "?")
                if row.get("has_stored_text"):
                    # Leave any existing row alone: stale-but-valid prose beats
                    # replacing it with nothing.
                    continue
                # Negative cache for a finding that has never had text.  Without
                # a marker this row is re-read in the same top position every
                # run, fails again, and three such rows in a row trip the
                # breaker before any other finding is reached — so one hopeless
                # trio at the top of the priority order starved ALL enrichment
                # indefinitely, while ops only ever saw a throttled
                # "ai_degraded".  The marker is keyed on the prompt fingerprint,
                # so any change to the finding, the model or the language
                # produces a new hash and the row is retried; only a finding
                # that is unchanged AND still hopeless stays skipped.  Empty
                # text is falsy everywhere it is read back, so no consumer can
                # mistake the marker for an analysis.
                self._store(row["identity_fp"], "", fingerprint, model, language)
                self._session.commit()
                continue

            self._store(row["identity_fp"], text, fingerprint, model, language)
            result.generated += 1
            # Commit per finding: a long run must not lose everything to a
            # worker restart, same reasoning as the notification dispatcher.
            self._session.commit()

        # Systemic failure only — and the breaker already defines that: three
        # consecutive responses with nothing usable in them.  Any run that
        # attempts three or more and fails them all trips it; a run that
        # attempted one or two and failed is noise, not an incident.
        #
        # Deliberately NOT "failed > 0 and generated == 0": a top-up whose batch
        # had exactly one finding missing text, whose output the validator then
        # rejected, would raise an ops alert for a single discarded paragraph —
        # which is the guard working as designed.  See docs/ai.md.
        result.degraded = budget.tripped

    # -- internals ---------------------------------------------------------

    def _load(self, identity_fps=None) -> list:
        from sqlalchemy import text as sql_text
        if identity_fps is None:
            # The unbounded sweep — this is the one that needed a ceiling.
            sql = _LOAD_SQL + _LOAD_ORDER + _LOAD_CAP
            params: dict = {"cap": self._load_cap()}
        else:
            # Caller-named batch: already bounded by the caller's own batch
            # size, and it must return every finding asked for or a notify/ITSM
            # run would silently ship some findings without their analysis.
            sql = _LOAD_SQL + _FP_FILTER + _LOAD_ORDER
            params = {"fps": list(identity_fps)}
        rows = self._session.execute(sql_text(sql), params).mappings().all()
        return [dict(r) for r in rows]

    # Multiplier over the per-run call budget: enough headroom to skip a long
    # run of unchanged findings and still reach work, without loading the table.
    _LOAD_CAP_FACTOR = 20
    _LOAD_CAP_MIN = 500

    def _load_cap(self) -> int:
        try:
            calls = int(self._get("ai.max_calls_per_run", 50) or 50)
        except (TypeError, ValueError):
            calls = 50
        return max(self._LOAD_CAP_MIN, calls * self._LOAD_CAP_FACTOR)

    def _store(
        self, fp: str, text: str, fingerprint: str, model: str, language: str,
    ) -> None:
        from sqlalchemy import text as sql_text
        self._session.execute(
            sql_text(_UPSERT_SQL),
            {
                "fp": fp, "text": text, "hash": fingerprint,
                "model": model, "lang": language,
                "now": datetime.now(timezone.utc),
            },
        )

    def _get(self, key: str, default=None):
        if self._settings is None:
            return default
        return self._settings.get(key, default)

    def _get_int(self, key: str, default: int) -> int:
        try:
            return int(self._get(key, default))
        except (TypeError, ValueError):
            return default
