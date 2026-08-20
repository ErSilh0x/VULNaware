"""Prioritisation engine — Phase 3 orchestrator.

Reads findings from the DB, enriches against feed tables, applies the
deterministic scoring matrix, writes results to ``finding_priority`` and
appends an explainability row to ``audit_log``.

Usage::

    from vulnaware.config import load_settings
    from vulnaware.db.session import get_session_factory
    from vulnaware.prioritisation.engine import PrioritisationEngine

    settings = load_settings()
    Session = get_session_factory(settings)
    with Session() as session:
        engine = PrioritisationEngine(session, settings)
        result = engine.run()
        print(result.summary())

The engine is called:
  - Manually via run_config.py (Phase 3)
  - By the APScheduler worker after each feed update (Phase 5)

HOLD rule
---------
Stale feeds are identified via :class:`FeedRunner` before scoring begins.
A stale feed's bonuses are set to zero; the finding is still scored on
available data.  The ``finding_priority.stale_feeds`` column records which
feeds were stale so the operator can see incomplete enrichment.

No AI is involved in any step of this engine.
"""
from __future__ import annotations

import logging
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Optional

log = logging.getLogger("vulnaware.prioritisation.engine")

_ACTOR = "system"

# Feeds that contribute nothing to the priority score. A stale feed here cannot
# make a score untrustworthy, so it must not raise HOLD on dependent findings —
# the dashboard's "⚠ HOLD" badge would be warning about nothing. FSTEC BDU is
# one *for CVE findings*: it supplies an alternate identifier (findings.bdu_ids),
# never a signal. For BDU-keyed findings it is a real CVSS source, so the
# scoring loop puts it back into that row's stale list — see row_stale_feeds.
# The back-fill still skips itself while the feed is stale — it reads the full
# stale list, not this filtered one.
_NON_SCORING_FEEDS = frozenset({"fstec_bdu"})

# findings.source value written by the MaxPatrol VM importer — the only source
# whose 'trend' column carries a Positive Technologies trending signal.
# Mirrors _SOURCE in vuln_scanners/MaxpatrolVM/importer.py; duplicated rather
# than imported so the scoring path does not depend on a scanner adapter.
# tests/test_prioritisation.py asserts the two stay in sync.
#
# Deliberately NOT extended to "nessus_csv": Nessus carries no PT trend
# signal (its rows always have trend=None — see
# vuln_scanners/Nessus/importer.py::_enrich), so there is nothing here for it
# to opt into. Do not "fix" this by adding it.
_MAXPATROL_SOURCE = "maxpatrol_csv"


# ---------------------------------------------------------------------------
# Run result
# ---------------------------------------------------------------------------

@dataclass
class PrioritisationRunResult:
    """Summary of one prioritisation run."""

    findings_processed: int = 0
    findings_eligible: int = 0     # passed scope filter
    findings_ineligible: int = 0   # failed scope filter
    findings_no_cvss: int = 0      # no CVSS available from any source
    findings_signalled: int = 0    # eligible AND carrying an exploitation signal
    bdu_backfilled: int = 0        # findings that gained FSTEC BDU ids
    stale_feeds: list = field(default_factory=list)
    started_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    finished_at: Optional[datetime] = None
    elapsed_seconds: Optional[float] = None
    error: Optional[str] = None

    def finish(self) -> "PrioritisationRunResult":
        self.finished_at = datetime.now(timezone.utc)
        self.elapsed_seconds = (self.finished_at - self.started_at).total_seconds()
        return self

    def summary(self) -> str:
        status = "error" if self.error else "ok"
        # None-safe: summary() is logged before finish() sets elapsed_seconds.
        elapsed = (
            f"{self.elapsed_seconds:.1f}s"
            if self.elapsed_seconds is not None else "-"
        )
        return (
            f"prioritisation status={status}"
            f" processed={self.findings_processed}"
            f" eligible={self.findings_eligible}"
            f" signalled={self.findings_signalled}"
            f" ineligible={self.findings_ineligible}"
            f" no_cvss={self.findings_no_cvss}"
            f" bdu_backfilled={self.bdu_backfilled}"
            f" stale_feeds={self.stale_feeds}"
            f" elapsed={elapsed}"
            + (f" error={self.error!r}" if self.error else "")
        )


# ---------------------------------------------------------------------------
# Engine
# ---------------------------------------------------------------------------

class PrioritisationEngine:
    """Score all findings and write results to finding_priority + audit_log.

    All scoring is deterministic.  No AI is called.
    """

    def __init__(self, session, settings=None):
        self.session = session
        self.settings = settings

    def run(self, *, batch_size: int = 500) -> PrioritisationRunResult:
        """Score every finding with a primary identifier and persist results.

        That means both tables behind the ``all_findings`` view: CVE findings
        and the BDU-keyed ones that have no CVE to look anything up with.

        Parameters
        ----------
        batch_size:
            Number of findings to score per DB commit cycle.
        """
        from vulnaware.prioritisation.scorer import ScoreWeights, pick_cvss, score_finding
        from vulnaware.prioritisation.scope import (
            load_scope_config, is_scope_eligible, has_signal,
        )
        from vulnaware.prioritisation.enrichment import FeedEnrichment

        result = PrioritisationRunResult()
        log.info("Prioritisation run starting")

        try:
            # 1. Feed staleness
            stale_feeds = self._stale_feeds()
            result.stale_feeds = stale_feeds
            if stale_feeds:
                log.warning(
                    "Some feeds are stale — bonuses from these feeds will be zero",
                    extra={"stale_feeds": stale_feeds},
                )

            # What gets recorded on each finding as "the score was computed
            # with these feeds stale".  result.stale_feeds above keeps the
            # full list — the run summary should report what is actually
            # stale, even for feeds that no longer affect scoring.
            #
            # Sorted at the point of use, not merely trusted from
            # _stale_feeds: this list is stored on every finding and compared
            # as a list by _outcome_changed, so an unordered one turns a
            # reordering into an audit row per finding.  The row_stale_feeds
            # branch below sorts too — both sides must agree.
            scoring_stale_feeds = sorted(
                name for name in stale_feeds if name not in _NON_SCORING_FEEDS
            )

            # 1b. Back-fill BDU ids from the FSTEC feed onto findings.bdu_ids.
            # Runs before scoring and independently of it: this is an
            # identifier alias, not a score input, and it must reach every
            # finding — including the scope-ineligible ones the scoring loop
            # skips.
            result.bdu_backfilled = self._backfill_bdu_ids(stale_feeds)

            # 2. Scoring weights + scope config
            weights = ScoreWeights.from_settings(self.settings)
            eligible_severities = load_scope_config(self.settings)

            # 3. Previous scoring outcomes — audit rows are appended only
            # when the outcome changed (audit_log is append-only with no
            # purge; a per-finding row on every hourly run would grow it
            # unboundedly while the trace drowns in no-change noise).
            prev_priorities = self._load_priority_snapshot()

            # 4. Fetch every finding with a primary identifier
            findings = self._fetch_findings()
            result.findings_processed = len(findings)
            if not findings:
                log.info("No findings to score")
                return result.finish()

            # 5. Batch-load enrichment for all CVEs.
            # Disabled feeds are skipped for enrichment (their cached data
            # must not keep influencing scores) but are NOT reported in
            # stale_feeds — only enabled-and-stale feeds are (see
            # _stale_feeds).
            skip_feeds = list(dict.fromkeys(stale_feeds + self._disabled_feeds()))
            cve_ids = list({
                f["cve"] for f in findings
                if f.get("cve") and not f.get("is_bdu_only")
            })
            bdu_ids = list({
                f["cve"] for f in findings
                if f.get("cve") and f.get("is_bdu_only")
            })
            enrichment = FeedEnrichment.load(
                self.session, cve_ids=cve_ids, stale_feeds=skip_feeds,
                bdu_ids=bdu_ids,
            )

            # 6. Score each finding
            now = datetime.now(timezone.utc)
            priority_rows: list[dict] = []
            audit_rows: list[dict] = []
            # Findings whose CVE became known-exploited since the last run —
            # their notification gate is re-opened when the batch flushes.
            escalated_fps: list[str] = []

            def _maybe_flush() -> None:
                """Flush when the batch is full.

                A closure rather than an inline check because the loop has two
                exits: the scope-ineligible branch `continue`s, and when the
                check lived only at the bottom that path never reached it.  On
                a fleet with poor CVSS coverage — where most findings ARE
                ineligible — the row lists then grew for the entire run and
                batch_size was not honoured at all.
                """
                nonlocal priority_rows, audit_rows, escalated_fps
                if len(priority_rows) >= batch_size:
                    self._flush_batch(priority_rows, audit_rows, escalated_fps)
                    priority_rows = []
                    audit_rows = []
                    escalated_fps = []

            for f in findings:
                cve = f.get("cve") or ""
                identity_fp = f["identity_fp"]
                severity = f.get("severity") or ""
                # For a BDU-keyed finding `cve` holds its BDU id — the view
                # aliases the column so both kinds share one code path.
                is_bdu_only = bool(f.get("is_bdu_only"))

                # NVD enrichment (CVE findings; a BDU id is never in NVD)
                nvd = enrichment.nvd(cve)
                nvd_cvss3 = nvd.cvss3_score if nvd else None
                nvd_cvss3_ver = nvd.cvss3_version if nvd else None
                nvd_cvss2 = nvd.cvss2_score if nvd else None

                # FSTEC BDU enrichment (BDU-keyed findings only)
                bdu = enrichment.bdu(cve) if is_bdu_only else None
                bdu_cvss3 = bdu.cvss3_score if bdu else None
                bdu_cvss2 = bdu.cvss2_score if bdu else None

                # CVSS selection (score-first)
                cvss_sel = pick_cvss(
                    scanner_cvss3=_to_float(f.get("cvss3")),
                    scanner_cvss2=_to_float(f.get("cvss2")),
                    nvd_cvss3=nvd_cvss3,
                    nvd_cvss3_version=nvd_cvss3_ver,
                    nvd_cvss2=nvd_cvss2,
                    bdu_cvss3=bdu_cvss3,
                    bdu_cvss2=bdu_cvss2,
                )
                chosen_cvss = cvss_sel.score if cvss_sel else None

                # Which stale feeds this row's score actually depended on.
                # fstec_bdu is excluded fleet-wide (see _NON_SCORING_FEEDS) but
                # IS a scoring input here, so a BDU-keyed row has to carry the
                # HOLD flag its CVE neighbours must not.
                row_stale_feeds = scoring_stale_feeds
                if is_bdu_only and "fstec_bdu" in stale_feeds:
                    row_stale_feeds = sorted(
                        set(scoring_stale_feeds) | {"fstec_bdu"}
                    )

                # Counted here, before the scope filter: a finding without
                # CVSS from any source is always scope-ineligible, so a
                # counter inside the eligible branch could never fire.
                if chosen_cvss is None:
                    result.findings_no_cvss += 1

                # Exploitation signals, all resolved BEFORE the scope filter.
                # They decide whether anyone is told about the finding, so
                # every row must record the truth about them — including the
                # scope-ineligible ones, whose card would otherwise claim a
                # known-exploited CVE carries no signal.
                #
                # KEV enrichment is zeroed if the feed is stale (HOLD rule), so
                # stale intel can never make a finding actionable.  This is a
                # dict lookup against already batch-loaded data, so hoisting it
                # costs nothing.
                kev_flags = enrichment.kev_flags(cve)
                is_kev = enrichment.is_kev(cve)
                # Sorted for a stable _outcome_changed comparison: a set's
                # iteration order would spuriously look like a change.
                kev_sources = sorted(kev_flags.sources)
                known_ransomware = kev_flags.known_ransomware if is_kev else False
                has_exploit = kev_flags.has_exploit if is_kev else False

                # Trending is NOT feed enrichment: it is the Positive
                # Technologies trend flag carried in the MaxPatrol VM CSV
                # export, stored per finding on findings.trend.  Only
                # MaxPatrol rows carry a PT signal — the generic custom_csv
                # importer also parses a 'trend' column, but that is some
                # other scanner's notion of trending and must not count.
                # No signal (NULL trend, or any other source) simply means no
                # bonus, and no stale-feed HOLD applies.
                is_trending = bool(f.get("trend")) and f.get("source") == _MAXPATROL_SOURCE

                # Scope filter (uses chosen CVSS)
                eligible, scope_reason = is_scope_eligible(
                    severity=severity,
                    cvss_score=chosen_cvss,
                    eligible_severities=eligible_severities,
                )

                if not eligible:
                    result.findings_ineligible += 1
                    # Still write a finding_priority row (scope_eligible=False)
                    # carrying the real signal flags: an out-of-scope finding
                    # on a known-exploited or trending CVE must not claim
                    # otherwise — the vuln card renders these, and the score
                    # of 0.0 below is the only thing being withheld.
                    prow = _priority_row(
                        identity_fp=identity_fp,
                        scope_eligible=False,
                        scope_reason=scope_reason,
                        cvss_sel=cvss_sel,
                        is_kev=is_kev, is_trending=is_trending,
                        kev_sources=kev_sources,
                        known_ransomware=known_ransomware,
                        has_exploit=has_exploit,
                        priority_score=0.0,
                        stale_feeds=row_stale_feeds,
                        now=now,
                    )
                    priority_rows.append(prow)
                    if _outcome_changed(prev_priorities.get(identity_fp), prow):
                        audit_rows.append(_audit_row(
                            identity_fp=identity_fp,
                            action="out_of_scope",
                            cvss_sel=cvss_sel,
                            score=0.0,
                            detail={
                                "scope_reason": scope_reason,
                                "severity": severity,
                                "cvss": chosen_cvss,
                                "stale_feeds": row_stale_feeds,
                            },
                            now=now,
                        ))
                    _maybe_flush()
                    continue

                result.findings_eligible += 1

                # All signal flags were resolved above the scope filter.
                # Counted here rather than acted on: the notification and
                # ticket dispatchers apply this same gate in SQL
                # (scope.SIGNAL_SQL), so the engine only reports the split
                # — "eligible=520 signalled=37" explains an otherwise
                # mysteriously small notify batch.
                if has_signal(
                    is_kev=is_kev,
                    is_trending=is_trending,
                    has_exploit=has_exploit,
                    known_ransomware=known_ransomware,
                ):
                    result.findings_signalled += 1

                base_cvss = chosen_cvss if chosen_cvss is not None else 0.0
                breakdown = score_finding(
                    base_cvss,
                    is_kev=is_kev,
                    is_trending=is_trending,
                    known_ransomware=known_ransomware,
                    has_exploit=has_exploit,
                    weights=weights,
                )

                prow = _priority_row(
                    identity_fp=identity_fp,
                    scope_eligible=True,
                    scope_reason=None,
                    cvss_sel=cvss_sel,
                    is_kev=is_kev,
                    is_trending=is_trending,
                    kev_sources=kev_sources,
                    known_ransomware=known_ransomware,
                    has_exploit=has_exploit,
                    priority_score=breakdown.total,
                    stale_feeds=row_stale_feeds,
                    now=now,
                )
                priority_rows.append(prow)
                if _exploitation_gained(prev_priorities.get(identity_fp), prow):
                    escalated_fps.append(identity_fp)
                if _outcome_changed(prev_priorities.get(identity_fp), prow):
                    audit_rows.append(_audit_row(
                        identity_fp=identity_fp,
                        action="prioritised",
                        cvss_sel=cvss_sel,
                        score=breakdown.total,
                        detail={
                            "score_breakdown": breakdown.to_dict(),
                            "is_kev": is_kev,
                            "kev_sources": kev_sources,
                            "is_trending": is_trending,
                            "known_ransomware": known_ransomware,
                            "has_exploit": has_exploit,
                            "nvd_cvss3": nvd_cvss3,
                            "nvd_cvss3_version": nvd_cvss3_ver,
                            "nvd_cvss2": nvd_cvss2,
                            "scanner_cvss3": _to_float(f.get("cvss3")),
                            "scanner_cvss2": _to_float(f.get("cvss2")),
                            "stale_feeds": row_stale_feeds,
                            "weights": {
                                "kev": weights.kev_bonus,
                                "trending": weights.trending_bonus,
                                "ransomware": weights.ransomware_bonus,
                                "exploit": weights.exploit_bonus,
                            },
                        },
                        now=now,
                    ))

                # Batch commit
                _maybe_flush()

            # Final flush
            if priority_rows:
                self._flush_batch(priority_rows, audit_rows, escalated_fps)

            log.info("Prioritisation run complete", extra={"summary": result.summary()})

        except Exception as exc:
            result.error = f"{type(exc).__name__}: {exc}"
            # Clear any aborted transaction so callers (health alerts, the
            # next job on this session) don't inherit a poisoned session.
            try:
                self.session.rollback()
            except Exception:
                pass
            log.error(
                "Prioritisation run failed",
                extra={"error": result.error},
                exc_info=True,
            )

        finally:
            result.finish()

        return result

    # -- internal helpers --------------------------------------------------

    def _stale_feeds(self) -> list[str]:
        """Return names of currently-stale *enabled* feeds from feed_state.

        Disabled feeds keep their seeded never_run/stale row forever; listing
        them here would tag every scored finding with permanent stale noise.

        A query failure is deliberately NOT caught.  Returning [] would mean
        "no feed is stale", i.e. every feed's data is trustworthy — the exact
        opposite of what an unreadable feed_state should imply, and it would
        let the run score and store flags it cannot vouch for.  The exception
        reaches run()'s handler, which rolls back and writes nothing.

        ``ORDER BY feed_name`` is not cosmetic.  This list is stored verbatim
        in ``finding_priority.stale_feeds``, and ``_outcome_changed`` compares
        it as a *list* — so a reordering reads as a changed scoring outcome.
        ``feed_state`` is UPDATEd on every feed attempt and a heap UPDATE
        relocates the tuple, so an unordered SELECT really does return a
        different order run to run: without this, two stale feeds meant an
        audit row per finding on every flip, into a table that is append-only
        and never purged.
        """
        from sqlalchemy import text
        rows = self.session.execute(
            text(
                "SELECT feed_name FROM feed_state WHERE is_stale = true"
                " ORDER BY feed_name"
            )
        ).fetchall()
        stale = [r[0] for r in rows]
        # sorted() as well as the ORDER BY: the ordering is a *contract* of
        # this function, not an accident of how the rows arrived, and every
        # caller downstream stores or compares the list.
        return sorted(name for name in stale if self._feed_enabled(name))

    def _feed_enabled(self, feed_name: str) -> bool:
        if self.settings is None:
            return True
        from vulnaware.config import setting_truthy
        return setting_truthy(self.settings.get(f"feeds.{feed_name}.enabled", True))

    def _disabled_feeds(self) -> list[str]:
        """Names of feeds switched off in config (enrichment must skip them)."""
        from vulnaware.vuln_feeds.runner import _FEED_ORDER
        return [name for name in _FEED_ORDER if not self._feed_enabled(name)]

    def _backfill_bdu_ids(self, stale_feeds: list) -> int:
        """Merge FSTEC BDU ids into findings.bdu_ids.  Returns rows updated.

        ``findings.bdu_ids`` is otherwise written only by the importer, from
        the ids the scanner itself put in its vuln_id column — and only on
        INSERT.  A scanner that reports a CVE but not its BDU alias (every
        custom CSV, and MaxPatrol whenever the alias is absent) therefore has
        no id to display under its CVE, and is unfindable by the dashboard's
        unnest(bdu_ids) search.

        ``manual_review`` is deliberately not touched: a BDU-keyed finding
        already has the id it is keyed on, and the mapping runs CVE → BDU,
        which is the direction those rows do not have.

        The mapping is many-to-many: one BDU record cross-references many CVEs
        (fstec_bdu_entry.cve_ids), and one CVE can appear in several records.

        Set-based rather than per-finding because it must cover findings the
        scoring loop never reaches — the scope-ineligible ones, which `continue`
        before enrichment is consulted.

        Never raises: a BDU id is display metadata, and losing it must not
        abort the scoring run that follows.
        """
        if "fstec_bdu" in (stale_feeds or []):
            # Stale intel is not applied, matching every other feed.  A feed
            # that never ran is marked stale too, so this covers first boot.
            log.info("FSTEC BDU feed stale — skipping bdu_ids back-fill")
            return 0
        if not self._feed_enabled("fstec_bdu"):
            log.debug("FSTEC BDU feed disabled — skipping bdu_ids back-fill")
            return 0

        from sqlalchemy import text
        try:
            result = self.session.execute(text("""
                UPDATE findings f
                   SET bdu_ids = merged.ids
                  FROM (
                        SELECT f2.identity_fp,
                               ARRAY(SELECT DISTINCT x
                                       FROM unnest(
                                              COALESCE(f2.bdu_ids, '{}'::text[])
                                              || b.ids
                                            ) AS x
                                      ORDER BY x) AS ids
                          FROM findings f2
                          JOIN LATERAL (
                                SELECT array_agg(DISTINCT e.bdu_id::text) AS ids
                                  FROM fstec_bdu_entry e
                                 -- @> rather than "cve = ANY(cve_ids)": only
                                 -- containment can use the GIN index on
                                 -- cve_ids (ix_fstec_bdu_entry_cve_ids).  With
                                 -- = ANY() this LATERAL seq-scans the whole
                                 -- BDU table once per finding.
                                 WHERE e.cve_ids @> ARRAY[f2.cve]::text[]
                               ) b ON b.ids IS NOT NULL
                         WHERE f2.cve IS NOT NULL
                       ) merged
                 WHERE f.identity_fp = merged.identity_fp
                   -- No-op once converged: this runs on every hourly pass, and
                   -- an unconditional UPDATE would rewrite every matched row
                   -- forever.  Sorting inside ARRAY() above makes the
                   -- comparison stable rather than order-sensitive.
                   AND f.bdu_ids IS DISTINCT FROM merged.ids
            """))
            updated = result.rowcount or 0
            self.session.commit()
        except Exception as exc:
            log.warning("BDU id back-fill failed", extra={"error": str(exc)})
            try:
                self.session.rollback()
            except Exception:
                log.warning("Rollback after BDU back-fill failure failed")
            return 0

        if updated:
            log.info("Back-filled BDU ids from FSTEC feed",
                     extra={"findings_updated": updated})
        return updated

    def _load_priority_snapshot(self) -> dict:
        """Return {identity_fp: previous finding_priority row dict}.

        Used to append audit rows only when the scoring outcome changed —
        audit_log is append-only (no purge), so writing a row per finding per
        hourly run would grow it without bound.  A query failure degrades to
        {} (every finding counts as changed → audit rows written as before).
        """
        from sqlalchemy import text
        try:
            rows = self.session.execute(
                text(
                    "SELECT identity_fp, scope_eligible, scope_reason,"
                    " cvss_score, cvss_version, cvss_source,"
                    " is_kev, is_trending, kev_sources,"
                    " known_ransomware, has_exploit,"
                    " priority_score, stale_feeds"
                    " FROM finding_priority"
                )
            ).fetchall()
        except Exception as exc:
            log.warning("Could not load finding_priority snapshot",
                        extra={"error": str(exc)})
            return {}
        snapshot = {}
        for r in rows:
            snapshot[r[0]] = {
                "scope_eligible": r[1],
                "scope_reason": r[2],
                "cvss_score": r[3],
                "cvss_version": r[4],
                "cvss_source": r[5],
                "is_kev": r[6],
                "is_trending": r[7],
                "kev_sources": r[8],
                "known_ransomware": r[9],
                "has_exploit": r[10],
                "priority_score": r[11],
                "stale_feeds": r[12],
            }
        return snapshot

    def _fetch_findings(self) -> list[dict]:
        """Fetch every finding that has a primary identifier, with its CVSS.

        Reads the ``all_findings`` view, so BDU-keyed findings from
        ``manual_review`` are scored alongside CVE ones.  The view exposes
        their ``primary_bdu`` under the name ``cve`` — ``is_bdu_only`` is what
        tells the two apart, and the ``cve IS NOT NULL`` guard still means
        "has an identifier to key on" for both.
        """
        from sqlalchemy import text
        rows = self.session.execute(
            text(
                "SELECT identity_fp, cve, asset_key, severity, cvss3, cvss2,"
                " trend, source, is_bdu_only"
                " FROM all_findings"
                " WHERE cve IS NOT NULL"
                " ORDER BY identity_fp"
            )
        ).fetchall()
        return [
            {
                "identity_fp": r[0],
                "cve": r[1],
                "asset_key": r[2],
                "severity": r[3],
                "cvss3": r[4],
                "cvss2": r[5],
                "trend": r[6],
                "source": r[7],
                "is_bdu_only": r[8],
            }
            for r in rows
        ]

    def _reset_sent_flags(self, identity_fps: list[str]) -> None:
        """Re-open the notification gate for newly known-exploited findings.

        Mirrors the scanner importer's escalation contract: a finding whose
        CVE has just entered CISA KEV / VulnCheck KEV (or gained a ransomware
        or public-exploit association) is materially more urgent than when it
        was last sent, so the per-channel sent flags are cleared and the next
        notify tick re-sends the card and updates the host ticket.

        ``ticket_id`` is deliberately left in place — the ticket still exists
        and must be updated, not duplicated.
        """
        if not identity_fps:
            return
        from sqlalchemy import text
        for chunk in _chunked(identity_fps, 500):
            self.session.execute(
                text(
                    "UPDATE finding_state SET "
                    "telegram_sent = false, email_sent = false, itsm_sent = false "
                    "WHERE identity_fp = ANY(:fps)"
                ),
                {"fps": list(chunk)},
            )
        log.info(
            "Re-opened notification gate on new exploitation signals",
            extra={"findings": len(identity_fps)},
        )

    def _flush_batch(
        self,
        priority_rows: list[dict],
        audit_rows: list[dict],
        escalated_fps: Optional[list[str]] = None,
    ) -> None:
        """Upsert a batch of priority rows and insert audit rows."""
        from sqlalchemy.dialects.postgresql import insert as pg_insert
        from vulnaware.db.models.priority import FindingPriority
        from vulnaware.db.models.audit import AuditLog

        if priority_rows:
            update_cols = [
                "scope_eligible", "scope_reason",
                "cvss_score", "cvss_version", "cvss_source",
                "is_kev", "is_trending", "kev_sources",
                "known_ransomware", "has_exploit",
                "priority_score", "stale_feeds", "scored_at",
            ]
            stmt = pg_insert(FindingPriority.__table__).values(priority_rows)
            stmt = stmt.on_conflict_do_update(
                index_elements=["identity_fp"],
                set_={c: stmt.excluded[c] for c in update_cols},
            )
            self.session.execute(stmt)

        if audit_rows:
            self.session.execute(
                AuditLog.__table__.insert(),
                audit_rows,
            )

        # Same transaction as the priority rows above — the single commit
        # below is what makes the pair atomic, so a crash can never leave a
        # finding re-flagged unsent against a score that was never stored.
        self._reset_sent_flags(escalated_fps or [])

        self.session.commit()


# ---------------------------------------------------------------------------
# Row builder helpers
# ---------------------------------------------------------------------------

def _exploitation_gained(prev: Optional[dict], new_row: dict) -> bool:
    """True when *new_row* carries an exploitation signal *prev* did not.

    Drives the re-notify gate: a finding already sent at its old urgency must
    be sent again once its CVE becomes known-exploited.

    Two deliberate non-triggers:

    - ``prev is None`` — never scored before.  If it is in scope it has not
      been notified either, so the ordinary unsent path already covers it;
      treating it as an escalation would double-count.
    - ``prev`` was computed with a stale feed.  Stale feeds have their flags
      zeroed by the HOLD rule, so every recovery would look like a fresh KEV
      listing and re-notify the entire KEV backlog on each staleness flap.

    Losing a signal is never an escalation, so the comparison is one-way.
    """
    if prev is None or (prev.get("stale_feeds") or []):
        return False
    # is_trending belongs here because it is one of the four signals in
    # SIGNAL_SQL, which is what opens the action gate in the first place.  Left
    # out, a finding that became trending was newly *eligible* to send but
    # raised no escalation, so an already-notified one stayed silent — the gate
    # and its re-open disagreed about what counts as exploitation.
    for key in ("is_kev", "is_trending", "known_ransomware", "has_exploit"):
        if bool(new_row.get(key)) and not bool(prev.get(key)):
            return True
    gained = set(new_row.get("kev_sources") or []) - set(prev.get("kev_sources") or [])
    return bool(gained)


def _chunked(seq, size: int):
    """Yield *seq* in lists of at most *size* items."""
    for i in range(0, len(seq), size):
        yield seq[i:i + size]


def _to_float(val) -> Optional[float]:
    if val is None:
        return None
    try:
        return float(val)
    except (TypeError, ValueError):
        return None


def _num_eq(a, b, ndigits: int) -> bool:
    """Numeric equality across Decimal/float/None at the column's precision."""
    fa, fb = _to_float(a), _to_float(b)
    if fa is None or fb is None:
        return fa is fb
    return round(fa, ndigits) == round(fb, ndigits)


_COMPARED_BOOLS = (
    "scope_eligible", "is_kev", "is_trending",
    "known_ransomware", "has_exploit",
)
_COMPARED_STRS = ("scope_reason", "cvss_version", "cvss_source")


def _outcome_changed(prev: Optional[dict], new_row: dict) -> bool:
    """True when the scoring outcome differs from the stored one.

    *prev* is a row from :meth:`PrioritisationEngine._load_priority_snapshot`
    (None for a finding never scored before — always "changed"); *new_row*
    is the dict built by :func:`_priority_row`.  Numeric columns are compared
    at their stored precision (cvss Numeric(4,1), score Numeric(5,2)) so a
    Decimal read back from the DB matches the float that produced it.
    """
    if prev is None:
        return True
    for key in _COMPARED_BOOLS:
        if bool(prev.get(key)) != bool(new_row.get(key)):
            return True
    for key in _COMPARED_STRS:
        if (prev.get(key) or None) != (new_row.get(key) or None):
            return True
    if not _num_eq(prev.get("cvss_score"), new_row.get("cvss_score"), 1):
        return True
    if not _num_eq(prev.get("priority_score"), new_row.get("priority_score"), 2):
        return True
    if list(prev.get("stale_feeds") or []) != list(new_row.get("stale_feeds") or []):
        return True
    # A CVE newly added to CISA's catalogue changes the finding's presentation
    # without moving its score — still an outcome worth an audit row.
    if list(prev.get("kev_sources") or []) != list(new_row.get("kev_sources") or []):
        return True
    return False


def _priority_row(
    *,
    identity_fp: str,
    scope_eligible: bool,
    scope_reason: Optional[str],
    cvss_sel,
    is_kev: bool,
    is_trending: bool,
    kev_sources: list,
    known_ransomware: bool,
    has_exploit: bool,
    priority_score: float,
    stale_feeds: list,
    now: datetime,
) -> dict:
    return {
        "identity_fp": identity_fp,
        "scope_eligible": scope_eligible,
        # Column is String(255); the reason embeds the full eligible_severities
        # list, and overflowing it would fail the whole flush batch.
        "scope_reason": scope_reason[:255] if scope_reason else scope_reason,
        "cvss_score": cvss_sel.score if cvss_sel else None,
        "cvss_version": cvss_sel.version if cvss_sel else None,
        "cvss_source": cvss_sel.source if cvss_sel else None,
        "is_kev": is_kev,
        "is_trending": is_trending,
        # NULL rather than {} for an empty list, matching stale_feeds.
        "kev_sources": list(kev_sources) or None,
        "known_ransomware": known_ransomware,
        "has_exploit": has_exploit,
        "priority_score": priority_score,
        "stale_feeds": stale_feeds or None,
        "scored_at": now,
    }


def _audit_row(
    *,
    identity_fp: str,
    action: str,
    cvss_sel,
    score: float,
    detail: dict,
    now: datetime,
) -> dict:
    return {
        "identity_fp": identity_fp,
        "actor": _ACTOR,
        "action": action,
        "score": score,
        "chosen_cvss": cvss_sel.score if cvss_sel else None,
        "chosen_cvss_version": cvss_sel.version if cvss_sel else None,
        "chosen_cvss_source": cvss_sel.source if cvss_sel else None,
        # audit_log.detail is JSONB — pass the dict; json.dumps here would be
        # serialized a second time and store a quoted string instead of an
        # object (unqueryable, rendered as an escaped blob).
        "detail": detail,
        "message": f"priority_score={score:.2f}",
        "created_at": now,
    }
