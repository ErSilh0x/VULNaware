"""MaxPatrol VM CSV importer — Phase 1 pipeline.

Pipeline per file:
    read CSV → normalize rows → expand per identifier → pandas dedup
    → classify (new / updated / unchanged / dropped)
    → batch upsert to DB → write audit log entries

Import gate (locked in PROJECT_PLAN.md):
    REQUIRE: vuln_id present AND at least one of ip/hostname/fqdn.
    Has CVE  → findings, one row per CVE.
    No CVE, has BDU id → manual_review, one row per BDU id, keyed on it.
    No CVE, no BDU id  → drop (no insert anywhere), at any severity.

Upsert semantics (idempotent, identical for both tables):
    identity_fp NEW    → INSERT finding + INSERT finding_state → audit "imported"
    identity_fp EXISTS + content_hash CHANGED  → UPDATE findings mutable fields
                                                  UPDATE finding_state.last_seen + content_hash
                                                  → audit "updated"
    identity_fp EXISTS + content_hash SAME     → refresh status + non-hashed
                                                  display fields + last_seen
                                                  → audit nothing (silent re-import)
"""
from __future__ import annotations

import logging
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

from sqlalchemy import func, select, text
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.orm import Session

from vulnaware.core.identity import content_hash as compute_content_hash
from vulnaware.core.identity import identity_fp as compute_identity_fp
from vulnaware.db.models.audit import AuditLog
from vulnaware.db.models.findings import (
    DismissedFinding, Finding, FindingState, ManualReview,
)
from vulnaware.vuln_scanners.base_importer import BaseImporter, ImportResult, chunked
from vulnaware.vuln_scanners.MaxpatrolVM.normalizer import (
    ExpandedRow,
    NormalizedRow,
    dedup_expanded_rows,
    expand_per_cve,
    normalize_row,
    read_csv,
)

log = logging.getLogger("vulnaware.scanners.maxpatrol")

_SOURCE = "maxpatrol_csv"
# Rows per bulk statement — keeps bind-parameter counts well under
# PostgreSQL's 65 535-per-statement cap (findings has ~25 columns).
_BATCH_SIZE = 500


class MaxPatrolImporter(BaseImporter):
    """Import one MaxPatrol CSV export file into the Vulnaware database."""

    source_name = _SOURCE

    def __init__(self, session: Session, settings=None):
        super().__init__(session)
        self.settings = settings

    def _eligible_severities(self):
        """Severities worth storing, or None when no filter applies.

        Reuses the prioritisation scope config: a severity that can never be
        scored has no reason to occupy the database.  ``settings=None`` (a
        directly-constructed importer, as in the tests) disables the filter
        rather than guessing a default.

        A *configured but empty* list is different: it is a broken config, not
        a request to import everything, so it falls back to the scope default
        rather than returning None.
        """
        if self.settings is None:
            return None
        from vulnaware.prioritisation.scope import load_scope_config
        eligible = load_scope_config(self.settings)
        if not eligible:
            # An empty list is a broken config, not "import everything".
            # Storing every severity while prioritisation can score none of
            # them inverts the rule that one setting governs both ends, so
            # fall back to the scope default instead of disabling the filter.
            from vulnaware.prioritisation.scope import (
                _DEFAULT_ELIGIBLE_SEVERITIES,
            )
            log.warning(
                "prioritisation.eligible_severities is empty — falling back "
                "to the default; nothing would be scorable otherwise",
                extra={"default": sorted(_DEFAULT_ELIGIBLE_SEVERITIES)},
            )
            return _DEFAULT_ELIGIBLE_SEVERITIES
        return eligible

    def _audit_severity_skips(self, counts, eligible) -> None:
        """Record the severity filter's effect as ONE row per file.

        Deliberately not one row per skipped finding: with the default
        ``[critical, high]`` the filtered rows are the *majority* of a real
        export, and audit_log is append-only with no purge.  A per-row entry
        would queue tens of thousands of ORM objects before the single commit
        and grow the table without bound, to say the same thing.
        """
        total = sum(counts.values())
        if not total:
            return
        eligible_list = sorted(eligible)
        self._audit(
            action="skipped_severity",
            message=(
                f"{total} rows skipped (severity not in "
                f"{', '.join(eligible_list)})"
            ),
            detail={
                "count": total,
                "by_severity": dict(sorted(counts.items())),
                "eligible": eligible_list,
            },
        )

    def run_file(self, path: Path) -> ImportResult:
        """Run the full import pipeline for *path*.

        Returns an :class:`ImportResult` even if the import fails partway —
        the ``error`` field carries the fatal message.
        """
        result = ImportResult(source=_SOURCE, file_path=str(path.resolve()))
        log.info("Starting MaxPatrol import", extra={"file": str(path)})

        try:
            self._import(path, result)
        except Exception as exc:
            log.exception("Fatal error during MaxPatrol import", extra={"file": str(path)})
            result.error = f"{type(exc).__name__}: {exc}"
            # The failure may have aborted the transaction — roll back so the
            # next file (same session) doesn't inherit a poisoned session.
            try:
                self.session.rollback()
            except Exception:
                log.warning("Rollback after import failure failed")
        finally:
            result.finish()
            log.info(result.summary())

        return result

    # ------------------------------------------------------------------ #
    # Internal pipeline                                                    #
    # ------------------------------------------------------------------ #

    def _import(self, path: Path, result: ImportResult) -> None:
        df = read_csv(path)
        result.rows_read = len(df)
        log.debug("Read CSV", extra={"rows": result.rows_read, "file": path.name})

        # --- Step 1: normalize rows ------------------------------------- #
        eligible_severities = self._eligible_severities()
        severity_skips: Counter = Counter()
        normalized: list[NormalizedRow] = []
        for idx, row in df.iterrows():
            try:
                nr = normalize_row(row, idx=int(idx))
            except Exception as exc:
                log.warning(
                    "Row normalization error",
                    extra={"row": idx, "error": str(exc)},
                )
                result.errors += 1
                continue

            if not nr.gate_pass:
                log.debug(
                    "Row failed import gate",
                    extra={"row": idx, "reason": nr.gate_reason},
                )
                result.skipped_gate += 1
                self._audit(
                    action="skipped_gate",
                    message=nr.gate_reason,
                )
                continue

            # Severity filter: only what prioritisation could ever act on is
            # worth storing.  Applied before expansion so one skipped row
            # cannot fan out into several dead findings.  A severity that
            # normalizes to "unknown" is not eligible either — an
            # unparseable severity cannot be triaged.
            if eligible_severities is not None and nr.severity not in eligible_severities:
                log.debug(
                    "Row skipped — severity not eligible",
                    extra={"row": idx, "severity": nr.severity},
                )
                result.skipped_severity += 1
                severity_skips[nr.severity or "unknown"] += 1
                continue

            normalized.append(nr)

        # One aggregate audit row for the whole file — see
        # _audit_severity_skips for why this is not per row.
        if eligible_severities is not None:
            self._audit_severity_skips(severity_skips, eligible_severities)

        # --- Step 2: expand per CVE ------------------------------------- #
        expanded: list[ExpandedRow] = []
        for nr in normalized:
            rows = expand_per_cve(nr)
            if not rows and not nr.vuln_id_set.has_cve:
                result.skipped_cve_less += 1
                log.debug(
                    "CVE-less non-critical finding dropped",
                    extra={
                        "asset": nr.asset_key,
                        "severity": nr.severity,
                        "vuln_id": nr.vuln_id_raw[:80],
                    },
                )
                self._audit(
                    action="skipped_cve_less",
                    message=f"asset={nr.asset_key} severity={nr.severity}",
                )
            expanded.extend(rows)

        result.rows_expanded = len(expanded)

        # --- Step 3: pandas dedup --------------------------------------- #
        deduped = dedup_expanded_rows(expanded)
        result.rows_deduped = len(deduped)
        dropped_dups = result.rows_expanded - result.rows_deduped
        if dropped_dups:
            log.debug("Dedup dropped duplicate rows", extra={"count": dropped_dups})

        # --- Step 4: split manual_review vs findings -------------------- #
        manual_rows = [r for r in deduped if r.is_manual_review]
        finding_rows = [r for r in deduped if not r.is_manual_review]

        # --- Step 5: upsert findings ------------------------------------ #
        if finding_rows:
            imp, upd, unch, dismissed = self._upsert_findings(finding_rows)
            result.imported += imp
            result.updated += upd
            result.unchanged += unch
            result.dismissed_skipped += dismissed

        # --- Step 6: upsert BDU-keyed findings -------------------------- #
        # Same upsert, different table.  Counted separately as well as into
        # the shared totals: `manual_review=` in the import summary is the only
        # way to see how much of a run had no CVE to key on.  It counts rows
        # that reached the bucket, not rows offered to it — its neighbours all
        # count DB outcomes, and a dismissed row is already reported under
        # dismissed_skip.
        if manual_rows:
            imp, upd, unch, dismissed = self._upsert_manual_review(manual_rows)
            result.imported += imp
            result.updated += upd
            result.unchanged += unch
            result.dismissed_skipped += dismissed
            result.manual_review += imp + upd + unch

        self.session.commit()
        log.info(
            "Import committed",
            extra={
                "imported": result.imported,
                "updated": result.updated,
                "unchanged": result.unchanged,
                "manual_review": result.manual_review,
            },
        )

    # ------------------------------------------------------------------ #
    # Database operations                                                  #
    # ------------------------------------------------------------------ #

    def _upsert_findings(
        self, rows: list[ExpandedRow]
    ) -> tuple[int, int, int, int]:
        """Upsert CVE-keyed rows into ``findings``."""
        return self._upsert(
            rows,
            table=Finding.__table__,
            row_dict=_finding_dict,
            constraint="uq_findings_identity_fp",
        )

    def _upsert_manual_review(
        self, rows: list[ExpandedRow]
    ) -> tuple[int, int, int, int]:
        """Upsert BDU-keyed rows into ``manual_review``."""
        return self._upsert(
            rows,
            table=ManualReview.__table__,
            row_dict=_manual_review_dict,
            constraint="uq_manual_review_identity_fp",
        )

    def _upsert(
        self,
        rows: list[ExpandedRow],
        *,
        table,
        row_dict,
        constraint: str,
    ) -> tuple[int, int, int, int]:
        """Classify and upsert rows into ``findings`` or ``manual_review``.

        The two tables hold the same shape of finding — one keyed on a CVE,
        the other on a BDU id — and the classify/dismiss/insert/update/touch
        flow is identical for both, so *table*, *row_dict* and *constraint*
        are the only things that vary.

        Returns ``(imported, updated, unchanged, dismissed_skipped)``.
        """
        # Compute fingerprints + content hashes for all rows.
        enriched = [_enrich(r) for r in rows]

        # Drop anything an operator dismissed from the dashboard, and release
        # the ones that have changed since.  Without this the import puts a
        # deleted finding straight back on the next tick.
        enriched, dismissed_skipped = self._apply_dismissals(enriched)
        if not enriched:
            return 0, 0, 0, dismissed_skipped

        # Fetch existing (identity_fp, content_hash) for all fingerprints,
        # chunked to stay under the bind-parameter cap.
        fps = [e["identity_fp"] for e in enriched]
        existing: dict[str, str] = {}
        present: set[str] = set()
        for fp_chunk in chunked(fps, _BATCH_SIZE):
            stmt = select(FindingState.identity_fp, FindingState.content_hash).where(
                FindingState.identity_fp.in_(fp_chunk)
            )
            for fp, ch in self.session.execute(stmt):
                existing[fp] = ch
            # Which fingerprints the finding table itself actually holds.
            # finding_state alone is not enough to answer "does this finding
            # exist": migration 0012 dropped its ON DELETE CASCADE onto
            # findings (one column cannot reference two tables), so a state row
            # can now outlive its finding if a delete path forgets to clean up.
            # Classified on the state row alone, such a finding hashed the same
            # and landed in unchanged_rows — whose only action is an UPDATE
            # matching zero rows, so it was never re-inserted and never seen
            # again.  Checking the target table makes the orphan self-healing.
            present.update(
                r[0] for r in self.session.execute(
                    select(table.c.identity_fp).where(
                        table.c.identity_fp.in_(fp_chunk)
                    )
                )
            )

        # "Known" means the finding row is really there AND we have a hash to
        # compare it against.  Anything else is new.
        existing = {fp: ch for fp, ch in existing.items() if fp in present}

        new_rows = [e for e in enriched if e["identity_fp"] not in existing]
        changed_rows = [
            e for e in enriched
            if e["identity_fp"] in existing
            and existing[e["identity_fp"]] != e["content_hash"]
        ]
        unchanged_rows = [
            e for e in enriched
            if e["identity_fp"] in existing
            and existing[e["identity_fp"]] == e["content_hash"]
        ]

        # Batch INSERT new findings + finding_state (chunked).  RETURNING
        # reports which rows the on_conflict_do_nothing actually inserted
        # (a findings row can pre-exist without its state row, e.g. after a
        # partially-failed run) — only those are counted and audited.
        imported = 0
        for chunk in chunked(new_rows, _BATCH_SIZE):
            res = self.session.execute(
                pg_insert(table).values([row_dict(e) for e in chunk])
                .on_conflict_do_nothing(constraint=constraint)
                .returning(table.c.identity_fp)
            )
            inserted_fps = {r[0] for r in res}
            self.session.execute(
                pg_insert(FindingState).values([_state_dict_new(e) for e in chunk])
                .on_conflict_do_nothing(index_elements=["identity_fp"])
            )
            for e in chunk:
                if e["identity_fp"] in inserted_fps:
                    self._audit(action="imported", identity_fp=e["identity_fp"])
            imported += len(inserted_fps)

        # UPDATE changed findings: the hashed mutable fields plus the
        # non-hashed display fields (they can change without flipping the
        # content hash).  SQLAlchemy Core update so the raw JSONB binds.
        for e in changed_rows:
            self.session.execute(
                table.update()
                .where(table.c.identity_fp == e["identity_fp"])
                .values(
                    content_hash=e["content_hash"],
                    severity=e["severity"],
                    cvss3=e["cvss3"],
                    cvss2=e["cvss2"],
                    patch=e["patch"],
                    how_to_fix=e["how_to_fix"],
                    trend=e["trend"],
                    status=e["status"],
                    # clock_timestamp(), not now(): now() is transaction START
                    # time, so a long import would stamp every row with an
                    # instant that may predate the runner's run_start and make
                    # freshly touched rows look stale to _delete_stale.
                    last_seen=func.clock_timestamp(),
                    # Set-once: keep the original discovery time; only
                    # backfill when the stored value is still NULL.
                    discovered_at=func.coalesce(
                        table.c.discovered_at, e["discovered_at"]
                    ),
                    **_display_values(e),
                )
            )
            # Content change = escalation (CVSS/severity/patch/trend) — reset
            # the per-channel sent flags so the finding is re-notified and its
            # host ticket updated, per the FindingState re-notify contract.
            self.session.execute(
                text(
                    "UPDATE finding_state SET "
                    "content_hash = :content_hash, "
                    "last_seen = clock_timestamp(), "
                    "telegram_sent = false, email_sent = false, "
                    "itsm_sent = false "
                    "WHERE identity_fp = :identity_fp"
                ),
                {"content_hash": e["content_hash"], "identity_fp": e["identity_fp"]},
            )
            self._audit(
                action="updated",
                identity_fp=e["identity_fp"],
                detail={"old_content_hash": existing[e["identity_fp"]]},
            )

        # Touch last_seen for unchanged rows (silent re-import).  `status`
        # and the display fields (description/ip/os/…) are deliberately NOT
        # part of the content hash (their transitions are not escalations),
        # so their changes classify the row as unchanged — refresh them here
        # or the dashboard would show stale values forever.
        for e in unchanged_rows:
            self.session.execute(
                table.update()
                .where(table.c.identity_fp == e["identity_fp"])
                .values(
                    status=e["status"],
                    last_seen=func.clock_timestamp(),   # see the changed path
                    # Set-once, same as the changed path above.
                    discovered_at=func.coalesce(
                        table.c.discovered_at, e["discovered_at"]
                    ),
                    **_display_values(e),
                )
            )
            self.session.execute(
                text(
                    "UPDATE finding_state SET last_seen = clock_timestamp() "
                    "WHERE identity_fp = :identity_fp"
                ),
                {"identity_fp": e["identity_fp"]},
            )

        return imported, len(changed_rows), len(unchanged_rows), dismissed_skipped

    def _apply_dismissals(self, enriched: list) -> tuple[list, int]:
        """Filter rows an operator dismissed; release the ones that changed.

        Returns ``(rows_to_import, skipped_count)``.

        The comparison is against the **content hash**, not identity alone:

          - hash matches   → the finding is unchanged since it was dismissed,
                             so it stays suppressed.
          - hash differs   → something material moved (severity, CVSS,
                             remediation), so the dismissal is deleted and the
                             finding imports normally.

        That is what keeps "delete" from becoming "never tell me about this
        host again": a dismissed finding that later turns critical, or gains a
        KEV listing that rewrites its remediation text, comes straight back.
        """
        fps = [e["identity_fp"] for e in enriched]
        if not fps:
            return enriched, 0

        dismissed: dict[str, str] = {}
        for fp_chunk in chunked(fps, _BATCH_SIZE):
            stmt = select(
                DismissedFinding.identity_fp, DismissedFinding.content_hash,
            ).where(DismissedFinding.identity_fp.in_(fp_chunk))
            for fp, ch in self.session.execute(stmt):
                dismissed[fp] = ch
        if not dismissed:
            return enriched, 0

        keep: list = []
        released: list = []
        skipped = 0
        for e in enriched:
            fp = e["identity_fp"]
            if fp not in dismissed:
                keep.append(e)
            elif dismissed[fp] == e["content_hash"]:
                skipped += 1
            else:
                released.append(fp)
                keep.append(e)

        for fp_chunk in chunked(released, _BATCH_SIZE):
            self.session.execute(
                DismissedFinding.__table__.delete().where(
                    DismissedFinding.identity_fp.in_(fp_chunk)
                )
            )
        for fp in released:
            self._audit(
                action="dismissal_released",
                identity_fp=fp,
                message="finding changed since it was dismissed — re-imported",
            )
        if skipped:
            log.info(
                "import: %d row(s) skipped — dismissed and unchanged", skipped,
            )
        return keep, skipped

    def _audit(
        self,
        *,
        action: str,
        identity_fp: Optional[str] = None,
        message: Optional[str] = None,
        detail: Optional[dict] = None,
    ) -> None:
        self.session.add(
            AuditLog(
                identity_fp=identity_fp,
                actor="system",
                action=action,
                message=message,
                detail=detail,
            )
        )


# ---------------------------------------------------------------------------
# Row enrichment helpers
# ---------------------------------------------------------------------------

def _display_values(row_dict: dict) -> dict:
    """Non-hashed mutable columns, refreshed on every re-import.

    These can change without flipping the content hash (exactly like
    ``status``): the content hash covers only escalation-relevant fields.
    ``discovered_at`` is deliberately NOT here — it is set-once (see the
    COALESCE in both UPDATE paths): a re-import with a missing/unparseable
    DiscovertTime (or via custom_csv, which never supplies one) must not
    wipe the original scanner discovery time.
    """
    return {
        "description": row_dict["description"],
        "ip": row_dict["ip"],
        "hostname": row_dict["hostname"],
        "fqdn": row_dict["fqdn"],
        "os": row_dict["os"],
        "raw": row_dict["raw"],
    }


def _enrich(row: ExpandedRow) -> dict:
    """Add identity_fp and content_hash to an ExpandedRow dict."""
    fp = compute_identity_fp(
        asset_key=row.asset_key,
        # A BDU-keyed row hashes its BDU id in the CVE slot — it is that row's
        # primary identifier, and hashing None instead would collapse every
        # CVE-less finding on one asset+component into a single fingerprint.
        cve=row.cve or row.primary_bdu,
        vulnerable_component=row.vulnerable_component,
    )
    ch = compute_content_hash(
        cvss3=row.cvss3,
        cvss2=row.cvss2,
        severity=row.severity,
        patch=row.patch,
        how_to_fix=row.how_to_fix,
        trend=row.trend,
    )
    return {
        "identity_fp": fp,
        "content_hash": ch,
        "row": row,
        # Flatten for convenience
        "asset_key": row.asset_key,
        "cve": row.cve,
        "primary_bdu": row.primary_bdu,
        "vulnerable_component": row.vulnerable_component,
        "ip": row.ip,
        "hostname": row.hostname,
        "fqdn": row.fqdn,
        "os": row.os,
        "severity": row.severity,
        "cvss3": row.cvss3,
        "cvss2": row.cvss2,
        "patch": row.patch,
        "how_to_fix": row.how_to_fix,
        "description": row.description,
        "trend": row.trend,
        "status": row.status,
        "discovered_at": row.discovered_at,
        "raw": row.raw,
        "vuln_id_set": row.vuln_id_set,
        # Carry the row's own source: the custom-CSV importer reuses this
        # pipeline and overrides ExpandedRow.source per row.
        "source": row.source,
    }


def _finding_dict(e: dict) -> dict:
    """Row values for the ``findings`` table (CVE-keyed)."""
    return {**_common_dict(e), "cve": e["cve"]}


def _manual_review_dict(e: dict) -> dict:
    """Row values for the ``manual_review`` table (BDU-keyed).

    Identical to :func:`_finding_dict` but for the primary identifier column —
    the two tables are siblings so the ``all_findings`` view can UNION them.
    """
    return {**_common_dict(e), "primary_bdu": e["primary_bdu"]}


def _common_dict(e: dict) -> dict:
    ids = e["vuln_id_set"]
    return {
        "identity_fp": e["identity_fp"],
        "content_hash": e["content_hash"],
        "asset_key": e["asset_key"],
        "ip": e["ip"],
        "hostname": e["hostname"],
        "fqdn": e["fqdn"],
        "os": e["os"],
        "vulnerable_component": e["vulnerable_component"],
        "bdu_ids": ids.bdu_ids or None,
        "cwe_ids": ids.cwe_ids or None,
        "ghsa_ids": ids.ghsa_ids or None,
        "pt_ids": ids.pt_ids or None,
        "pysec_ids": ids.pysec_ids or None,
        "vendor_ids": ids.vendor_ids or None,
        "other_ids": ids.other_ids or None,
        "severity": e["severity"],
        "cvss3": e["cvss3"],
        "cvss2": e["cvss2"],
        "patch": e["patch"],
        "how_to_fix": e["how_to_fix"],
        "description": e["description"],
        "trend": e["trend"],
        "status": e["status"],
        "source": e["source"],
        "discovered_at": e["discovered_at"],
        "raw": e["raw"],   # original scanner row as-is (JSONB)
        # Explicit, NOT the column's server_default=now(): now() is
        # transaction-START time, which is earlier than the run_start the
        # runner read with clock_timestamp() — even when it read it moments
        # before, because that read opens the very transaction this INSERT
        # runs in.  Leaving the default in place made every freshly imported
        # finding satisfy `last_seen < run_start` and be deleted as stale by
        # the reconcile in the same tick.  See ScannerImportRunner._delete_stale.
        "last_seen": func.clock_timestamp(),
    }


def _state_dict_new(e: dict) -> dict:
    return {
        "identity_fp": e["identity_fp"],
        "content_hash": e["content_hash"],
        "telegram_sent": False,
        "email_sent": False,
        "itsm_sent": False,
        # Same reason as _finding_dict: never transaction-start time.
        "last_seen": func.clock_timestamp(),
    }
