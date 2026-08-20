"""Greenbone CSV importer.

Pipeline per file:
    read CSV → normalize rows → gate → severity filter → expand per CVE
    → pandas dedup → NVD description lookup → classify (new / updated /
    unchanged / dismissed) → batch upsert to DB → write audit log entries

Import gate (locked in PROJECT_PLAN.md, same rule as every source):
    REQUIRE: vuln_id (Greenbone "CVEs" column) present AND at least one of
    ip/hostname/fqdn.

CVE-less rows (locked rule — see ``rows.py``):
    Dropped outright, no ``manual_review`` bucket. Because the "CVEs" column
    IS vuln_id_raw for this source, an EMPTY cell already fails the gate
    above as "missing vuln_id", folded into the same aggregated
    skipped_cve_less counter/audit as the rarer case of a non-empty CVEs
    cell with no CVE-shaped token. A missing HOST identifier, by contrast,
    is always a true, rare skipped_gate, audited per row — see
    normalize_row()'s check order (host checked before vuln_id) in
    normalizer.py. Same convention as Nessus.

NVD description substitution (a deliberate, narrow exception to the rule
that importers never read feed tables — see ``_apply_nvd_descriptions``):
    Greenbone's "Summary" column is per-advisory, not per-CVE — an 8-CVE
    Ubuntu Security Advisory row would otherwise store the identical generic
    sentence on all 8 findings. The per-CVE NVD description is substituted
    at import time, read-only, batched in chunks of ``_BATCH_SIZE`` CVEs per
    query (not literally one query for the whole file — a file with more
    than 500 distinct CVEs issues more than one), inside a SAVEPOINT so a
    DB-level failure can never poison the rest of the import transaction.
    Falls back to the scanner's own Summary when NVD has nothing yet.

Upsert semantics (idempotent — identical in spirit to MaxPatrolImporter's
and NessusImporter's, duplicated here rather than imported, per the decision
that this package is self-contained; see
``vulnaware/vuln_scanners/Greenbone/__init__.py``):
    identity_fp NEW    → INSERT finding + INSERT finding_state → audit "imported"
    identity_fp EXISTS + content_hash CHANGED  → UPDATE findings mutable fields
                                                  UPDATE finding_state.last_seen + content_hash
                                                  → audit "updated"
    identity_fp EXISTS + content_hash SAME     → refresh status + non-hashed
                                                  display fields + last_seen
                                                  → audit nothing (silent re-import)

This module intentionally imports nothing from ``MaxpatrolVM``, ``custom_csv``
or ``Nessus`` — only the source-agnostic shared modules (``base_importer``,
``core.identity``, ``core.vuln_id``, ``prioritisation.scope``, the DB
models). See ``tests/test_scanner_source_parity.py`` for the guard that keeps
this copy from silently diverging from the others on schema-affecting
changes.
"""
from __future__ import annotations

import logging
from collections import Counter
from pathlib import Path
from typing import Optional

from sqlalchemy import func, select, text
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.orm import Session

from vulnaware.core.identity import content_hash as compute_content_hash
from vulnaware.core.identity import identity_fp as compute_identity_fp
from vulnaware.db.models.audit import AuditLog
from vulnaware.db.models.findings import DismissedFinding, Finding, FindingState
from vulnaware.vuln_scanners.base_importer import BaseImporter, ImportResult, chunked
from vulnaware.vuln_scanners.Greenbone.normalizer import normalize_row, read_csv
from vulnaware.vuln_scanners.Greenbone.rows import (
    GATE_REASON_MISSING_VULN_ID,
    ExpandedRow,
    dedup_rows,
    expand_per_cve,
)

log = logging.getLogger("vulnaware.scanners.greenbone_csv")

_SOURCE = "greenbone_csv"
# Rows per bulk statement — keeps bind-parameter counts well under
# PostgreSQL's 65 535-per-statement cap.
_BATCH_SIZE = 500


class GreenboneImporter(BaseImporter):
    """Import one Greenbone CSV export file into the Vulnaware database."""

    source_name = _SOURCE

    def __init__(self, session: Session, settings=None):
        super().__init__(session)
        self.settings = settings

    def _eligible_severities(self):
        """Severities worth storing, or None when no filter applies.

        See ``Nessus/importer.py::_eligible_severities`` — identical
        reasoning, duplicated here by the self-containment decision.
        """
        if self.settings is None:
            return None
        from vulnaware.prioritisation.scope import load_scope_config
        eligible = load_scope_config(self.settings)
        if not eligible:
            from vulnaware.prioritisation.scope import _DEFAULT_ELIGIBLE_SEVERITIES
            log.warning(
                "prioritisation.eligible_severities is empty — falling back "
                "to the default; nothing would be scorable otherwise",
                extra={"default": sorted(_DEFAULT_ELIGIBLE_SEVERITIES)},
            )
            return _DEFAULT_ELIGIBLE_SEVERITIES
        return eligible

    def _audit_severity_skips(self, counts, eligible) -> None:
        """One aggregate audit row for the severity filter's effect on this file."""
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

    def _audit_cve_less_skip(self, count: int) -> None:
        """One aggregate audit row for CVE-less rows dropped from this file."""
        if not count:
            return
        self._audit(
            action="skipped_cve_less",
            message=f"{count} row(s) skipped (no CVE in the 'CVEs' column)",
            detail={"count": count},
        )

    def run_file(self, path: Path) -> ImportResult:
        """Run the full import pipeline for *path*.

        Returns an :class:`ImportResult` even if the import fails partway —
        the ``error`` field carries the fatal message.
        """
        result = ImportResult(source=_SOURCE, file_path=str(path.resolve()))
        log.info("Starting Greenbone import", extra={"file": str(path)})

        try:
            self._import(path, result)
        except Exception as exc:
            log.exception("Fatal error during Greenbone import", extra={"file": str(path)})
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

        # --- Step 1: normalize rows, gate, severity filter, CVE presence - #
        eligible_severities = self._eligible_severities()
        severity_skips: Counter = Counter()
        normalized = []
        cve_less_count = 0
        for idx, row in df.iterrows():
            try:
                nr = normalize_row(dict(row), idx=int(idx))
            except Exception as exc:
                log.warning(
                    "Row normalization error",
                    extra={"row": int(idx), "error": str(exc)},
                )
                result.errors += 1
                continue

            if not nr.gate_pass and nr.gate_reason != GATE_REASON_MISSING_VULN_ID:
                log.debug(
                    "Row failed import gate",
                    extra={"row": int(idx), "reason": nr.gate_reason},
                )
                result.skipped_gate += 1
                self._audit(action="skipped_gate", message=nr.gate_reason)
                continue

            # Severity filter applies uniformly here — to rows with a CVE
            # AND to CVE-less ("missing vuln_id") rows alike — so a
            # low-severity CVE-less row is out of scope on severity grounds
            # and is never double-counted as CVE-less too. Applied before
            # expansion so one skipped row cannot fan out.
            if eligible_severities is not None and nr.severity not in eligible_severities:
                log.debug(
                    "Row skipped — severity not eligible",
                    extra={"row": int(idx), "severity": nr.severity},
                )
                result.skipped_severity += 1
                severity_skips[nr.severity or "unknown"] += 1
                continue

            if not nr.gate_pass:  # gate_reason == "missing vuln_id" here
                cve_less_count += 1
                continue

            normalized.append(nr)

        if eligible_severities is not None:
            self._audit_severity_skips(severity_skips, eligible_severities)

        # --- Step 2: expand per CVE — the core of this source. A single -- #
        # NVT result routinely lists several CVEs in one comma-separated
        # cell; each becomes its own finding sharing the same
        # vulnerable_component. The rare non-CVE-shaped-token case (gate
        # passed, expansion found nothing) folds into the same aggregate as
        # Step 1's CVE-less count.
        expanded: list[ExpandedRow] = []
        for nr in normalized:
            rows = expand_per_cve(nr)
            if not rows:
                cve_less_count += 1
                continue
            expanded.extend(rows)

        result.skipped_cve_less += cve_less_count
        if cve_less_count:
            self._audit_cve_less_skip(cve_less_count)

        result.rows_expanded = len(expanded)

        # --- Step 3: pandas dedup ----------------------------------------#
        deduped = dedup_rows(expanded)
        result.rows_deduped = len(deduped)
        dropped_dups = result.rows_expanded - result.rows_deduped
        if dropped_dups:
            log.debug("Dedup dropped duplicate rows", extra={"count": dropped_dups})

        # --- Step 3b: prefer the NVD per-CVE description ------------------#
        self._apply_nvd_descriptions(deduped)

        # --- Step 4: upsert findings --------------------------------------#
        if deduped:
            imp, upd, unch, dismissed = self._upsert_findings(deduped)
            result.imported += imp
            result.updated += upd
            result.unchanged += unch
            result.dismissed_skipped += dismissed

        self.session.commit()
        log.info(
            "Import committed",
            extra={
                "imported": result.imported,
                "updated": result.updated,
                "unchanged": result.unchanged,
                "cve_less_dropped": cve_less_count,
            },
        )

    # ------------------------------------------------------------------ #
    # NVD description lookup                                               #
    # ------------------------------------------------------------------ #

    def _apply_nvd_descriptions(self, rows: list[ExpandedRow]) -> None:
        """Prefer the NVD per-CVE description over Greenbone's per-advisory
        ``Summary``, mutating ``row.description`` in place.

        Deliberately a narrow, explicit exception to the rule that
        importers never read feed tables (enrichment normally belongs to
        prioritisation — see ``vulnaware/prioritisation/enrichment.py``).
        Read-only, batched (see the module docstring), and a lookup failure
        never fails the import — the scanner's own Summary is kept instead.

        The query runs inside a SAVEPOINT (``session.begin_nested()``), not
        just a bare try/except. A DB-level failure here (a missing table, a
        permissions error, a statement timeout) leaves PostgreSQL's
        transaction ABORTED; without a SAVEPOINT, catching the Python
        exception alone does not undo that, and every later statement in
        this same import — the dismissal-check SELECT, the upsert — would
        then raise ``PendingRollbackError``, turning this read-only
        enrichment nicety into a total import failure for the whole file.
        ``begin_nested()`` rolls back only the failed query on exception,
        leaving the OUTER transaction (including audit rows already added
        earlier in this same ``_import()`` call) fully intact and usable.

        Falls back to the scanner Summary whenever NVD has no row for a CVE
        yet (feed not downloaded, or a fresh CVE the feed hasn't picked up).
        ``description`` is excluded from ``content_hash`` but included in
        ``_display_values`` (applied on both the changed AND unchanged
        UPDATE paths), so a row imported before the feed catches up
        self-heals on the next import tick with no re-notification.
        """
        cves = sorted({r.cve for r in rows if r.cve})
        if not cves:
            return

        descriptions: dict[str, str] = {}
        try:
            from vulnaware.db.models.feed_content import NvdCveCvss
            with self.session.begin_nested():
                for chunk in chunked(cves, _BATCH_SIZE):
                    stmt = select(NvdCveCvss.cve, NvdCveCvss.description_en).where(
                        NvdCveCvss.cve.in_(chunk)
                    )
                    for cve, desc in self.session.execute(stmt):
                        if desc:
                            descriptions[cve] = desc
        except Exception as exc:
            log.warning(
                "NVD description lookup failed — keeping scanner Summary",
                extra={"error": str(exc)},
            )
            return

        if not descriptions:
            return
        for r in rows:
            nvd_desc = descriptions.get(r.cve)
            if nvd_desc:
                r.description = nvd_desc

    # ------------------------------------------------------------------ #
    # Database operations                                                  #
    # ------------------------------------------------------------------ #

    def _upsert_findings(self, rows: list[ExpandedRow]) -> tuple[int, int, int, int]:
        return self._upsert(
            rows,
            table=Finding.__table__,
            row_dict=_finding_dict,
            constraint="uq_findings_identity_fp",
        )

    def _upsert(
        self,
        rows: list[ExpandedRow],
        *,
        table,
        row_dict,
        constraint: str,
    ) -> tuple[int, int, int, int]:
        """Classify and upsert rows into ``findings``.

        Returns ``(imported, updated, unchanged, dismissed_skipped)``. See
        ``MaxpatrolVM/importer.py::_upsert`` for the reasoning behind every
        non-obvious choice here (clock_timestamp() vs now(), the orphan
        self-heal via ``present``, discovered_at set-once, the escalation
        reset of the sent flags) — duplicated verbatim by the
        self-containment decision.
        """
        enriched = [_enrich(r) for r in rows]

        enriched, dismissed_skipped = self._apply_dismissals(enriched)
        if not enriched:
            return 0, 0, 0, dismissed_skipped

        fps = [e["identity_fp"] for e in enriched]
        existing: dict[str, str] = {}
        present: set[str] = set()
        for fp_chunk in chunked(fps, _BATCH_SIZE):
            stmt = select(FindingState.identity_fp, FindingState.content_hash).where(
                FindingState.identity_fp.in_(fp_chunk)
            )
            for fp, ch in self.session.execute(stmt):
                existing[fp] = ch
            present.update(
                r[0] for r in self.session.execute(
                    select(table.c.identity_fp).where(
                        table.c.identity_fp.in_(fp_chunk)
                    )
                )
            )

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
                    last_seen=func.clock_timestamp(),
                    discovered_at=func.coalesce(
                        table.c.discovered_at, e["discovered_at"]
                    ),
                    **_display_values(e),
                )
            )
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

        for e in unchanged_rows:
            self.session.execute(
                table.update()
                .where(table.c.identity_fp == e["identity_fp"])
                .values(
                    status=e["status"],
                    last_seen=func.clock_timestamp(),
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
        """Filter dismissed rows; release the ones that changed since.

        See ``MaxpatrolVM/importer.py::_apply_dismissals`` for the full
        reasoning — identical behaviour, duplicated by the self-containment
        decision.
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

    See ``Nessus/importer.py::_display_values`` — same contract. Note
    ``description`` here may already be the NVD-substituted value (see
    ``_apply_nvd_descriptions``) rather than the raw scanner Summary.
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
    """Add identity_fp and content_hash to an ExpandedRow dict.

    Greenbone rows have no ``patch`` or ``trend`` column, so both are fixed
    at None in the content hash and the stored record — a plain absence,
    not a value that was cleared. ``discovered_at`` is likewise always None.
    """
    fp = compute_identity_fp(
        asset_key=row.asset_key,
        cve=row.cve,
        vulnerable_component=row.vulnerable_component,
    )
    ch = compute_content_hash(
        cvss3=row.cvss3,
        cvss2=row.cvss2,
        severity=row.severity,
        patch=None,
        how_to_fix=row.how_to_fix,
        trend=None,
    )
    return {
        "identity_fp": fp,
        "content_hash": ch,
        "asset_key": row.asset_key,
        "cve": row.cve,
        "vulnerable_component": row.vulnerable_component,
        "ip": row.ip,
        "hostname": row.hostname,
        "fqdn": row.fqdn,
        "os": row.os,
        "severity": row.severity,
        "cvss3": row.cvss3,
        "cvss2": row.cvss2,
        "patch": None,
        "how_to_fix": row.how_to_fix,
        "description": row.description,
        "trend": None,
        "status": None,
        "discovered_at": None,
        "raw": row.raw,
        "vuln_id_set": row.vuln_id_set,
        "source": row.source,
    }


def _finding_dict(e: dict) -> dict:
    """Row values for the ``findings`` table (CVE-keyed)."""
    return {**_common_dict(e), "cve": e["cve"]}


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
        "raw": e["raw"],
        # Explicit, NOT the column's server_default=now() — see
        # MaxpatrolVM/importer.py::_common_dict for why now() is wrong here.
        "last_seen": func.clock_timestamp(),
    }


def _state_dict_new(e: dict) -> dict:
    return {
        "identity_fp": e["identity_fp"],
        "content_hash": e["content_hash"],
        "telegram_sent": False,
        "email_sent": False,
        "itsm_sent": False,
        "last_seen": func.clock_timestamp(),
    }
