"""Scanner import orchestrator — the "get data in" stage of the pipeline.

Runs, in order, on every scheduler tick (see ``scheduling/jobs.py::job_import_scanner``):

  1. **MaxPatrol API export** (optional, ``scanner.maxpatrol.api.enabled``) — pull a
     fresh CSV from the MaxPatrol VM appliance via
     :class:`vulnaware.vuln_scanners.MaxpatrolVM.exporter.MaxPatrolApiExporter` and
     write it into the MaxPatrol drop folder, *before* anything is imported, so the
     freshly-exported data is picked up in the same pass. Never fatal — a failed
     export is logged and the run falls through to whatever CSVs already sit in the
     drop folders (e.g. a previous export, or a hand-copied file).
  2. **MaxPatrol CSV import** — every ``*.csv`` in the MaxPatrol drop folder (hand
     copied by an operator, or freshly written by step 1) via
     :class:`vulnaware.vuln_scanners.MaxpatrolVM.importer.MaxPatrolImporter`.
  3. **Custom CSV import** — every ``*.csv`` in the custom-CSV drop folder via
     :class:`vulnaware.vuln_scanners.custom_csv.importer.CustomCsvImporter` (which
     already handles its own delete-after-import).
  4. **Nessus API export** (optional, ``scanner.nessus.api.enabled``) + **Nessus CSV
     import** — same export-then-import shape as step 1+2, via
     :class:`vulnaware.vuln_scanners.Nessus.exporter.NessusApiExporter` and
     :class:`vulnaware.vuln_scanners.Nessus.importer.NessusImporter`. One export per
     scan in the configured folder, so the Nessus drop folder can hold several CSVs
     from a single tick — the stale reconcile is suppressed for this source whenever
     the export was partial (some scans failed), so a truncated snapshot is never
     read as "everything else is fixed".
  5. **Greenbone API export** (optional, ``scanner.greenbone.api.enabled``) +
     **Greenbone CSV import** — same export-then-import-then-suppressible-reconcile
     shape as step 4, via
     :class:`vulnaware.vuln_scanners.Greenbone.exporter.GreenboneApiExporter` and
     :class:`vulnaware.vuln_scanners.Greenbone.importer.GreenboneImporter`. Scope is a
     Greenbone tag on host assets; one export per scan task with a finished report.

Four separate, source-specific drop folders (locked in PROJECT_PLAN.md)::

    vulnaware/vuln_scanners/MaxpatrolVM/vuln_import/   MaxPatrol CSV (hand-copied or API export)
    vulnaware/vuln_scanners/custom_csv/vuln_import/    any other CSV, delete-after-import
    vulnaware/vuln_scanners/Nessus/vuln_import/         Nessus CSV (hand-copied or API export)
    vulnaware/vuln_scanners/Greenbone/vuln_import/      Greenbone CSV (hand-copied or API export)
"""
from __future__ import annotations

import logging
from pathlib import Path
from typing import Optional

log = logging.getLogger("vulnaware.scanners.runner")

# vulnaware/vuln_scanners/runner.py -> project root
_PROJECT_ROOT = Path(__file__).resolve().parents[2]

_DEFAULT_MAXPATROL_DIR = "vulnaware/vuln_scanners/MaxpatrolVM/vuln_import"
_DEFAULT_CUSTOM_DIR = "vulnaware/vuln_scanners/custom_csv/vuln_import"
_DEFAULT_NESSUS_DIR = "vulnaware/vuln_scanners/Nessus/vuln_import"
_DEFAULT_GREENBONE_DIR = "vulnaware/vuln_scanners/Greenbone/vuln_import"


def _resolve_path(raw: str) -> Path:
    """Resolve a config path; relative paths are anchored to the project root."""
    p = Path(raw)
    return p if p.is_absolute() else _PROJECT_ROOT / p


class ScannerRunSummary:
    """Aggregate result of one full scanner import run."""

    def __init__(self):
        self.export_result = None          # ExportResult | None (None = not attempted)
        self.maxpatrol_results: list = []  # list[ImportResult]
        self.custom_results: list = []     # list[ImportResult]
        self.nessus_export_result = None   # Nessus ExportResult | None
        self.nessus_results: list = []     # list[ImportResult]
        self.greenbone_export_result = None  # Greenbone ExportResult | None
        self.greenbone_results: list = []    # list[ImportResult]
        self.stale_deleted: int = 0        # findings removed as no longer reported

    def summary(self) -> str:
        parts = []
        if self.export_result is not None:
            parts.append(self.export_result.summary())
        parts.append(f"maxpatrol_files_imported={len(self.maxpatrol_results)}")
        parts.append(f"custom_files_imported={len(self.custom_results)}")
        if self.nessus_export_result is not None:
            parts.append(self.nessus_export_result.summary())
        parts.append(f"nessus_files_imported={len(self.nessus_results)}")
        if self.greenbone_export_result is not None:
            parts.append(self.greenbone_export_result.summary())
        parts.append(f"greenbone_files_imported={len(self.greenbone_results)}")
        parts.append(f"stale_deleted={self.stale_deleted}")
        return " ".join(parts)


class ScannerImportRunner:
    """Orchestrates MaxPatrol API export + both CSV drop-folder imports."""

    def __init__(self, session, settings=None):
        self.session = session
        self.settings = settings

    def run(self) -> ScannerRunSummary:
        summary = ScannerRunSummary()

        # Step 1: export a fresh CSV from the MaxPatrol API (opt-in, never fatal).
        summary.export_result = self._run_export()

        # Step 2: import the MaxPatrol drop folder.
        #
        # run_start is taken before the loop and the reconcile runs after it:
        # a drop folder can hold several CSVs, and together they are ONE
        # snapshot of the source.  Reconciling per file would delete rows that
        # a later file in the same tick restores.
        maxpatrol_dir = _resolve_path(
            self._cfg("scanner.maxpatrol.import_dir", _DEFAULT_MAXPATROL_DIR)
        )
        mp_importer = self._get_maxpatrol_importer()
        # Ends any open transaction, so the import below starts a new one
        # strictly after mp_start.
        mp_start = self._begin_run_window()
        summary.maxpatrol_results = self._import_dir(
            maxpatrol_dir,
            mp_importer,
            delete_after=self._delete_after_import(),
        )
        summary.stale_deleted += self._reconcile_source(
            mp_importer.source_name, mp_start, summary.maxpatrol_results
        )

        # Step 3: import the custom CSV drop folder (importer deletes itself).
        custom_dir = _resolve_path(
            self._cfg("scanner.custom_csv.import_dir", _DEFAULT_CUSTOM_DIR)
        )
        custom_importer = self._get_custom_importer()
        custom_start = self._begin_run_window()   # ends the transaction too
        summary.custom_results = self._import_dir(
            custom_dir,
            custom_importer,
            delete_after=None,  # CustomCsvImporter already handles this itself
        )
        summary.stale_deleted += self._reconcile_source(
            custom_importer.source_name, custom_start, summary.custom_results
        )

        # Step 4: export a fresh CSV per scan from the Nessus API (opt-in,
        # never fatal), then import the Nessus drop folder. Same
        # export-then-import shape as step 1+2, in its own folder so a
        # folder full of per-scan CSVs is one snapshot of this source.
        summary.nessus_export_result = self._run_nessus_export()

        nessus_dir = _resolve_path(
            self._cfg("scanner.nessus.import_dir", _DEFAULT_NESSUS_DIR)
        )
        nessus_importer = self._get_nessus_importer()
        nessus_start = self._begin_run_window()
        summary.nessus_results = self._import_dir(
            nessus_dir,
            nessus_importer,
            delete_after=self._delete_after_import(),
        )
        # A partial export (some scans failed) means the drop folder does not
        # hold a complete snapshot of this source this tick — suppress the
        # reconcile so hosts from the failed scan are not deleted as "fixed".
        nessus_export = summary.nessus_export_result
        suppress = bool(nessus_export is not None and getattr(nessus_export, "partial", False))
        summary.stale_deleted += self._reconcile_source(
            nessus_importer.source_name, nessus_start, summary.nessus_results,
            suppress=suppress,
        )

        # Step 5: export a fresh CSV per task from the Greenbone API (opt-in,
        # never fatal), then import the Greenbone drop folder. Same
        # export-then-import shape as step 4, in its own folder so a folder
        # full of per-task CSVs is one snapshot of this source.
        summary.greenbone_export_result = self._run_greenbone_export()

        greenbone_dir = _resolve_path(
            self._cfg("scanner.greenbone.import_dir", _DEFAULT_GREENBONE_DIR)
        )
        greenbone_importer = self._get_greenbone_importer()
        greenbone_start = self._begin_run_window()
        summary.greenbone_results = self._import_dir(
            greenbone_dir,
            greenbone_importer,
            delete_after=self._delete_after_import(),
        )
        # A partial export (some tasks failed) means the drop folder does
        # not hold a complete snapshot of this source this tick — suppress
        # the reconcile so hosts from the failed task are not deleted as
        # "fixed". Same reasoning as the Nessus step above.
        greenbone_export = summary.greenbone_export_result
        suppress = bool(greenbone_export is not None and getattr(greenbone_export, "partial", False))
        summary.stale_deleted += self._reconcile_source(
            greenbone_importer.source_name, greenbone_start, summary.greenbone_results,
            suppress=suppress,
        )

        log.info("Scanner import run complete", extra={"summary": summary.summary()})
        return summary

    # -- stale-finding reconcile ---------------------------------------

    def _begin_run_window(self):
        """End any open transaction and return the DATABASE wall clock.

        Named for the side effect: this ROLLS BACK before reading, which is
        load-bearing, not incidental — see below — and would be easy to drop
        from something called ``_now()``.  Returns None if unavailable.

        Must be the same clock that writes ``last_seen`` (the importers use
        ``clock_timestamp()``), because ``_delete_stale`` compares the two.
        With an app-side ``datetime.now()`` a database clock running even
        slightly behind makes rows written *during* this run satisfy
        ``last_seen < run_start`` — and they would be deleted moments after
        being imported, since brand-new findings are exactly the ones with no
        notification or ticket to protect them.

        ``clock_timestamp()`` rather than ``now()``: ``now()`` is transaction
        start time, so an already-open transaction would hand back an instant
        from before the import began.

        The trailing rollback is not cosmetic.  Reading the clock *opens* a
        transaction, whose ``now()`` is a few hundred microseconds EARLIER than
        the value just read; if the import then continued inside it, every row
        written with a transaction-start timestamp would look older than
        ``run_start`` and be deleted as stale in the same tick.  Ending the
        transaction here means the import starts a fresh one strictly after
        ``run_start``.  The importer additionally writes ``last_seen`` as an
        explicit ``clock_timestamp()`` on every path, so correctness does not
        rest on this boundary alone.

        None on failure — the caller treats an unknown run_start as a reason
        to skip the reconcile entirely rather than guess at one.
        """
        from sqlalchemy import text
        try:
            self.session.rollback()
            ts = self.session.execute(
                text("SELECT clock_timestamp()")
            ).scalar()
            # End the transaction the SELECT just opened — see above.
            self.session.rollback()
            return ts
        except Exception as exc:
            log.warning(
                "Could not read the database clock — stale reconcile will be "
                "skipped this run",
                extra={"error": str(exc)},
            )
            return None

    def _reconcile_source(self, source: str, run_start, results: list,
                           *, suppress: bool = False) -> int:
        """Delete findings this source no longer reports.

        A finding the scanner has stopped returning has most likely been
        fixed — but the scanner never says so, and keeping it makes stored
        data indistinguishable from live data.  Anything that was notified or
        ticketed is kept: someone acted on it, and that record stands.

        Identified by ``last_seen``, which every import path refreshes
        (insert / content-changed / unchanged alike), so ``last_seen <
        run_start`` means "not present in this run" without materialising a
        fingerprint set.  Both sides of that comparison come from the database
        clock — see :meth:`_begin_run_window`.  The UPDATE paths write
        ``clock_timestamp()``; INSERTs still take the column's
        ``server_default=now()``, which is safe because ``_begin_run_window``
        ends the transaction first, so the inserting transaction always begins
        after ``run_start``.

        Skipped entirely when the run looks partial — a truncated export must
        never be mistaken for "everything else is fixed".

        ``suppress``: an additional, caller-supplied reason to skip that the
        ``results`` list itself cannot show — namely a *partial API export*.
        Nessus exports one CSV per scan in a folder; if scan 15 fails to
        export while 12 and 21 succeed, the drop folder holds an incomplete
        snapshot of the source even though every file that WAS imported
        succeeded cleanly (so ``results`` alone would read as a complete,
        healthy run). The exporter reports this on ``ExportResult.partial``.
        """
        if suppress:
            log.info(
                "Skipping stale reconcile — export was partial",
                extra={"source": source},
            )
            return 0

        if not results:
            return 0

        if run_start is None:
            # _now() could not read the database clock.  Without a reliable
            # boundary every stored finding looks stale, so skip.
            log.info(
                "Skipping stale reconcile — no run_start timestamp",
                extra={"source": source},
            )
            return 0

        fatal = [r for r in results if getattr(r, "error", None)]
        if fatal:
            log.info(
                "Skipping stale reconcile — a file failed to import",
                extra={"source": source, "failed_files": len(fatal)},
            )
            return 0

        row_errors = sum(getattr(r, "errors", 0) for r in results)
        if row_errors:
            log.info(
                "Skipping stale reconcile — row-level errors in this run",
                extra={"source": source, "row_errors": row_errors},
            )
            return 0

        stored = sum(
            getattr(r, "imported", 0) + getattr(r, "updated", 0)
            + getattr(r, "unchanged", 0)
            for r in results
        )
        if stored == 0:
            log.info(
                "Skipping stale reconcile — run produced no findings",
                extra={"source": source},
            )
            return 0

        try:
            return self._delete_stale(source, run_start)
        except Exception as exc:
            # Never fail the import run over cleanup — the data is imported
            # and correct; the stale rows can go on the next tick.
            log.warning(
                "Stale reconcile failed",
                extra={"source": source, "error": str(exc)},
            )
            try:
                self.session.rollback()
            except Exception:
                pass
            return 0

    def _delete_stale(self, source: str, run_start) -> int:
        """Delete this source's un-actioned findings absent from the run.

        Both finding tables are swept: ``findings`` (CVE-keyed) and
        ``manual_review`` (BDU-keyed).  A BDU finding the scanner stopped
        reporting is as fixed as a CVE one, and leaving it behind would keep
        it on the dashboard forever.

        ``finding_state``, ``finding_priority`` and ``finding_ai_text`` are
        deleted explicitly — their ON DELETE CASCADE went away with the foreign
        key, because a finding now lives in one of two tables and one column
        cannot reference both (see migration 0012).  ``audit_log`` is
        deliberately untouched: it has no FK either, and its rows stay as the
        append-only history of a finding that once existed.

        ``ticket_id IS NOT NULL`` is checked alongside the sent flags because
        the flags are not a durable record of ticketing: the importer's
        escalation path resets ``itsm_sent`` to false while leaving the ticket
        id in place, so a ticketed-then-escalated finding would otherwise be
        deletable while its Jira issue is still open.
        """
        from sqlalchemy import text

        deleted: list[str] = []
        for table in ("findings", "manual_review"):
            res = self.session.execute(
                text(f"""
                    DELETE FROM {table} f
                     WHERE f.source = :source
                       AND f.last_seen < :run_start
                       AND NOT EXISTS (
                             SELECT 1 FROM finding_state fs
                              WHERE fs.identity_fp = f.identity_fp
                                AND (fs.telegram_sent OR fs.email_sent
                                     OR fs.itsm_sent OR fs.ticket_id IS NOT NULL))
                    RETURNING f.identity_fp
                """),
                {"source": source, "run_start": run_start},
            )
            deleted.extend(r[0] for r in res)

        if deleted:
            # Replaces the dropped ON DELETE CASCADE.  Chunked to stay under
            # the bind-parameter cap on a large reconcile.
            for start in range(0, len(deleted), 500):
                chunk = deleted[start:start + 500]
                for child in (
                    "finding_state", "finding_priority", "finding_ai_text",
                ):
                    self.session.execute(
                        text(f"DELETE FROM {child} WHERE identity_fp = ANY(:fps)"),
                        {"fps": chunk},
                    )
            self.session.execute(
                text("""
                    INSERT INTO audit_log (identity_fp, actor, action, message)
                    VALUES (:fp, 'system', 'deleted_stale', :msg)
                """),
                [
                    {"fp": fp, "msg": f"no longer reported by {source}"}
                    for fp in deleted
                ],
            )
        self.session.commit()
        if deleted:
            log.info(
                "Deleted findings no longer reported by scanner",
                extra={"source": source, "deleted": len(deleted)},
            )
        return len(deleted)

    # -- config helpers ------------------------------------------------

    def _cfg(self, key: str, default=None):
        return self.settings.get(key, default) if self.settings else default

    def _delete_after_import(self) -> bool:
        from vulnaware.config import setting_truthy
        # setting_truthy: a hand-edited "false" must not delete source CSVs.
        return setting_truthy(self._cfg("scanner.delete_after_import", True))

    # -- step 1: API export ---------------------------------------------

    def _run_export(self):
        try:
            from vulnaware.vuln_scanners.MaxpatrolVM.exporter import MaxPatrolApiExporter
        except ImportError as exc:
            log.warning("MaxPatrol API exporter unavailable: %s", exc)
            return None

        exporter = MaxPatrolApiExporter(self.settings)
        result = exporter.run()
        if result.skipped:
            log.debug(result.summary())
        elif result.ok:
            log.info(result.summary())
        else:
            log.warning(result.summary())
        return result

    # -- steps 2/3: importer factories -----------------------------------

    def _get_maxpatrol_importer(self):
        from vulnaware.vuln_scanners.MaxpatrolVM.importer import MaxPatrolImporter
        return MaxPatrolImporter(self.session, settings=self.settings)

    def _get_custom_importer(self):
        from vulnaware.vuln_scanners.custom_csv.importer import CustomCsvImporter
        return CustomCsvImporter(self.session, settings=self.settings)

    # -- step 4: Nessus export + importer factory --------------------------

    def _run_nessus_export(self):
        try:
            from vulnaware.vuln_scanners.Nessus.exporter import NessusApiExporter
        except ImportError as exc:
            log.warning("Nessus API exporter unavailable: %s", exc)
            return None

        exporter = NessusApiExporter(self.settings)
        result = exporter.run()
        if result.skipped:
            log.debug(result.summary())
        elif result.ok:
            (log.info if not result.partial else log.warning)(result.summary())
        else:
            log.warning(result.summary())
        return result

    def _get_nessus_importer(self):
        from vulnaware.vuln_scanners.Nessus.importer import NessusImporter
        return NessusImporter(self.session, settings=self.settings)

    # -- step 5: Greenbone export + importer factory ------------------------

    def _run_greenbone_export(self):
        try:
            from vulnaware.vuln_scanners.Greenbone.exporter import GreenboneApiExporter
        except ImportError as exc:
            log.warning("Greenbone API exporter unavailable: %s", exc)
            return None

        exporter = GreenboneApiExporter(self.settings)
        result = exporter.run()
        if result.skipped:
            log.debug(result.summary())
        elif result.ok:
            (log.info if not result.partial else log.warning)(result.summary())
        else:
            log.warning(result.summary())
        return result

    def _get_greenbone_importer(self):
        from vulnaware.vuln_scanners.Greenbone.importer import GreenboneImporter
        return GreenboneImporter(self.session, settings=self.settings)

    # -- generic drop-folder import --------------------------------------

    def _import_dir(self, directory: Path, importer, *, delete_after: Optional[bool]) -> list:
        results: list = []
        try:
            # Self-heal: these are operator drop folders (not part of the git
            # tree — see .gitignore's whitelist model), so a fresh deployment
            # won't have them yet. Create on first use rather than requiring
            # a manual mkdir before the first CSV can be dropped in.
            directory.mkdir(parents=True, exist_ok=True)
        except OSError as exc:
            log.warning("Could not create import dir %s: %s", directory, exc)
            return results

        csv_files = sorted(directory.glob("*.csv"))
        if not csv_files:
            return results

        log.info("Found %d CSV file(s) in %s", len(csv_files), directory)
        for csv_path in csv_files:
            try:
                result = importer.run_file(csv_path)
            except Exception as exc:
                log.exception("Unhandled error importing %s", csv_path)
                # Clear any aborted transaction so the next file gets a
                # usable session.
                try:
                    self.session.rollback()
                except Exception:
                    pass
                # Record the failure before moving on.  `continue` alone erased
                # this file from `results`, and _reconcile_source judges a run
                # partial purely from what is in there — so a crashed 50k-row
                # export plus one clean 10-row file read as a *complete* run and
                # _delete_stale removed the entire fleet minus those 10 rows.
                # The safety net has to fail toward "partial", never toward
                # deletion.  run_file catches broadly, so reaching here takes
                # something outside its try (path.resolve(), the logging call),
                # but the consequence is severe enough to guard explicitly.
                from vulnaware.vuln_scanners.base_importer import ImportResult
                results.append(
                    ImportResult(
                        source=getattr(importer, "source_name", "unknown"),
                        file_path=str(csv_path),
                        error=f"{type(exc).__name__}: {exc}",
                    ).finish()
                )
                continue

            results.append(result)
            log.info("Imported %s: %s", csv_path.name,
                      result.summary() if hasattr(result, "summary") else result)

            if delete_after and not getattr(result, "error", None):
                try:
                    csv_path.unlink()
                    log.info("Deleted import file after success: %s", csv_path)
                except OSError as exc:
                    log.warning("Could not delete import file %s: %s", csv_path, exc)

        return results
