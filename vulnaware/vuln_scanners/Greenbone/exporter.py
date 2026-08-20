"""Greenbone API exporter — pulls per-task CSVs via GMP.

This is the API-driven alternative to a hand-exported CSV: instead of an
operator exporting a report from the Greenbone Security Assistant and
dropping it into ``Greenbone/vuln_import/``, this module authenticates over
GMP (Greenbone Management Protocol), resolves the host assets carrying a
configured tag, exports the latest report of every scan task as CSV Results,
keeps only rows for tagged hosts, enriches them with host FQDN/OS (the CSV's
own ``Hostname`` column is empty on most real exports — see
``normalizer.py``), and writes one file per task into that same directory —
from where
:class:`~vulnaware.vuln_scanners.Greenbone.importer.GreenboneImporter` picks
it up. See :class:`vulnaware.vuln_scanners.runner.ScannerImportRunner` for
the export-then-import orchestration.

Flow, over GMP (``python-gvm``, vendored reference at
``3rdResources/Greenbone/python-gvm``) — NOT REST/API-key like Nessus, GMP is
a session protocol, and NOT a direct TCP/TLS connection like the other two
sources' appliances — the Greenbone Community Edition containers bind
``gvmd`` to a Unix socket only, reached over SSH via a forced ``socat``
bridge (see ``gmp_client.py``'s module docstring and
``docs/greenbone_setup/`` for the reference deployment)::

    SSH connect + authenticate (ssh_username/ssh_password) -> socat bridge
    GMP authenticate (gmp username/password)                (GreenboneClient)
    get_assets type=host filter=tag="<tag>"      -> tagged host set (ip -> fqdn/os)
    get_tasks                                     -> tasks with a finished report
    get_report report_format_id=CSV_RESULTS       -> CSV bytes, per task
      filter="apply_overrides=1 min_qod=<n>"

Unlike Nessus/MaxPatrol, Greenbone has no "folder" concept and no polling —
``get_report`` returns the export inline in one call, so there is nothing to
sleep between. Scope is a Greenbone tag on HOST ASSETS, assigned by the
operator inside Greenbone; the tag name is required — an empty value never
means "export everything".

One export per task — mirrors Nessus's one-file-per-scan pattern — written
as ``<export_filename stem>_<task_id>.csv`` so the runner's ``*.csv`` glob
picks up every one of them as a single snapshot of the source.

Config (``config.yaml``, section ``scanner.greenbone``)::

    greenbone:
      import_dir: "vulnaware/vuln_scanners/Greenbone/vuln_import"
      export_filename: "greenbone_export.csv"   # filename STEM; task_id is appended
      min_qod: 70        # Quality-of-Detection floor, matches the GSA UI default
      api:
        enabled: false
        host: ""
        ssh_port: 22
        tag: ""           # Greenbone tag naming the host assets in scope — required
        ssh_known_hosts_file: ""   # empty = vuln_scanners/Greenbone/ssh/known_hosts
        export_timeout_seconds: 900   # wall-clock budget for the WHOLE run

Secrets (``.env``, never in config.yaml) — two independent credential pairs,
see ``gmp_client.py``'s module docstring for why::

    GVM_SSH_USERNAME   scanner.greenbone.api.ssh_username   (logs into the SSH endpoint)
    GVM_SSH_PASSWORD   scanner.greenbone.api.ssh_password
    GVM_USERNAME       scanner.greenbone.api.username       (authenticates the GMP session)
    GVM_PASSWORD       scanner.greenbone.api.password

Host key trust is trust-on-first-connect, pinned into a persistent
known-hosts file — see ``gmp_client.py`` for why this is required for a
non-interactive worker and how it differs from the old TLS path's
``verify_tls: false`` default.
"""
from __future__ import annotations

import csv
import io
import logging
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

log = logging.getLogger("vulnaware.scanners.greenbone_api")

# vulnaware/vuln_scanners/Greenbone/exporter.py -> project root
_PROJECT_ROOT = Path(__file__).resolve().parents[3]

_DEFAULT_IMPORT_DIR = "vulnaware/vuln_scanners/Greenbone/vuln_import"
_DEFAULT_EXPORT_FILENAME = "greenbone_export.csv"
_DEFAULT_SSH_PORT = 22
_DEFAULT_EXPORT_TIMEOUT = 900
_DEFAULT_MIN_QOD = 70
# vulnaware/vuln_scanners/Greenbone/exporter.py -> .../Greenbone/ssh/known_hosts
_DEFAULT_KNOWN_HOSTS_FILE = "vulnaware/vuln_scanners/Greenbone/ssh/known_hosts"


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


def _resolve_path(raw: str) -> Path:
    """Resolve a config path; relative paths are anchored to the project root."""
    p = Path(raw)
    return p if p.is_absolute() else _PROJECT_ROOT / p


@dataclass
class ExportResult:
    """Outcome of one API export run (every task with a finished report)."""

    ok: bool = False
    skipped: bool = False          # api.enabled=false — not an error
    # Some tasks exported, at least one did not. The reconcile step must
    # treat this run as partial — see runner.py's suppress= parameter.
    partial: bool = False
    file_paths: list = field(default_factory=list)
    error: Optional[str] = None
    started_at: datetime = field(default_factory=_utcnow)
    finished_at: Optional[datetime] = None

    def finish(self) -> "ExportResult":
        self.finished_at = _utcnow()
        return self

    def summary(self) -> str:
        if self.skipped:
            return "greenbone_api_export status=skipped (api.enabled=false)"
        if not self.ok:
            return f"greenbone_api_export status=error detail={self.error!r}"
        status = "partial" if self.partial else "ok"
        return f"greenbone_api_export status={status} files={len(self.file_paths)}"


class GreenboneApiExporter:
    """Exports one CSV per task-with-a-report from the tagged host scope."""

    def __init__(self, settings):
        self.settings = settings

    def _cfg(self, key: str, default=None):
        return self.settings.get(key, default) if self.settings else default

    def _known_hosts_file(self) -> Path:
        raw = str(
            self._cfg("scanner.greenbone.api.ssh_known_hosts_file", "") or ""
        ).strip()
        return _resolve_path(raw) if raw else _resolve_path(_DEFAULT_KNOWN_HOSTS_FILE)

    def run(self) -> ExportResult:
        """Run the export. Never raises — failures are reported on the result."""
        result = ExportResult()

        from vulnaware.config import setting_truthy
        if not setting_truthy(self._cfg("scanner.greenbone.api.enabled", False)):
            result.skipped = True
            log.debug("Greenbone API export disabled (scanner.greenbone.api.enabled=false)")
            return result.finish()

        host = (self._cfg("scanner.greenbone.api.host", "") or "").strip()
        if not host:
            result.error = "scanner.greenbone.api.host is not configured"
            log.error(result.error)
            return result.finish()

        tag = str(self._cfg("scanner.greenbone.api.tag", "") or "").strip()
        if not tag:
            # Required, not optional: an empty tag must never mean "export
            # every host on the appliance" by accident.
            result.error = "scanner.greenbone.api.tag is not configured"
            log.error(result.error)
            return result.finish()

        ssh_port = int(
            self._cfg("scanner.greenbone.api.ssh_port", _DEFAULT_SSH_PORT) or _DEFAULT_SSH_PORT
        )
        export_timeout = int(
            self._cfg("scanner.greenbone.api.export_timeout_seconds", _DEFAULT_EXPORT_TIMEOUT)
            or _DEFAULT_EXPORT_TIMEOUT
        )
        min_qod = int(self._cfg("scanner.greenbone.min_qod", _DEFAULT_MIN_QOD) or 0)
        known_hosts_file = self._known_hosts_file()

        # Two independent credential pairs — see gmp_client.py's module
        # docstring. Checked together so a single error names everything
        # actually missing, rather than failing on the first one found.
        secret = self.settings.get_secret if self.settings else (lambda _key: None)
        ssh_username = secret("scanner.greenbone.api.ssh_username")
        ssh_password = secret("scanner.greenbone.api.ssh_password")
        gmp_username = secret("scanner.greenbone.api.username")
        gmp_password = secret("scanner.greenbone.api.password")
        missing = [
            f"{name} ({env})" for name, val, env in (
                ("ssh_username", ssh_username, "GVM_SSH_USERNAME"),
                ("ssh_password", ssh_password, "GVM_SSH_PASSWORD"),
                ("username", gmp_username, "GVM_USERNAME"),
                ("password", gmp_password, "GVM_PASSWORD"),
            )
            if not val
        ]
        if missing:
            result.error = "missing Greenbone secret(s) in .env: " + ", ".join(missing)
            log.error(result.error)
            return result.finish()

        try:
            from vulnaware.vuln_scanners.Greenbone.gmp_client import (
                GreenboneApiError,
                GreenboneClient,
            )
        except ImportError as exc:
            result.error = f"Greenbone client unavailable ({exc}); is 'python-gvm' installed?"
            log.error(result.error)
            return result.finish()

        # Shared wall-clock deadline for the WHOLE run (every task), not one
        # report — same semantic as MaxPatrol/Nessus's export_timeout.
        deadline = time.monotonic() + export_timeout

        import_dir = _resolve_path(self._cfg("scanner.greenbone.import_dir", _DEFAULT_IMPORT_DIR))
        try:
            import_dir.mkdir(parents=True, exist_ok=True)
        except OSError as exc:
            result.error = f"could not create import dir {import_dir}: {exc}"
            log.error(result.error)
            return result.finish()
        stem = str(Path(
            self._cfg("scanner.greenbone.export_filename", _DEFAULT_EXPORT_FILENAME)
        ).stem)  # "greenbone_export.csv" -> "greenbone_export"

        try:
            with GreenboneClient(
                host, ssh_port, ssh_username, ssh_password, gmp_username, gmp_password,
                known_hosts_file=str(known_hosts_file),
            ) as client:
                try:
                    host_map = client.tagged_hosts(tag)
                except GreenboneApiError as exc:
                    result.error = f"resolving tag {tag!r} failed: {exc}"
                    log.error(result.error)
                    return result.finish()

                if not host_map:
                    result.error = (
                        f"tag {tag!r} matched no host assets — nothing in scope"
                    )
                    log.error(result.error)
                    return result.finish()

                try:
                    tasks = client.tasks_with_last_report()
                except GreenboneApiError as exc:
                    result.error = f"listing tasks failed: {exc}"
                    log.error(result.error)
                    return result.finish()

                if not tasks:
                    result.error = "no tasks with a finished report were found"
                    log.error(result.error)
                    return result.finish()

                any_failed = False
                for i, task in enumerate(tasks):
                    if time.monotonic() >= deadline:
                        any_failed = True
                        remaining = [t.get("id") for t in tasks[i:]]
                        log.warning(
                            "Greenbone export run hit its wall-clock deadline — "
                            "remaining tasks were not exported this tick",
                            extra={"remaining": remaining},
                        )
                        break

                    task_id = task.get("id")
                    try:
                        out_path = self._export_one_task(
                            client, task, host_map, import_dir, stem, min_qod,
                        )
                        result.file_paths.append(str(out_path))
                    except Exception as exc:
                        any_failed = True
                        log.warning(
                            "Greenbone export failed for task",
                            extra={"task_id": task_id, "error": str(exc)},
                        )
        except GreenboneApiError as exc:
            result.error = f"GMP session failed: {exc}"
            log.error(result.error)
            return result.finish()
        except Exception as exc:
            # Broad on purpose, not just GreenboneApiError: run() is
            # documented never to raise. Same discipline as the Nessus/
            # MaxPatrol exporters' outer guards.
            result.error = f"unexpected error during Greenbone export: {exc}"
            log.error(result.error)
            return result.finish()

        if not result.file_paths:
            result.error = "no task export produced a non-empty file"
            log.error(result.error)
            return result.finish()

        result.ok = True
        result.partial = any_failed
        log.info(
            "Greenbone API export complete",
            extra={"files": result.file_paths, "partial": result.partial},
        )
        return result.finish()

    # -- per-task export ------------------------------------------------

    def _export_one_task(self, client, task: dict, host_map: dict,
                          import_dir: Path, stem: str, min_qod: int) -> Path:
        task_id = task.get("id")
        report_id = task.get("report_id")
        content = client.report_csv(report_id, min_qod)
        if not content:
            raise RuntimeError(f"report export for task {task_id} was empty")

        filtered, total_rows, kept_rows = self._filter_and_enrich_csv(content, host_map)
        if total_rows > 0 and kept_rows == 0:
            # _filter_and_enrich_csv always writes a header row, so the
            # size check below can never catch "every row was filtered
            # out" — that condition needs its own signal. Without this, a
            # scope/key mismatch (e.g. a tagged host's asset name no longer
            # matches the report's IP column after a renumber) silently
            # writes a header-only file that still reports ok=True, which
            # then lets the stale-finding reconcile delete every finding
            # this task used to report, believing them genuinely gone.
            # Raising here routes through the same per-task exception
            # handler that already marks the run `partial` — no runner.py
            # change needed. A genuinely empty report (total_rows == 0) is
            # unaffected: that's a real "nothing to report", not a filter
            # failure.
            raise RuntimeError(
                f"report for task {task_id} had {total_rows} row(s) but none "
                "matched a tagged host — treating as a failed export rather "
                "than importing an empty snapshot that could delete real "
                "findings on the next reconcile"
            )

        out_path = import_dir / f"{stem}_{task_id}.csv"
        out_path.write_bytes(filtered)
        if not out_path.exists() or out_path.stat().st_size == 0:
            raise RuntimeError(f"export for task {task_id} did not produce a non-empty file")
        return out_path

    def _filter_and_enrich_csv(self, content: bytes, host_map: dict) -> tuple:
        """Keep only rows for tagged hosts; append ``Host FQDN`` / ``Host OS``.

        The report export can (depending on scan configuration) include
        results for hosts outside the tagged scope — the GMP tag filter
        scopes *which host assets* are in scope, not the report contents
        themselves. Filtering here, against the authoritative ``host_map``
        resolved via the tag, is what actually enforces scope.

        Uses the stdlib ``csv`` module rather than naive line-splitting
        because ``Summary``/``Specific Result``/``Solution`` routinely
        contain embedded newlines inside quoted cells — same reasoning as
        Nessus's ``_enrich_csv``.

        Returns ``(csv_bytes, total_rows, kept_rows)`` — the caller uses the
        row counts to distinguish "a genuinely empty report" from "every row
        got filtered out", which look identical from the output bytes alone.
        """
        text = content.decode("utf-8-sig")
        # restkey + extrasaction="ignore": a source row with MORE fields than
        # the header must not crash the whole task export — see
        # Nessus/exporter.py::_enrich_csv for the full rationale.
        reader = csv.DictReader(io.StringIO(text), restkey="_extra")
        fieldnames = list(reader.fieldnames or []) + ["Host FQDN", "Host OS"]

        buf = io.StringIO()
        writer = csv.DictWriter(buf, fieldnames=fieldnames, extrasaction="ignore")
        writer.writeheader()
        total = 0
        kept = 0
        for row in reader:
            total += 1
            ip = (row.get("IP") or "").strip()
            enrich = host_map.get(ip)
            if enrich is None:
                continue  # not a tagged host — out of scope
            kept += 1
            row["Host FQDN"] = enrich.get("fqdn", "")
            row["Host OS"] = enrich.get("os", "")
            writer.writerow(row)

        return buf.getvalue().encode("utf-8"), total, kept
