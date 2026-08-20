"""Nessus API exporter — pulls per-scan CSVs via the Nessus REST API.

This is the API-driven alternative to a hand-copied CSV: instead of an
operator exporting a scan from the Nessus UI and dropping it into
``Nessus/vuln_import/``, this module authenticates with an API key pair, lists
the scans in a configured folder, exports each eligible one as CSV, enriches
it with host IP/FQDN/OS (the CSV's own ``Host`` column cannot carry all
three), and writes it into that same directory — from where
:class:`~vulnaware.vuln_scanners.Nessus.importer.NessusImporter` picks it up.
See :class:`vulnaware.vuln_scanners.runner.ScannerImportRunner` for the
export-then-import orchestration.

Flow, grounded in ``3rdResources/Nessus/nessus_api_docs/`` (Nessus 10.12.3) —
not on MaxPatrol's PDQL/OAuth model, which this appliance does not share::

    GET  /scans                                  -> folders[] + scans[]
                                                     (resolve scans_folder by
                                                      name or id)
    POST /scans/{scan_id}/export {format: csv}   -> {file, token}
    GET  /scans/{scan_id}/export/{file}/status   -> poll until "ready"
    GET  /scans/{scan_id}/export/{file}/download -> CSV bytes
    GET  /scans/{scan_id}                        -> hosts[] (host_id, hostname)
    GET  /scans/{scan_id}/hosts/{host_id}        -> host-ip / host-fqdn / operating-system

One export per scan — a folder can hold several scan tasks — written as
``<export_filename stem>_<scan_id>.csv`` so the runner's ``*.csv`` glob picks
up every one of them as a single snapshot of the source.

Config (``config.yaml``, section ``scanner.nessus``)::

    nessus:
      import_dir: "vulnaware/vuln_scanners/Nessus/vuln_import"
      export_filename: "nessus_export.csv"   # filename STEM; scan_id is appended
      scans_folder: ""     # folder NAME or numeric id — required
      api:
        enabled: false
        host: ""
        port: 8834
        sleep_time: 10     # seconds between export-status polls
        verify_tls: false
        ca_path: ""
        export_timeout_seconds: 900   # wall-clock budget for the WHOLE run

Secrets (``.env``, never in config.yaml)::

    NESSUS_ACCESS_KEY   scanner.nessus.api.access_key
    NESSUS_SECRET_KEY   scanner.nessus.api.secret_key

TLS defaults to unverified for the same reason as MaxPatrol: appliances
commonly present a self-signed certificate, and flipping the default would
break existing deployments on upgrade. Setting ``ca_path`` turns verification
on regardless.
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

log = logging.getLogger("vulnaware.scanners.nessus_api")

# vulnaware/vuln_scanners/Nessus/exporter.py -> project root
_PROJECT_ROOT = Path(__file__).resolve().parents[3]

_DEFAULT_IMPORT_DIR = "vulnaware/vuln_scanners/Nessus/vuln_import"
_DEFAULT_EXPORT_FILENAME = "nessus_export.csv"
_DEFAULT_PORT = 8834
_DEFAULT_EXPORT_TIMEOUT = 900

# A scan mid-run (or otherwise not holding a finished result) 409s on
# export-request — these are skipped and logged, not treated as a failure.
_EXPORTABLE_STATUSES = frozenset({"completed", "imported"})

# csvColumns keys requested on export-request. Keys and their resulting CSV
# header names are pinned by GET /scans/{id}/export/formats — see
# normalizer.py for the header names this produces:
#   id->"Plugin ID" cve->"CVE" cvss->"CVSS v2.0 Base Score"
#   cvss3_base_score->"CVSS v3.0 Base Score" risk->"Risk" risk_factor->"Risk Factor"
#   hostname->"Host" protocol->"Protocol" port->"Port" plugin_name->"Name"
#   synopsis->"Synopsis" description->"Description" solution->"Solution"
_CSV_COLUMNS = [
    "id", "cve", "cvss", "cvss3_base_score", "risk", "risk_factor",
    "hostname", "protocol", "port", "plugin_name", "synopsis",
    "description", "solution",
]


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


def _resolve_path(raw: str) -> Path:
    """Resolve a config path; relative paths are anchored to the project root."""
    p = Path(raw)
    return p if p.is_absolute() else _PROJECT_ROOT / p


def _flatten_os(value) -> str:
    """Reduce ``info["operating-system"]`` to one display-safe line.

    Nessus can report multiple OS fingerprint matches for one host — some
    builds join them with newlines, and the field is not documented as
    guaranteed to be a single string. A list or a multi-line value would
    otherwise round-trip through CSV quoting fine but land as a ragged,
    multi-line value in the ``os`` display column. Joins multiple candidates
    with "; " rather than keeping only the first, since a low-confidence
    guess and a high-confidence one are both worth showing.
    """
    if value is None:
        return ""
    if isinstance(value, (list, tuple)):
        parts = [str(v).strip() for v in value if str(v).strip()]
    else:
        parts = [line.strip() for line in str(value).splitlines() if line.strip()]
    return "; ".join(parts)


@dataclass
class ExportResult:
    """Outcome of one API export run (every scan in the configured folder)."""

    ok: bool = False
    skipped: bool = False          # api.enabled=false — not an error
    # Some scans exported, at least one did not. The reconcile step must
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
            return "nessus_api_export status=skipped (api.enabled=false)"
        if not self.ok:
            return f"nessus_api_export status=error detail={self.error!r}"
        status = "partial" if self.partial else "ok"
        return f"nessus_api_export status={status} files={len(self.file_paths)}"


class NessusApiExporter:
    """Exports one CSV per eligible scan from a configured Nessus folder."""

    def __init__(self, settings):
        self.settings = settings

    def _cfg(self, key: str, default=None):
        return self.settings.get(key, default) if self.settings else default

    def _verify_setting(self):
        """What to pass as ``verify`` — ``ca_path`` wins over the boolean.

        Same reasoning as the MaxPatrol exporter: supplying a CA bundle has
        no other meaning than "verify against this", so requiring the
        operator to also flip ``verify_tls`` would be a trap that fails open.
        """
        from vulnaware.config import setting_truthy

        ca_path = str(self._cfg("scanner.nessus.api.ca_path", "") or "").strip()
        if ca_path:
            return ca_path
        return setting_truthy(self._cfg("scanner.nessus.api.verify_tls", False))

    def run(self) -> ExportResult:
        """Run the export. Never raises — failures are reported on the result."""
        result = ExportResult()

        from vulnaware.config import setting_truthy
        if not setting_truthy(self._cfg("scanner.nessus.api.enabled", False)):
            result.skipped = True
            log.debug("Nessus API export disabled (scanner.nessus.api.enabled=false)")
            return result.finish()

        host = (self._cfg("scanner.nessus.api.host", "") or "").strip()
        if not host:
            result.error = "scanner.nessus.api.host is not configured"
            log.error(result.error)
            return result.finish()

        scans_folder = str(self._cfg("scanner.nessus.scans_folder", "") or "").strip()
        if not scans_folder:
            # Required, not optional: an empty value must never mean "export
            # the whole appliance" by accident.
            result.error = "scanner.nessus.scans_folder is not configured"
            log.error(result.error)
            return result.finish()

        port = int(self._cfg("scanner.nessus.api.port", _DEFAULT_PORT) or _DEFAULT_PORT)
        sleep_time = int(self._cfg("scanner.nessus.api.sleep_time", 10) or 10)
        export_timeout = int(
            self._cfg("scanner.nessus.api.export_timeout_seconds", _DEFAULT_EXPORT_TIMEOUT)
            or _DEFAULT_EXPORT_TIMEOUT
        )

        access_key = self.settings.get_secret("scanner.nessus.api.access_key") if self.settings else None
        secret_key = self.settings.get_secret("scanner.nessus.api.secret_key") if self.settings else None
        missing = [
            name for name, val in (("access_key", access_key), ("secret_key", secret_key))
            if not val
        ]
        if missing:
            result.error = (
                "missing Nessus API secret(s) in .env: " + ", ".join(missing)
                + " (NESSUS_ACCESS_KEY / NESSUS_SECRET_KEY)"
            )
            log.error(result.error)
            return result.finish()

        try:
            from vulnaware.vuln_scanners.Nessus.api import NessusApiError, NessusClient
        except ImportError as exc:
            result.error = f"Nessus client unavailable ({exc}); is 'requests' installed?"
            log.error(result.error)
            return result.finish()

        client = NessusClient(host, port, access_key, secret_key, verify=self._verify_setting())

        # Shared wall-clock deadline for the WHOLE run (every scan in the
        # folder), not one scan — same semantic as MaxPatrol's export_timeout.
        deadline = time.monotonic() + export_timeout

        try:
            listing = client.list_scans()
        except Exception as exc:
            # Broad on purpose, not just NessusApiError: run() is documented
            # never to raise, and this is the first network call in the
            # method — anything unexpected here (a transport error class we
            # didn't anticipate, a missing dependency surfacing this late)
            # must still come back as a normal ExportResult, the same way
            # MaxPatrolApiExporter.run() wraps every external call broadly.
            result.error = f"GET /scans failed: {exc}"
            log.error(result.error)
            return result.finish()

        folders = listing.get("folders") or []
        scans = listing.get("scans") or []

        folder_id = self._resolve_folder(scans_folder, folders, result)
        if folder_id is None:
            return result.finish()

        eligible_scans = [s for s in scans if s.get("folder_id") == folder_id]
        exportable = [s for s in eligible_scans if s.get("status") in _EXPORTABLE_STATUSES]
        not_ready = [s for s in eligible_scans if s.get("status") not in _EXPORTABLE_STATUSES]
        # A scan that is running/paused/pending/etc. is not the exporter's
        # fault — it is logged, not treated as an error below — but it DOES
        # mean this tick's snapshot of the folder is incomplete, exactly the
        # condition the stale-finding reconcile must not run against. "Not a
        # failure" and "the snapshot is complete" are different claims;
        # any_failed (-> result.partial) tracks the second one.
        any_failed = bool(not_ready)
        if not_ready:
            log.info(
                "Skipping scan(s) not ready for export",
                extra={"skipped": [(s.get("id"), s.get("status")) for s in not_ready]},
            )
        if not exportable:
            result.error = (
                f"no exportable scans in folder {scans_folder!r} "
                "(status must be completed/imported)"
            )
            log.error(result.error)
            return result.finish()

        import_dir = _resolve_path(self._cfg("scanner.nessus.import_dir", _DEFAULT_IMPORT_DIR))
        try:
            import_dir.mkdir(parents=True, exist_ok=True)
        except OSError as exc:
            # Same "never raises" contract as every other step here —
            # runner._import_dir guards the identical call this same way.
            result.error = f"could not create import dir {import_dir}: {exc}"
            log.error(result.error)
            return result.finish()
        stem = str(Path(
            self._cfg("scanner.nessus.export_filename", _DEFAULT_EXPORT_FILENAME)
        ).stem)  # "nessus_export.csv" -> "nessus_export"
        for i, scan in enumerate(exportable):
            if time.monotonic() >= deadline:
                any_failed = True
                remaining_ids = [s.get("id") for s in exportable[i:]]
                log.warning(
                    "Nessus export run hit its wall-clock deadline — "
                    "remaining scans in this folder were not exported this tick",
                    extra={"remaining": remaining_ids},
                )
                break

            scan_id = scan.get("id")
            try:
                out_path = self._export_one_scan(
                    client, scan_id, import_dir, stem, sleep_time, deadline,
                )
                result.file_paths.append(str(out_path))
            except Exception as exc:
                any_failed = True
                log.warning(
                    "Nessus export failed for scan",
                    extra={"scan_id": scan_id, "error": str(exc)},
                )

        if not result.file_paths:
            result.error = "no scan export produced a non-empty file"
            log.error(result.error)
            return result.finish()

        result.ok = True
        result.partial = any_failed
        log.info(
            "Nessus API export complete",
            extra={"files": result.file_paths, "partial": result.partial},
        )
        return result.finish()

    # -- folder resolution --------------------------------------------------

    def _resolve_folder(self, scans_folder: str, folders: list, result: ExportResult) -> Optional[int]:
        """Resolve ``scans_folder`` (name or numeric id) to a folder id.

        Not found is reported with the full list of available folder names —
        the difference between a ten-second fix and guessing at a typo. A
        NAME matching more than one folder is reported rather than silently
        picking one — Nessus does not document folder names as unique, and
        exporting the wrong folder's scans with no error is worse than
        asking the operator to use the numeric id instead.
        """
        # isdecimal(), not isdigit(): isdigit() accepts some Unicode "digit"
        # characters (e.g. superscript "²") that int() then rejects, which
        # would raise inside a method documented never to raise. isdecimal()
        # matches exactly what int() can parse.
        if scans_folder.isdecimal():
            folder_id = int(scans_folder)
            if any(f.get("id") == folder_id for f in folders):
                return folder_id
            names = sorted(str(f.get("name", "")) for f in folders)
            result.error = f"folder id {folder_id} not found — available folders: {', '.join(names)}"
            log.error(result.error)
            return None

        lowered = scans_folder.strip().lower()
        matches = [f for f in folders if str(f.get("name", "")).strip().lower() == lowered]
        if len(matches) == 1:
            return matches[0].get("id")
        if len(matches) > 1:
            ids = sorted(str(f.get("id")) for f in matches)
            result.error = (
                f"folder name {scans_folder!r} matches more than one folder "
                f"(ids: {', '.join(ids)}) — use the numeric id instead"
            )
            log.error(result.error)
            return None
        names = sorted(str(f.get("name", "")) for f in folders)
        result.error = f"folder {scans_folder!r} not found — available folders: {', '.join(names)}"
        log.error(result.error)
        return None

    # -- per-scan export ------------------------------------------------------

    def _export_one_scan(self, client, scan_id, import_dir: Path, stem: str,
                          sleep_time: int, deadline: float) -> Path:
        file_id, _token = client.export_request(scan_id, _CSV_COLUMNS)
        if file_id is None:
            raise RuntimeError(f"export-request for scan {scan_id} returned no file id")

        # Check once immediately — the export can already be "ready" by the
        # time we get here (a small/cached export, or a slow export-request
        # round-trip that ran past the generation time) — then sleep only
        # BETWEEN subsequent polls. sleep_time's own help text is "seconds
        # between export-status polls"; sleeping before the first check as
        # well wastes a fixed sleep_time tax per scan out of the shared
        # whole-run deadline for nothing.
        status = client.export_status(scan_id, file_id)
        while status != "ready":
            if time.monotonic() >= deadline:
                raise TimeoutError(
                    f"scan {scan_id} export not ready within export_timeout_seconds"
                )
            time.sleep(sleep_time)
            status = client.export_status(scan_id, file_id)

        content = client.export_download(scan_id, file_id)
        if not content:
            raise RuntimeError(f"export download for scan {scan_id} was empty")

        enriched = self._enrich_csv(client, scan_id, content)

        out_path = import_dir / f"{stem}_{scan_id}.csv"
        out_path.write_bytes(enriched)
        if not out_path.exists() or out_path.stat().st_size == 0:
            raise RuntimeError(f"export for scan {scan_id} did not produce a non-empty file")
        return out_path

    def _enrich_csv(self, client, scan_id, content: bytes) -> bytes:
        """Append ``Host IP`` / ``Host FQDN`` / ``Host OS`` columns.

        The Nessus CSV's single ``Host`` column cannot on its own build the
        ``name|ip`` asset key ``asset_key()`` needs, so this resolves every
        host in the scan via ``GET /scans/{id}`` (host list) and
        ``GET /scans/{id}/hosts/{host_id}`` (ip/fqdn/os), all within the
        already-selected folder. A host lookup failure degrades that one
        host to CSV-only resolution in ``normalizer.py`` rather than failing
        the whole scan export.

        Uses the stdlib ``csv`` module rather than naive line-splitting
        because ``Description``/``Solution`` routinely contain embedded
        newlines inside quoted cells.
        """
        from vulnaware.vuln_scanners.Nessus.api import NessusApiError

        host_map: dict = {}
        try:
            details = client.scan_details(scan_id)
            for h in details.get("hosts") or []:
                host_id = h.get("host_id")
                hostname = h.get("hostname")
                if host_id is None:
                    continue
                try:
                    hd = client.host_details(scan_id, host_id)
                except NessusApiError as exc:
                    log.warning(
                        "host-details failed — enrichment skipped for this host",
                        extra={"scan_id": scan_id, "host_id": host_id, "error": str(exc)},
                    )
                    continue
                info = hd.get("info") or {}
                host_map[hostname] = {
                    "ip": info.get("host-ip") or "",
                    "fqdn": info.get("host-fqdn") or "",
                    "os": _flatten_os(info.get("operating-system")),
                }
        except NessusApiError as exc:
            log.warning(
                "scan details failed — export written without host enrichment",
                extra={"scan_id": scan_id, "error": str(exc)},
            )

        text = content.decode("utf-8-sig")
        # restkey + extrasaction="ignore": a source row with MORE fields than
        # the header (a malformed/mis-quoted upstream CSV) must not crash the
        # whole scan export. Without restkey, DictReader's default puts the
        # surplus values under the key None, which DictWriter (default
        # extrasaction="raise") then rejects with ValueError — collecting
        # them under a named key and telling the writer to ignore extras
        # instead just drops the surplus silently rather than losing the
        # whole file.
        reader = csv.DictReader(io.StringIO(text), restkey="_extra")
        fieldnames = list(reader.fieldnames or []) + ["Host IP", "Host FQDN", "Host OS"]

        buf = io.StringIO()
        writer = csv.DictWriter(buf, fieldnames=fieldnames, extrasaction="ignore")
        writer.writeheader()
        for row in reader:
            enrich = host_map.get(row.get("Host", ""), {})
            row["Host IP"] = enrich.get("ip", "")
            row["Host FQDN"] = enrich.get("fqdn", "")
            row["Host OS"] = enrich.get("os", "")
            writer.writerow(row)

        return buf.getvalue().encode("utf-8")
