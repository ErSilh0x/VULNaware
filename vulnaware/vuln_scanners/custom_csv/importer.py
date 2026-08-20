"""Generic custom CSV importer for Vulnaware.

Accepts any CSV where the user provides a column mapping to the canonical
schema.  The minimum required columns are ``vuln_id`` and at least one of
``ip`` / ``hostname`` / ``fqdn``.  All other canonical columns are optional
and default to ``None``.

Delete-after-import is controlled by the ``delete_after_import`` setting in
``config.yaml`` (default: ``true``).

Column mapping
--------------
Pass a ``column_map`` dict of the form ``{their_column: canonical_column}``
when the source CSV does not already use canonical names.  Canonical names::

    ip, hostname, fqdn, os, vulnerable_component,
    severity, patch, how_to_fix, description, vuln_id,
    cvss3, cvss2, trend, status

The ``cvss3`` / ``cvss2`` columns accept both dot and comma decimal formats.

Usage::

    from vulnaware.vuln_scanners.custom_csv.importer import CustomCsvImporter
    from vulnaware.config import load_settings
    from vulnaware.db.session import get_session_factory

    settings = load_settings()
    Session = get_session_factory(settings)
    with Session() as session:
        imp = CustomCsvImporter(session, settings=settings)
        result = imp.run_file(Path("/data/import/myreport.csv"))
"""
from __future__ import annotations

import logging
from collections import Counter
from pathlib import Path
from typing import Optional

from vulnaware.vuln_scanners.base_importer import BaseImporter, ImportResult
from vulnaware.vuln_scanners.MaxpatrolVM.importer import (
    MaxPatrolImporter,
    _enrich,
)
from vulnaware.vuln_scanners.MaxpatrolVM.normalizer import (
    NormalizedRow,
    dedup_expanded_rows,
    expand_per_cve,
)
from vulnaware.core.normalize import (
    asset_key as compute_asset_key,
    normalize_cvss,
    normalize_severity,
    normalize_str,
)
from vulnaware.core.vuln_id import parse_vuln_id
from vulnaware.db.models.audit import AuditLog

log = logging.getLogger("vulnaware.scanners.custom_csv")

_SOURCE = "custom_csv"

# Canonical column names accepted by the custom CSV importer.
_CANONICAL_COLUMNS = {
    "ip", "hostname", "fqdn", "os", "vulnerable_component",
    "severity", "patch", "how_to_fix", "description", "vuln_id",
    "cvss3", "cvss2", "trend", "status",
}


class CustomCsvImporter(BaseImporter):
    """Import an arbitrary CSV with an optional column mapping.

    Uses the same normalize → expand → dedup → upsert pipeline as
    :class:`MaxPatrolImporter` but without assumptions about the delimiter or
    the column set.
    """

    source_name = _SOURCE

    def __init__(
        self,
        session,
        *,
        settings=None,
        column_map: Optional[dict[str, str]] = None,
        sep: str = ";",
        # utf-8-sig transparently strips a UTF-8 BOM (common in Windows
        # exports) and reads plain UTF-8 unchanged.
        encoding: str = "utf-8-sig",
        delete_after_import: bool = True,
    ):
        super().__init__(session)
        self._settings = settings
        self._column_map = column_map or {}
        self._sep = sep
        self._encoding = encoding
        # Config setting overrides constructor default when settings is provided.
        # setting_truthy: a hand-edited "false" must not delete source CSVs.
        if settings is not None:
            from vulnaware.config import setting_truthy
            self._delete = setting_truthy(
                settings.get("scanner.delete_after_import", delete_after_import)
            )
        else:
            self._delete = delete_after_import

        # Reuse MaxPatrol's DB upsert logic by composition.  Settings are
        # passed through so the delegate resolves the same severity filter.
        self._mp = MaxPatrolImporter(session, settings=settings)

    def run_file(self, path: Path) -> ImportResult:
        result = ImportResult(source=_SOURCE, file_path=str(path.resolve()))
        log.info("Starting custom CSV import", extra={"file": str(path)})
        try:
            self._import(path, result)
        except Exception as exc:
            log.exception("Fatal error during custom CSV import", extra={"file": str(path)})
            result.error = f"{type(exc).__name__}: {exc}"
            # Roll back a possibly-aborted transaction so the next file
            # (same session) doesn't fail on it.
            try:
                self.session.rollback()
            except Exception:
                log.warning("Rollback after import failure failed")
        finally:
            result.finish()
            if not result.error and self._delete:
                try:
                    path.unlink()
                    log.info("Deleted import file after success", extra={"file": str(path)})
                except OSError as exc:
                    log.warning(
                        "Could not delete import file",
                        extra={"file": str(path), "error": str(exc)},
                    )
            log.info(result.summary())
        return result

    def _import(self, path: Path, result: ImportResult) -> None:
        import pandas as pd

        df = pd.read_csv(
            path,
            sep=self._sep,
            dtype=str,
            keep_default_na=False,
            encoding=self._encoding,
        )
        if self._column_map:
            df = df.rename(columns=self._column_map)

        result.rows_read = len(df)
        log.debug("Read custom CSV", extra={"rows": result.rows_read})

        # --- Normalize rows --------------------------------------------- #
        eligible_severities = self._mp._eligible_severities()
        severity_skips: Counter = Counter()
        normalized = []
        for idx, row in df.iterrows():
            # Per-row, exactly as the MaxPatrol pipeline does it.  Without this
            # any single bad row escaped to run_file and became a *fatal*
            # result.error — so the file was never unlinked, every later tick
            # re-crashed on it, and _reconcile_source saw a fatal and skipped
            # this source's stale reconcile permanently.  One bad cell disabled
            # the pipeline for good, and result.errors was never incremented
            # anywhere, which left the row_errors guard dead code here.
            #
            # A ragged row is NOT the trigger: keep_default_na=False means
            # pandas pads with "" rather than NaN.  A column_map pointing two
            # source columns at one name is — dict(row) then yields a Series,
            # and .strip() on it raises.
            try:
                nr = self._normalize_row(dict(row), int(idx))
            except Exception as exc:
                log.warning(
                    "Row normalization error",
                    extra={"row": int(idx), "error": str(exc)},
                )
                result.errors += 1
                continue
            if not nr.gate_pass:
                result.skipped_gate += 1
                self._mp._audit(action="skipped_gate", message=nr.gate_reason)
                continue
            # Same severity filter as the MaxPatrol pipeline — only what
            # prioritisation could act on is worth storing.
            if eligible_severities is not None and nr.severity not in eligible_severities:
                result.skipped_severity += 1
                severity_skips[nr.severity or "unknown"] += 1
                continue
            normalized.append(nr)

        # One aggregate audit row for the file, same as the MaxPatrol pipeline.
        if eligible_severities is not None:
            self._mp._audit_severity_skips(severity_skips, eligible_severities)

        # --- Expand, dedup ---------------------------------------------- #
        # CVE-less rows are dropped outright here, BDU id or not.  The BDU
        # bucket is MaxPatrol-only by design: a BDU id from an arbitrary CSV
        # is not a Positive Technologies-resolved identifier, and nothing
        # downstream could tell the difference once it is stored.
        expanded = []
        for nr in normalized:
            rows = [r for r in expand_per_cve(nr) if not r.is_manual_review]
            if not rows and not nr.vuln_id_set.has_cve:
                result.skipped_cve_less += 1
                self._mp._audit(action="skipped_cve_less",
                                 message=f"asset={nr.asset_key} severity={nr.severity}")
            # Override source name.
            for r in rows:
                r.source = _SOURCE
            expanded.extend(rows)

        result.rows_expanded = len(expanded)
        deduped = dedup_expanded_rows(expanded)
        result.rows_deduped = len(deduped)

        # --- Persist (delegate to MaxPatrol upsert logic) --------------- #
        if deduped:
            imp, upd, unch, dismissed = self._mp._upsert_findings(deduped)
            result.imported += imp
            result.updated += upd
            result.unchanged += unch
            result.dismissed_skipped += dismissed

        self.session.commit()

    def _normalize_row(self, raw: dict, idx: int) -> NormalizedRow:
        ip = normalize_str(raw.get("ip")) or None
        hostname = normalize_str(raw.get("hostname")) or None
        fqdn = normalize_str(raw.get("fqdn")) or None
        os_str = normalize_str(raw.get("os")) or None
        akey = compute_asset_key(fqdn=fqdn, hostname=hostname, ip=ip)

        vuln_id_raw = (raw.get("vuln_id") or "").strip()
        vuln_id_set = parse_vuln_id(vuln_id_raw)

        if not vuln_id_raw:
            return self._gate_fail(raw, akey, vuln_id_raw, vuln_id_set, idx, "missing vuln_id")
        if akey is None:
            return self._gate_fail(raw, akey, vuln_id_raw, vuln_id_set, idx,
                                   "missing ip/hostname/fqdn")

        severity = normalize_severity(raw.get("severity")) or "unknown"
        cvss3 = normalize_cvss(raw.get("cvss3"))
        cvss2 = normalize_cvss(raw.get("cvss2"))
        patch = normalize_str(raw.get("patch")) or None
        how_to_fix = (raw.get("how_to_fix") or "").strip() or None
        description = (raw.get("description") or "").strip() or None
        status = normalize_str(raw.get("status")) or None

        trend_raw = raw.get("trend")
        trend = None
        if trend_raw is not None:
            s = str(trend_raw).strip().lower()
            if s in {"true", "yes", "1"}:
                trend = True
            elif s in {"false", "no", "0"}:
                trend = False

        return NormalizedRow(
            ip=ip, hostname=hostname, fqdn=fqdn, os=os_str, asset_key=akey,
            vulnerable_component=(raw.get("vulnerable_component") or "").strip() or None,
            vuln_id_raw=vuln_id_raw, vuln_id_set=vuln_id_set,
            severity=severity, cvss3=cvss3, cvss2=cvss2,
            patch=patch, how_to_fix=how_to_fix, description=description,
            trend=trend, status=status, discovered_at=None,
            gate_pass=True, gate_reason=None, source_row_index=idx,
            raw=dict(raw),
        )

    def _gate_fail(self, raw, akey, vuln_id_raw, vuln_id_set, idx, reason):
        from vulnaware.vuln_scanners.MaxpatrolVM.normalizer import _gate_fail
        return _gate_fail(raw, akey, vuln_id_raw, vuln_id_set, idx, reason)
