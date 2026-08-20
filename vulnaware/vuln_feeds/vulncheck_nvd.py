"""VulnCheck NVD++ feed loader.

Parses the VulnCheck NVD++ bulk dataset: a directory of .json.gz files in
NVD 2.0 format, containing ~357 000 CVEs across 181 files (as of 2026-07).

By default this feed downloads the current dataset via the VulnCheck v3
backup API (see :mod:`vulncheck_backup`) into
``{feeds.download_dir}/vulncheck/vulncheck-nvd/``. Set
``feeds.vulncheck_nvd.download: false`` to instead read an
already-downloaded directory of ``.json.gz`` files (air-gapped / manual
operation).

Processing is file-by-file with batch upserts to keep memory bounded.  The
feed uses a directory-wide hash (file names + mtimes + sizes) to skip full
re-processing when nothing has changed.

NVD 2.0 vulnerability entry structure (fields used)::

    {
      "cve": {
        "id": "CVE-XXXX-NNNNN",
        "vulnStatus": "Analyzed",
        "published": "YYYY-MM-DDTHH:MM:SS.sss",
        "lastModified": "YYYY-MM-DDTHH:MM:SS.sss",
        "descriptions": [{"lang": "en", "value": "..."}],
        "metrics": {
          "cvssMetricV31": [
            {"type": "Primary", "cvssData": {"baseScore": 7.5,
             "vectorString": "CVSS:3.1/...", "version": "3.1",
             "baseSeverity": "HIGH"}}
          ],
          "cvssMetricV30": [...],  # older entries
          "cvssMetricV2": [
            {"type": "Primary", "cvssData": {"baseScore": 7.5,
             "vectorString": "AV:N/...", "version": "2.0"}}
          ]
        }
      }
    }

CVSS selection: ``Primary`` type preferred; ``Secondary`` as fallback.
v3.1 > v3.0 > v2 for the v3 slot.

Config keys used:
  feeds.vulncheck_nvd.download — when true (default), download via the
                                 VulnCheck v3 backup API
  feeds.vulncheck_nvd.index    — VulnCheck backup index name
                                 (default "nist-nvd2")
  feeds.vulncheck.api_token    — .env: VULNCHECK_API_TOKEN
  feeds.download_dir           — download root (default "vulnaware/vuln_feeds")
  feeds.vulncheck_nvd.dir      — fallback: explicit directory of .json.gz
                                 files, used only when download is false;
                                 when empty, {download_dir}/vulncheck/
                                 vulncheck-nvd/ is searched recursively
"""
from __future__ import annotations

import logging
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

from vulnaware.vuln_feeds.base_feed import (
    BaseFeed,
    FeedConfigError,
    FeedRunResult,
    FeedSkip,
)
from vulnaware.vuln_feeds.vulncheck_backup import fetch_vulncheck_backup

log = logging.getLogger("vulnaware.feeds.vulncheck_nvd")

_DEFAULT_INDEX = "nist-nvd2"

_UPDATE_COLS = [
    "cvss3_score", "cvss3_vector", "cvss3_version",
    "cvss2_score", "cvss2_vector",
    "severity", "description_en",
    "published", "last_modified", "vuln_status",
    "updated_at",
]

# Files per commit so the DB transaction doesn't grow unbounded
_FILES_PER_COMMIT = 5


class VulnCheckNvdFeed(BaseFeed):
    """Download/parse VulnCheck NVD++ .json.gz files and upsert to nvd_cve_cvss."""

    feed_name = "vulncheck_nvd"

    def _run(self, result: FeedRunResult) -> None:
        if self._download_enabled():
            nvd_dir = self._run_download(result)
            if nvd_dir is None:
                return  # download skipped (result.is_skipped already set)
        else:
            nvd_dir = self._resolve_dir()
            if not nvd_dir.is_dir():
                raise FileNotFoundError(
                    f"NVD++ directory not found: {nvd_dir}. "
                    "Set feeds.vulncheck_nvd.dir in config.yaml."
                )

        self._parse_and_upsert(nvd_dir, result)

    def _run_download(self, result: FeedRunResult) -> Optional[Path]:
        index = (
            (self.settings.get("feeds.vulncheck_nvd.index") if self.settings else None)
            or _DEFAULT_INDEX
        )
        dest_dir = self._download_dest_dir()
        try:
            extract_dir = fetch_vulncheck_backup(self, index, dest_dir)
        except (FeedConfigError, FeedSkip) as exc:
            log.warning(
                "VulnCheck NVD++ download skipped",
                extra={"feed": self.feed_name, "reason": str(exc)},
            )
            result.is_skipped = True
            result.skip_reason = str(exc)
            return None
        return extract_dir

    def _download_enabled(self) -> bool:
        if self.settings is None:
            return True
        from vulnaware.config import setting_truthy
        return setting_truthy(self.settings.get("feeds.vulncheck_nvd.download", True))

    def _download_dest_dir(self) -> Path:
        download_dir = Path(
            (self.settings.get("feeds.download_dir") if self.settings else None)
            or "vulnaware/vuln_feeds"
        )
        return download_dir / "vulncheck" / "vulncheck-nvd"

    def _parse_and_upsert(self, nvd_dir: Path, result: FeedRunResult) -> None:
        # Recursive: the backup archive may nest its .json.gz files in a
        # subdirectory (the KEV feed already searches recursively).
        gz_files = sorted(nvd_dir.rglob("*.json.gz"))
        if not gz_files:
            raise FileNotFoundError(
                f"No .json.gz files found in {nvd_dir}."
            )

        new_hash = self._dir_hash(nvd_dir, "**/*.json.gz")
        if new_hash == self._last_file_hash():
            log.info(
                "NVD++ directory unchanged since last run — skipping parse",
                extra={"feed": self.feed_name, "dir": str(nvd_dir)},
            )
            result.is_skipped = True
            result.file_hash = new_hash
            return

        result.file_hash = new_hash
        log.info(
            "Parsing NVD++ bulk files",
            extra={"dir": str(nvd_dir), "files": len(gz_files)},
        )

        total_processed = 0
        total_upserted = 0
        skipped_files = 0

        for file_idx, gz_path in enumerate(gz_files):
            try:
                data = self._load_gz_json(gz_path)
            except Exception as exc:
                log.warning(
                    "Failed to parse NVD++ file — skipping",
                    extra={"file": gz_path.name, "error": str(exc)},
                )
                skipped_files += 1
                continue

            vulns = data.get("vulnerabilities") or []
            rows = []
            for item in vulns:
                cve_obj = item.get("cve") or {}
                row = _parse_cve(cve_obj)
                if row:
                    rows.append(row)

            if rows:
                from vulnaware.db.models.feed_content import NvdCveCvss
                upserted = self._batch_upsert(
                    NvdCveCvss.__table__, rows, "cve", _UPDATE_COLS,
                )
                total_upserted += upserted
                total_processed += len(rows)

            # Commit every N files to avoid a single giant transaction
            if (file_idx + 1) % _FILES_PER_COMMIT == 0:
                self.session.commit()
                log.debug(
                    "NVD++ progress",
                    extra={
                        "files_done": file_idx + 1,
                        "total_files": len(gz_files),
                        "processed_so_far": total_processed,
                    },
                )

        self.session.commit()
        result.rows_processed = total_processed
        result.rows_upserted = total_upserted
        if skipped_files:
            # Degraded, not ok.  The directory hash was computed before this
            # loop and is written on the success path regardless of how many
            # files failed — so half a truncated archive parsed as a clean run,
            # advanced last_file_hash, and the identical re-download was then
            # skipped forever.  Every CVE in the missing half silently loses its
            # CVSS, and without a CVSS from some source the finding drops out of
            # scope entirely.  degraded_reason withholds last_file_hash.
            result.degraded_reason = (
                f"{skipped_files} of {len(gz_files)} NVD++ files failed to parse"
            )
            log.warning(
                "NVD++ parse incomplete — marking degraded",
                extra={"skipped": skipped_files, "total": len(gz_files)},
            )
        log.info(
            "NVD++ parse complete",
            extra={
                "files": len(gz_files),
                "processed": total_processed,
                "upserted": total_upserted,
            },
        )

    def _resolve_dir(self) -> Path:
        explicit = (
            (self.settings.get("feeds.vulncheck_nvd.dir") if self.settings else None)
            or ""
        ).strip()
        if explicit:
            return Path(explicit)
        # No explicit dir: use the feed's own download folder — the parser
        # rglobs *.json.gz, so nested extract layouts are fine.
        return self._download_dest_dir()


# ---------------------------------------------------------------------------
# Parsing helpers
# ---------------------------------------------------------------------------

def _pick_cvss3(metrics: dict) -> tuple[Optional[float], Optional[str],
                                        Optional[str], Optional[str]]:
    """Return (score, vector, version, severity) for the best available CVSS v3.

    Preference: Primary > Secondary; v3.1 > v3.0.
    """
    for key in ("cvssMetricV31", "cvssMetricV30"):
        entries = metrics.get(key) or []
        # Primary first, then any
        for preferred_type in ("Primary", None):
            for m in entries:
                if preferred_type is not None and m.get("type") != preferred_type:
                    continue
                d = m.get("cvssData") or {}
                score = d.get("baseScore")
                vector = d.get("vectorString")
                version = d.get("version")
                severity = (d.get("baseSeverity") or "").lower() or None
                if score is not None:
                    return float(score), vector, version, severity
    return None, None, None, None


def _pick_cvss2(metrics: dict) -> tuple[Optional[float], Optional[str]]:
    """Return (score, vector) for CVSS v2."""
    entries = metrics.get("cvssMetricV2") or []
    for preferred_type in ("Primary", None):
        for m in entries:
            if preferred_type is not None and m.get("type") != preferred_type:
                continue
            d = m.get("cvssData") or {}
            score = d.get("baseScore")
            vector = d.get("vectorString")
            if score is not None:
                return float(score), vector
    return None, None


def _parse_dt(raw: Optional[str]) -> Optional[datetime]:
    if not raw:
        return None
    try:
        # NVD timestamps: "2025-01-15T12:00:00.000" — may or may not have tz
        dt = datetime.fromisoformat(raw.replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt
    except (ValueError, TypeError):
        return None


def _get_description_en(descriptions: list) -> Optional[str]:
    for d in descriptions:
        if (d.get("lang") or "").lower().startswith("en"):
            return (d.get("value") or "").strip() or None
    return None


def _parse_cve(cve: dict) -> Optional[dict]:
    cve_id = (cve.get("id") or "").strip()
    if not cve_id.startswith("CVE-"):
        return None

    metrics = cve.get("metrics") or {}
    cvss3_score, cvss3_vec, cvss3_ver, severity = _pick_cvss3(metrics)
    cvss2_score, cvss2_vec = _pick_cvss2(metrics)

    # Fall back to a CVSS2-derived severity if v3 not present
    if severity is None and cvss2_score is not None:
        if cvss2_score >= 7.0:
            severity = "high"
        elif cvss2_score >= 4.0:
            severity = "medium"
        else:
            severity = "low"

    description_en = _get_description_en(cve.get("descriptions") or [])

    return {
        "cve": cve_id,
        "cvss3_score": cvss3_score,
        "cvss3_vector": cvss3_vec,
        "cvss3_version": cvss3_ver,
        "cvss2_score": cvss2_score,
        "cvss2_vector": cvss2_vec,
        "severity": severity,
        "description_en": description_en,
        "published": _parse_dt(cve.get("published")),
        "last_modified": _parse_dt(cve.get("lastModified")),
        "vuln_status": (cve.get("vulnStatus") or "").strip() or None,
        "updated_at": datetime.now(timezone.utc),
    }
