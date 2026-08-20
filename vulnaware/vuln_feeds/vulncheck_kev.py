"""VulnCheck Known Exploited Vulnerabilities (KEV) feed loader.

Parses the VulnCheck KEV bulk JSON file (4 950 entries as of 2026-07).

By default this feed downloads the current dataset via the VulnCheck v3
backup API (see :mod:`vulncheck_backup`) into
``{feeds.download_dir}/vulncheck/vulncheck-kev/``. Set
``feeds.vulncheck_kev.download: false`` to instead read an
already-downloaded bulk JSON file from a configured path (air-gapped /
manual operation).

VulnCheck KEV entry structure (key fields used)::

    {
      "cve": ["CVE-2025-XXXXX"],
      "vendorProject": "...",
      "product": "...",
      "shortDescription": "...",
      "vulnerabilityName": "...",
      "knownRansomwareCampaignUse": "Known" | "Unknown",
      "dueDate": "YYYY-MM-DD" | null,
      "cisa_date_added": "YYYY-MM-DD" | null,
      "date_added": "YYYY-MM-DD" | null,
      "vulncheck_xdb": [
        {"xdb_id": "...", "xdb_url": "...", "date_added": "...",
         "exploit_type": "...", "clone_ssh_url": "..."}
      ],
      "vulncheck_reported_exploitation": [{"url": "...", "date_added": "..."}]
    }

Entries with multiple CVEs are expanded: one ``kev_entries`` row per CVE.

Config keys used:
  feeds.vulncheck_kev.download — when true (default), download via the
                                 VulnCheck v3 backup API
  feeds.vulncheck_kev.index    — VulnCheck backup index name
                                 (default "vulncheck-kev")
  feeds.vulncheck.api_token    — .env: VULNCHECK_API_TOKEN
  feeds.download_dir           — download root (default "vulnaware/vuln_feeds")
  feeds.vulncheck_kev.file     — fallback: explicit path to the bulk JSON
                                 file, used only when download is false;
                                 when empty, the first *.json under
                                 {download_dir}/vulncheck/vulncheck-kev/
                                 is used
"""
from __future__ import annotations

import logging
from datetime import date, datetime, timezone
from pathlib import Path
from typing import Optional

from vulnaware.vuln_feeds.base_feed import (
    BaseFeed,
    FeedConfigError,
    FeedRunResult,
    FeedSkip,
)
from vulnaware.vuln_feeds.vulncheck_backup import fetch_vulncheck_backup

log = logging.getLogger("vulnaware.feeds.vulncheck_kev")

_SOURCE = "vulncheck_kev"
_DEFAULT_INDEX = "vulncheck-kev"
# "source" is part of the (cve, source) conflict key — each source owns
# its own row, so this update can never touch a CISA row.
_UPDATE_COLS = [
    "vendor_project", "product", "vulnerability_name",
    "description", "date_added", "due_date", "known_ransomware",
    "has_exploit", "updated_at",
]


class VulnCheckKevFeed(BaseFeed):
    """Download/parse the VulnCheck KEV bulk JSON file and upsert to kev_entries."""

    feed_name = "vulncheck_kev"

    def _run(self, result: FeedRunResult) -> None:
        if self._download_enabled():
            self._run_download(result)
        else:
            self._run_local_file(result)

    def _run_download(self, result: FeedRunResult) -> None:
        index = (
            (self.settings.get("feeds.vulncheck_kev.index") if self.settings else None)
            or _DEFAULT_INDEX
        )
        dest_dir = self._download_dest_dir()
        try:
            extract_dir = fetch_vulncheck_backup(self, index, dest_dir)
        except (FeedConfigError, FeedSkip) as exc:
            log.warning(
                "VulnCheck KEV download skipped",
                extra={"feed": self.feed_name, "reason": str(exc)},
            )
            result.is_skipped = True
            result.skip_reason = str(exc)
            return

        kev_path = _find_json_file(extract_dir)
        if kev_path is None:
            raise FileNotFoundError(
                f"No JSON file found in VulnCheck KEV archive extract at {extract_dir}"
            )
        self._parse_and_upsert(kev_path, result)

    def _run_local_file(self, result: FeedRunResult) -> None:
        kev_path = self._resolve_path()
        if kev_path is None or not kev_path.exists():
            raise FileNotFoundError(
                f"VulnCheck KEV file not found under "
                f"{self._download_dest_dir()}. "
                "Set feeds.vulncheck_kev.file in config.yaml."
            )
        self._parse_and_upsert(kev_path, result)

    def _parse_and_upsert(self, kev_path: Path, result: FeedRunResult) -> None:
        new_hash = self._file_hash(kev_path)
        if new_hash == self._last_file_hash():
            log.info(
                "VulnCheck KEV file unchanged since last run — skipping parse",
                extra={"feed": self.feed_name, "path": str(kev_path)},
            )
            result.is_skipped = True
            result.file_hash = new_hash
            return

        result.file_hash = new_hash
        log.info(
            "Parsing VulnCheck KEV",
            extra={"path": str(kev_path)},
        )
        raw_entries = self._load_json(kev_path)
        if not isinstance(raw_entries, list):
            raise ValueError(
                f"Expected a JSON array in {kev_path}, got {type(raw_entries).__name__}"
            )

        rows: list[dict] = []
        for entry in raw_entries:
            rows.extend(_expand_entry(entry))

        result.rows_processed = len(rows)
        from vulnaware.db.models.feed_content import KevEntry
        result.rows_upserted = self._batch_upsert(
            KevEntry.__table__, rows, ("cve", "source"), _UPDATE_COLS,
        )
        self.session.commit()
        log.info(
            "VulnCheck KEV parse complete",
            extra={
                "source_entries": len(raw_entries),
                "expanded_rows": result.rows_processed,
                "upserted": result.rows_upserted,
            },
        )

    def _download_enabled(self) -> bool:
        if self.settings is None:
            return True
        from vulnaware.config import setting_truthy
        return setting_truthy(self.settings.get("feeds.vulncheck_kev.download", True))

    def _download_dest_dir(self) -> Path:
        download_dir = Path(
            (self.settings.get("feeds.download_dir") if self.settings else None)
            or "vulnaware/vuln_feeds"
        )
        return download_dir / "vulncheck" / "vulncheck-kev"

    def _resolve_path(self) -> Optional[Path]:
        explicit = (
            (self.settings.get("feeds.vulncheck_kev.file") if self.settings else None)
            or ""
        ).strip()
        if explicit:
            return Path(explicit)
        # No explicit file: use whatever a previous download (or a manual
        # copy) left in the feed's own download folder.
        return _find_json_file(self._download_dest_dir())


def _find_json_file(extract_dir: Path) -> Optional[Path]:
    """Return the first ``*.json`` file found under *extract_dir*, or None.

    ``backup_meta.json`` is excluded — ``fetch_vulncheck_backup`` writes that
    API-provenance file into the same download dir as the dataset itself.
    """
    if not extract_dir.is_dir():
        return None
    candidates = sorted(
        p for p in extract_dir.rglob("*.json") if p.name != "backup_meta.json"
    )
    return candidates[0] if candidates else None


# ---------------------------------------------------------------------------
# Parsing helpers
# ---------------------------------------------------------------------------

def _parse_date(raw: Optional[str]) -> Optional[date]:
    if not raw:
        return None
    try:
        return date.fromisoformat(raw[:10])
    except (ValueError, TypeError):
        return None


def _expand_entry(entry: dict) -> list[dict]:
    """Return one row per CVE in *entry*.  Entries with no CVE are skipped."""
    cve_raw = entry.get("cve")
    if isinstance(cve_raw, str):
        # Malformed entry with a bare-string CVE — iterating it would walk
        # char-by-char and silently produce no rows.
        cve_raw = [cve_raw]
    cve_list: list[str] = cve_raw or []
    if not cve_list:
        return []

    ransomware_raw = (entry.get("knownRansomwareCampaignUse") or "").strip().lower()
    has_exploit = bool(entry.get("vulncheck_xdb"))

    # Prefer cisa_date_added, then date_added
    date_added = _parse_date(
        entry.get("cisa_date_added") or entry.get("date_added")
    )
    due_date = _parse_date(entry.get("dueDate"))

    now = datetime.now(timezone.utc)
    base = {
        "source": _SOURCE,
        "vendor_project": (entry.get("vendorProject") or "").strip() or None,
        "product": (entry.get("product") or "").strip() or None,
        "vulnerability_name": (entry.get("vulnerabilityName") or "").strip() or None,
        "description": (entry.get("shortDescription") or "").strip() or None,
        "date_added": date_added,
        "due_date": due_date,
        "known_ransomware": ransomware_raw == "known",
        "has_exploit": has_exploit,
        "updated_at": now,
    }

    rows = []
    for cve_id in cve_list:
        cve_id = cve_id.strip()
        if not cve_id.startswith("CVE-"):
            continue
        rows.append({"cve": cve_id, **base})
    return rows
