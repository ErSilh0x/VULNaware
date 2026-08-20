"""CISA Known Exploited Vulnerabilities (KEV) feed loader.

Downloads the official CISA KEV JSON catalog and upserts each CVE into the
``kev_entries`` table.  The feed uses file-hash comparison to skip re-processing
when the catalog has not changed since the last successful run.

CISA KEV JSON structure::

    {
      "title": "CISA Catalog of Known Exploited Vulnerabilities",
      "vulnerabilities": [
        {
          "cveID": "CVE-2025-XXXXX",
          "vendorProject": "...",
          "product": "...",
          "vulnerabilityName": "...",
          "dateAdded": "YYYY-MM-DD",
          "shortDescription": "...",
          "requiredAction": "...",
          "dueDate": "YYYY-MM-DD",
          "knownRansomwareCampaignUse": "Known" | "Unknown",
          "notes": "..."
        }
      ]
    }

Config keys used:
  feeds.cisa_kev.url       — download endpoint (default: official CISA URL)
  feeds.cache_dir          — local cache directory
"""
from __future__ import annotations

import logging
from datetime import date
from pathlib import Path
from typing import Optional

from vulnaware.vuln_feeds.base_feed import BaseFeed, FeedRunResult

log = logging.getLogger("vulnaware.feeds.cisa_kev")

_DEFAULT_URL = (
    "https://www.cisa.gov/sites/default/files/feeds/"
    "known_exploited_vulnerabilities.json"
)
_CACHE_FILENAME = "cisa_kev.json"
_SOURCE = "cisa_kev"

# Each source owns its own (cve, source) row, so CISA updates can never
# clobber VulnCheck's flags.  "has_exploit" is still excluded: CISA KEV
# carries no exploit-availability data (rows insert as False), so updating
# it would be a no-op churn.  "source" is part of the conflict key.
_UPDATE_COLS = [
    "vendor_project", "product", "vulnerability_name",
    "description", "date_added", "due_date", "known_ransomware",
    "updated_at",
]


class CisaKevFeed(BaseFeed):
    """Download and parse the CISA KEV JSON catalog."""

    feed_name = "cisa_kev"

    def _run(self, result: FeedRunResult) -> None:
        url = (
            (self.settings.get("feeds.cisa_kev.url") if self.settings else None)
            or _DEFAULT_URL
        )
        cache_dir = Path(
            (self.settings.get("feeds.cache_dir") if self.settings else None)
            or "vulnaware/vuln_feeds"
        ) / "cisa_kev"
        cache_file = cache_dir / _CACHE_FILENAME

        log.info(
            "Downloading CISA KEV",
            extra={"url": url, "dest": str(cache_file)},
        )
        self._download_url(url, cache_file)

        new_hash = self._file_hash(cache_file)
        if new_hash == self._last_file_hash():
            log.info("CISA KEV unchanged since last run — skipping parse",
                     extra={"feed": self.feed_name})
            result.is_skipped = True
            result.file_hash = new_hash
            return

        result.file_hash = new_hash
        data = self._load_json(cache_file)
        vulns = data.get("vulnerabilities") or []
        rows = [_parse_entry(v) for v in vulns if v.get("cveID")]
        # Counted AFTER the cveID filter, matching vulncheck_kev.  Counting the
        # raw entries hid an upstream key rename: _flag_empty_catalog keys off
        # rows_processed == 0, so 1,300 unparseable entries still recorded a
        # clean success — which advances last_file_hash, and the unchanged-hash
        # skip then means the catalogue is never parsed again.  KEV would freeze
        # with no HOLD and no alert, the exact latch that guard exists to stop.
        result.rows_processed = len(rows)
        from vulnaware.db.models.feed_content import KevEntry
        result.rows_upserted = self._batch_upsert(
            KevEntry.__table__, rows, ("cve", "source"), _UPDATE_COLS,
        )
        self.session.commit()
        log.info(
            "CISA KEV parse complete",
            extra={
                "processed": result.rows_processed,
                "upserted": result.rows_upserted,
            },
        )


# ---------------------------------------------------------------------------
# Parsing helpers
# ---------------------------------------------------------------------------

def _parse_date(raw: Optional[str]) -> Optional[date]:
    if not raw:
        return None
    try:
        return date.fromisoformat(raw)
    except (ValueError, TypeError):
        return None


def _parse_entry(v: dict) -> dict:
    from datetime import datetime, timezone
    ransomware_raw = (v.get("knownRansomwareCampaignUse") or "").strip().lower()
    return {
        "cve": (v.get("cveID") or "").strip(),
        "source": _SOURCE,
        "vendor_project": (v.get("vendorProject") or "").strip() or None,
        "product": (v.get("product") or "").strip() or None,
        "vulnerability_name": (v.get("vulnerabilityName") or "").strip() or None,
        "description": (v.get("shortDescription") or "").strip() or None,
        "date_added": _parse_date(v.get("dateAdded")),
        "due_date": _parse_date(v.get("dueDate")),
        "known_ransomware": ransomware_raw == "known",
        "has_exploit": False,  # CISA KEV doesn't include XDB exploit links
        "updated_at": datetime.now(timezone.utc),
    }
