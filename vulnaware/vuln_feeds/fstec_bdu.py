"""FSTEC BDU (Bank of Data on Threats to Information Security) feed loader.

Downloads and parses the FSTEC BDU dataset and upserts entries into
``fstec_bdu_entry``.

By default this feed loads the CIRCL-curated CIRCL/Vulnerability-FSTEC
dataset from HuggingFace (stored as Parquet) via the ``datasets`` library —
see ``feeds.fstec_bdu.hf_dataset`` / ``hf_split``. Its schema (per the
dataset card) is: ``id``, ``title``, ``description``, ``cpes``,
``cvss_v4_0``/``cvss_v3_1``/``cvss_v3_0`` (mostly null), ``cvss_v2_0``
(float64 — the populated CVSS field), ``cve_id``, ``source``. There is no
raw ``severity`` label; ``severity`` stays ``None`` unless a future schema
adds one.

When ``feeds.fstec_bdu.hf_dataset`` is empty, falls back to downloading a
configurable URL (a direct CSV/JSON/JSONL FSTEC BDU export)::

    set feeds.fstec_bdu.url <URL>   in run_config.py console

When neither is configured the feed logs a warning and exits with
``is_skipped = True`` (no HOLD triggered — it's a config gap, not a failure).

The CVE cross-reference field holds a comma-separated list of *mixed* reference
identifiers, not one CVE — a single kernel advisory can list dozens, and real
values reach 4,376 characters (e.g. "CVE-2004-1017, CVE-2005-0124, …", or
"DSA-1017, ID:1400634").  It is parsed into the ``cve_ids`` text array by
:func:`_parse_cve_list`, which keeps CVE-shaped tokens and drops the rest.

Supported file formats for the URL fallback (auto-detected by extension):
  *.csv    — CSV with columns: bdu_id, cve, name, description, severity,
             cvss3, cvss3_vector, cvss2, published
             (columns may be in any order; missing columns default to None)
  *.json   — JSON array of BDU objects (fields: id/bdu_id, cve, name,
             description, severity, cvss3, cvss3_vector, cvss2, published)
  *.jsonl  — JSON Lines (one JSON object per line)

Column/key name variants handled (covers both the URL formats above and the
HuggingFace parquet schema):
  BDU ID   → "bdu_id" | "id" | "identifier"
  CVE list → "cve" | "cve_id" | "CVE"   (→ cve_ids array)
  name     → "name" | "vulnerability_name" | "title" | "название"
  CVSS3    → "cvss3" | "cvss_score_v3" | "cvss3_score" | "cvss_v3_1" | "cvss_v3_0"
  CVSS2    → "cvss2" | "cvss_score_v2" | "cvss2_score" | "cvss_v2_0"
  severity → "severity" | "level" | "criticality"
"""
from __future__ import annotations

import csv
import hashlib
import io
import json
import logging
import re
from datetime import date, datetime, timezone
from pathlib import Path
from typing import Optional

from vulnaware import net_proxy
from vulnaware.core.vuln_id import _RE_CVE
from vulnaware.vuln_feeds.base_feed import BaseFeed, FeedRunResult

log = logging.getLogger("vulnaware.feeds.fstec_bdu")

_CACHE_FILENAME = "fstec_bdu"  # extension appended based on URL
_UPDATE_COLS = [
    "cve_ids", "name", "description", "severity",
    "cvss3_score", "cvss3_vector", "cvss2_score",
    "published", "updated_at",
]

# Column name variants accepted (normalised → canonical).  Ordered tuples:
# _pick() returns the first present candidate, so priority is deterministic
# (a set here made e.g. the v3.1-vs-v3.0 choice vary between runs).
# cvss_v4_0 is deliberately NOT mapped — storing a v4.0 score in the
# cvss3_score column would mislabel it.
_BDU_ID_COLS = ("bdu_id", "id", "identifier")
_CVE_COLS = ("cve", "cve_id")
_CVSS3_COLS = (
    "cvss3", "cvss_score_v3", "cvss3_score", "cvss3score",
    "cvss_v3_1", "cvss_v3_0",
)
_CVSS2_COLS = ("cvss2", "cvss_score_v2", "cvss2_score", "cvss2score", "cvss_v2_0")
_SEV_COLS = ("severity", "level", "criticality", "уровень")
_NAME_COLS = ("name", "vulnerability_name", "title", "название")
_DESC_COLS = ("description", "описание", "desc")
_PUBLISHED_COLS = ("published", "date", "published_date", "дата")
_CVSS3_VEC_COLS = ("cvss3_vector", "cvss3vector", "vector_v3")


class FstecBduFeed(BaseFeed):
    """Download and parse FSTEC BDU dataset."""

    feed_name = "fstec_bdu"

    def _run(self, result: FeedRunResult) -> None:
        hf_dataset = (
            (self.settings.get("feeds.fstec_bdu.hf_dataset") if self.settings else None)
            or ""
        ).strip()
        if hf_dataset:
            self._run_huggingface(hf_dataset, result)
            return
        self._run_url(result)

    def _download_dest_dir(self) -> Path:
        download_dir = Path(
            (self.settings.get("feeds.download_dir") if self.settings else None)
            or "vulnaware/vuln_feeds"
        )
        return download_dir / "fstec_bdu"

    def _run_huggingface(self, hf_dataset: str, result: FeedRunResult) -> None:
        hf_split = (
            (self.settings.get("feeds.fstec_bdu.hf_split") if self.settings else None)
            or "train"
        )
        cache_dir = self._download_dest_dir()

        try:
            from datasets import load_dataset
        except ImportError:
            log.warning(
                "`datasets` library not installed — skipping FSTEC BDU "
                "HuggingFace download. Add it to requirements.txt or set "
                "feeds.fstec_bdu.hf_dataset to empty to use the URL fallback.",
                extra={"feed": self.feed_name},
            )
            result.is_skipped = True
            result.skip_reason = "`datasets` library not installed"
            return

        hf_token = (
            self.settings.get_secret("feeds.fstec_bdu.hf_token")
            if self.settings else None
        ) or None

        log.info(
            "Downloading FSTEC BDU via HuggingFace datasets",
            extra={"dataset": hf_dataset, "split": hf_split, "dest": str(cache_dir)},
        )
        # The datasets/requests stack reads proxies from the environment, not
        # from an opener — export them only for the duration of the download.
        with net_proxy.proxy_environment(self.settings, "feeds"):
            ds = load_dataset(
                hf_dataset, split=hf_split, cache_dir=str(cache_dir), token=hf_token,
            )

        new_hash = _hf_cache_hash(ds) or f"hf:{hf_dataset}:{hf_split}:{len(ds)}"
        if new_hash == self._last_file_hash():
            log.info(
                "FSTEC BDU HuggingFace dataset unchanged since last run — "
                "skipping parse",
                extra={"feed": self.feed_name},
            )
            result.is_skipped = True
            result.file_hash = new_hash
            return

        result.file_hash = new_hash
        rows = [r for r in (_adapt_hf_row(item) for item in ds) if r is not None]
        result.rows_processed = len(rows)

        if rows:
            from vulnaware.db.models.feed_content import FstecBduEntry
            result.rows_upserted = self._batch_upsert(
                FstecBduEntry.__table__, rows, "bdu_id", _UPDATE_COLS,
            )
        self.session.commit()
        log.info(
            "FSTEC BDU (HuggingFace) parse complete",
            extra={"processed": result.rows_processed,
                   "upserted": result.rows_upserted},
        )

    def _run_url(self, result: FeedRunResult) -> None:
        url = (
            (self.settings.get("feeds.fstec_bdu.url") if self.settings else None)
            or ""
        ).strip()

        if not url:
            log.warning(
                "FSTEC BDU feed not configured — skipping. Set "
                "feeds.fstec_bdu.hf_dataset (HuggingFace) or feeds.fstec_bdu.url "
                "(direct export) in run_config.py.",
                extra={"feed": self.feed_name},
            )
            result.is_skipped = True
            result.skip_reason = (
                "feeds.fstec_bdu.hf_dataset / feeds.fstec_bdu.url not configured"
            )
            return

        # Same directory as the HuggingFace path: this used to read
        # feeds.cache_dir while _download_dest_dir reads feeds.download_dir, so
        # repointing one key silently split the feed's cache across two places.
        cache_dir = self._download_dest_dir()

        # Determine extension from URL
        ext = _url_ext(url) or ".csv"
        cache_file = cache_dir / f"{_CACHE_FILENAME}{ext}"

        log.info(
            "Downloading FSTEC BDU",
            extra={"url": url, "dest": str(cache_file)},
        )
        self._download_url(url, cache_file)

        new_hash = self._file_hash(cache_file)
        if new_hash == self._last_file_hash():
            log.info(
                "FSTEC BDU file unchanged since last run — skipping parse",
                extra={"feed": self.feed_name},
            )
            result.is_skipped = True
            result.file_hash = new_hash
            return

        result.file_hash = new_hash
        rows = _parse_file(cache_file, ext)
        result.rows_processed = len(rows)

        if rows:
            from vulnaware.db.models.feed_content import FstecBduEntry
            result.rows_upserted = self._batch_upsert(
                FstecBduEntry.__table__, rows, "bdu_id", _UPDATE_COLS,
            )
        self.session.commit()
        log.info(
            "FSTEC BDU parse complete",
            extra={"processed": result.rows_processed,
                   "upserted": result.rows_upserted},
        )


# ---------------------------------------------------------------------------
# HuggingFace `datasets` adapter
# ---------------------------------------------------------------------------

def _hf_cache_hash(ds) -> str:
    """SHA-256 of the HF dataset's on-disk Arrow cache files (path/mtime/size).

    Mirrors :meth:`BaseFeed._dir_hash` so an unchanged dataset revision is
    skipped without re-parsing ~80k rows every run.  Falls back to an empty
    string when the dataset object doesn't expose ``cache_files`` (e.g. a
    fully in-memory/mocked dataset in tests) — callers combine this with a
    row-count fallback hash.
    """
    h = hashlib.sha256()
    cache_files = getattr(ds, "cache_files", None) or []
    for cf in sorted(cache_files, key=lambda c: c.get("filename", "")):
        filename = cf.get("filename")
        if not filename:
            continue
        try:
            stat = Path(filename).stat()
        except OSError:
            continue
        h.update(f"{filename}\x00{stat.st_mtime_ns}\x00{stat.st_size}\n".encode())
    digest = h.hexdigest()
    return digest if cache_files else ""


def _adapt_hf_row(item: dict) -> Optional[dict]:
    """Convert one HuggingFace dataset row into the canonical dict consumed
    by :func:`_map_row` (string values, lower-cased keys, None dropped)."""
    d = {}
    for key, value in item.items():
        if value is None:
            continue
        d[str(key).lower().strip()] = str(value)
    return _map_row(d)


# ---------------------------------------------------------------------------
# File parsing
# ---------------------------------------------------------------------------

def _url_ext(url: str) -> Optional[str]:
    """Extract file extension from URL path (e.g. '.csv', '.json')."""
    path_part = url.split("?")[0].split("#")[0]
    parts = path_part.rsplit(".", 1)
    if len(parts) == 2 and len(parts[1]) <= 6:
        return "." + parts[1].lower()
    return None


def _parse_file(path: Path, ext: str) -> list[dict]:
    if ext in {".json"}:
        return _parse_json_file(path)
    if ext in {".jsonl", ".ndjson"}:
        return _parse_jsonl_file(path)
    return _parse_csv_file(path)


def _parse_csv_file(path: Path) -> list[dict]:
    rows = []
    with open(path, newline="", encoding="utf-8-sig") as fh:
        reader = csv.DictReader(fh)
        for raw in reader:
            row = _map_row({k.lower().strip(): v for k, v in raw.items()})
            if row:
                rows.append(row)
    return rows


def _parse_json_file(path: Path) -> list[dict]:
    with open(path, encoding="utf-8") as fh:
        data = json.load(fh)
    if not isinstance(data, list):
        data = [data]
    rows = []
    for item in data:
        row = _map_row(
            {k.lower().strip(): str(v) if v is not None else ""
             for k, v in item.items()}
        )
        if row:
            rows.append(row)
    return rows


def _parse_jsonl_file(path: Path) -> list[dict]:
    rows = []
    with open(path, encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            try:
                item = json.loads(line)
            except json.JSONDecodeError:
                continue
            row = _map_row(
                {k.lower().strip(): str(v) if v is not None else ""
                 for k, v in item.items()}
            )
            if row:
                rows.append(row)
    return rows


def _pick(d: dict, candidates: "tuple[str, ...]") -> Optional[str]:
    for key in candidates:
        val = d.get(key)
        if val is not None and str(val).strip():
            return str(val).strip()
    return None


def _parse_cvss(raw: Optional[str]) -> Optional[float]:
    if not raw:
        return None
    try:
        v = float(raw.replace(",", "."))
        if 0.0 <= v <= 10.0:
            return round(v, 1)
    except (ValueError, TypeError):
        pass
    return None


def _parse_date_field(raw: Optional[str]) -> Optional[date]:
    if not raw:
        return None
    for fmt in ("%Y-%m-%d", "%d.%m.%Y", "%Y/%m/%d"):
        try:
            return datetime.strptime(raw[:10], fmt).date()
        except (ValueError, TypeError):
            continue
    return None


def _parse_cve_list(raw: Optional[str]) -> Optional[list[str]]:
    """Extract every CVE id from a BDU cross-reference field.

    Upstream (CIRCL ``cve_id``) is a comma-separated list of *mixed* reference
    identifiers, not a single CVE — a kernel advisory can carry dozens, and
    real values reach 4,376 characters::

        "CVE-2004-1017, CVE-2005-0124, CVE-2005-0449, …"
        "CVE-2022-2856, SB2022081720"
        "DSA-1017, ID:1400634"

    Non-CVE references are dropped: this column exists purely to answer "does a
    BDU record cross-reference this CVE?".  Order of first appearance is kept
    and duplicates collapsed.  Returns None when no CVE is present, so the
    column stays NULL rather than an empty array.
    """
    if not raw:
        return None
    out: list[str] = []
    seen = set()
    for token in re.split(r"[,;\s]+", raw):
        token = token.strip().strip(".").upper()
        if not token or not _RE_CVE.match(token) or token in seen:
            continue
        seen.add(token)
        out.append(token)
    return out or None


def _map_row(d: dict) -> Optional[dict]:
    bdu_id = _pick(d, _BDU_ID_COLS)
    if not bdu_id:
        return None
    # Normalise to BDU:YYYY-NNNNN form if it arrived without prefix
    if not bdu_id.upper().startswith("BDU:"):
        bdu_id = "BDU:" + bdu_id

    severity_raw = (_pick(d, _SEV_COLS) or "").lower()
    severity = _normalise_severity(severity_raw) or None

    return {
        "bdu_id": bdu_id.upper(),
        "cve_ids": _parse_cve_list(_pick(d, _CVE_COLS)),
        "name": _pick(d, _NAME_COLS),
        "description": _pick(d, _DESC_COLS),
        "severity": severity,
        "cvss3_score": _parse_cvss(_pick(d, _CVSS3_COLS)),
        "cvss3_vector": _pick(d, _CVSS3_VEC_COLS),
        "cvss2_score": _parse_cvss(_pick(d, _CVSS2_COLS)),
        "published": _parse_date_field(_pick(d, _PUBLISHED_COLS)),
        "updated_at": datetime.now(timezone.utc),
    }


def _normalise_severity(raw: str) -> Optional[str]:
    _MAP = {
        "critical": "critical",
        "критическая": "critical",
        "критический": "critical",
        "high": "high",
        "высокая": "high",
        "высокий": "high",
        "medium": "medium",
        "средняя": "medium",
        "средний": "medium",
        "low": "low",
        "низкая": "low",
        "низкий": "low",
        "informational": "info",
        "info": "info",
    }
    return _MAP.get(raw.strip())
