"""VulnCheck v3 backup-API fetcher — shared by VulnCheck KEV and NVD2 feeds.

VulnCheck exposes full-dataset "backups" through its v3 API. The flow is:

1. ``GET {api_base}/backup/<index>`` with a Bearer token. The JSON response
   contains ``data[0].url`` -- a short-lived pre-signed URL to a ZIP archive
   of the full dataset.
2. Download that ZIP (no auth header -- it is pre-signed) and extract it.

Ported from the reference implementation in
``3rdResources/vulncheck/vulncheck_base.py`` onto vulnaware's ``BaseFeed``
(which uses urllib rather than requests, hence the ``urllib.error.HTTPError``
handling here instead of ``exc.response.status_code``).
"""
from __future__ import annotations

import json
import shutil
import urllib.error
from pathlib import Path

from vulnaware.vuln_feeds.base_feed import BaseFeed, FeedConfigError, FeedSkip

_DEFAULT_API_BASE = "https://api.vulncheck.com/v3"


def fetch_vulncheck_backup(feed: BaseFeed, index: str, dest_dir: Path) -> Path:
    """Download and extract the VulnCheck backup archive for *index*.

    *feed* is the calling :class:`BaseFeed` instance (reused for its
    ``settings``, ``_http_get_json``, ``_download_url`` and ``_extract_zip``
    helpers). *dest_dir* is the feed's own download folder, e.g.
    ``vulnaware/vuln_feeds/vulncheck/vulncheck-kev``.

    Returns the directory the archive was extracted into (``dest_dir/data``).

    Raises :class:`FeedConfigError` when no API token is configured, and
    :class:`FeedSkip` when VulnCheck returns HTTP 402/403 (no entitlement for
    this index) -- both are config/entitlement gaps, not download failures,
    so callers should turn them into ``result.is_skipped = True`` rather than
    a stale-feed HOLD.
    """
    settings = feed.settings
    api_base = (
        (settings.get("feeds.vulncheck.api_base") if settings else None)
        or _DEFAULT_API_BASE
    )
    token = settings.get_secret("feeds.vulncheck.api_token") if settings else None
    if not token:
        raise FeedConfigError(
            "VulnCheck API token not configured — set feeds.vulncheck.api_token "
            "(env VULNCHECK_API_TOKEN) via run_config.py."
        )

    url = f"{api_base}/backup/{index}"
    headers = {"Authorization": f"Bearer {token}"}
    try:
        meta = feed._http_get_json(url, headers=headers)
    except urllib.error.HTTPError as exc:
        if exc.code in (402, 403):
            raise FeedSkip(
                f"VulnCheck index '{index}' returned HTTP {exc.code} -- this "
                f"dataset likely requires a paid VulnCheck plan/entitlement"
            ) from exc
        raise

    entries = meta.get("data") or []
    if not entries:
        raise RuntimeError(f"No backup data returned for VulnCheck index '{index}'")

    download_url = entries[0].get("url")
    if not download_url:
        raise RuntimeError(f"Backup entry for '{index}' is missing a download URL")

    dest_dir.mkdir(parents=True, exist_ok=True)

    # Persist the API metadata alongside the data for provenance.
    with open(dest_dir / "backup_meta.json", "w", encoding="utf-8") as fh:
        json.dump(meta, fh, indent=2)

    # The pre-signed URL must be fetched WITHOUT the Authorization header.
    archive = dest_dir / f"{index}.zip"
    feed._download_url(download_url, archive)

    # Fresh extraction each run so stale records never linger.
    extract_dir = dest_dir / "data"
    if extract_dir.exists():
        shutil.rmtree(extract_dir)
    feed._extract_zip(archive, extract_dir)

    return extract_dir
