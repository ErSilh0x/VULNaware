"""MaxPatrol VM CSV row normalization.

Handles the quirks of MaxPatrol's PDQL export:
  - Semicolon-delimited, double-quoted fields.
  - Multi-line how_to_fix / description cells (quoted).
  - Comma-as-decimal CVSS: "3,3" → 3.3.
  - Newline-joined vuln_id list mixing CVE/BDU/CWE/GHSA/PT/PYSEC/vendor.
  - trend field: "true"/"false" string.
  - DiscovertTime: ISO-8601 UTC timestamp.

Public API
----------
``read_csv(path)``        → ``pd.DataFrame`` with canonical column names.
``normalize_row(row)``    → ``NormalizedRow`` (or ``None`` if unrecoverable).
``expand_per_cve(row)``   → ``list[ExpandedRow]`` (one per CVE, or one per BDU
                             id marked for ``manual_review`` when there is no
                             CVE at all).

The PDQL query (``lib/pdql.py``) produces exactly these columns:
    ip; hostname; fqdn; os; vulnerable_component; severity; patch;
    how_to_fix; description; vuln_id; CVSS3; CVSS2; DiscovertTime; trend; status
"""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

from vulnaware.core.normalize import (
    asset_key as compute_asset_key,
    normalize_cvss,
    normalize_severity,
    normalize_str,
)
from vulnaware.core.vuln_id import VulnIdSet, parse_vuln_id

# Canonical column names after reading the CSV (mapping from MaxPatrol headers).
_COLUMN_MAP: dict[str, str] = {
    "ip": "ip",
    "hostname": "hostname",
    "fqdn": "fqdn",
    "os": "os",
    "vulnerable_component": "vulnerable_component",
    "severity": "severity",
    "patch": "patch",
    "how_to_fix": "how_to_fix",
    "description": "description",
    "vuln_id": "vuln_id",
    "CVSS3": "cvss3_raw",
    "CVSS2": "cvss2_raw",
    "DiscovertTime": "discovered_at_raw",
    "trend": "trend_raw",
    "status": "status",
}

_EXPECTED_COLUMNS = set(_COLUMN_MAP.keys())


# ---------------------------------------------------------------------------
# Result types
# ---------------------------------------------------------------------------

@dataclass
class NormalizedRow:
    """One MaxPatrol CSV row after column-level normalization.

    Import gate results (``gate_pass``) and vuln_id parsing are included so
    callers can decide routing without re-parsing.
    """

    # Asset (raw + canonical key)
    ip: Optional[str]
    hostname: Optional[str]
    fqdn: Optional[str]
    os: Optional[str]
    asset_key: Optional[str]          # None → import gate fails

    # Vulnerability
    vulnerable_component: Optional[str]
    vuln_id_raw: str
    vuln_id_set: VulnIdSet
    severity: str
    cvss3: Optional[float]
    cvss2: Optional[float]
    patch: Optional[str]
    how_to_fix: Optional[str]
    description: Optional[str]
    trend: Optional[bool]
    status: Optional[str]
    discovered_at: Optional[datetime]

    # Import gate
    gate_pass: bool
    gate_reason: Optional[str]        # populated when gate_pass is False

    # Original row index (for error reporting)
    source_row_index: int = 0

    # Original CSV row values (all strings) — persisted to findings.raw
    raw: Optional[dict] = None


@dataclass
class ExpandedRow:
    """One findings-table row: one identifier × one asset × one component.

    The identifier is a CVE, or — when the scanner reported no CVE but did
    report a BDU id — the BDU id itself.  In that case ``is_manual_review`` is
    True and ``primary_bdu`` is set, and the row goes to the ``manual_review``
    table instead of ``findings``.  Both tables get a ``finding_state`` row.
    Exactly one of ``cve`` / ``primary_bdu`` is ever set.
    """

    # Identity fields
    asset_key: str
    cve: Optional[str]                # None only when is_manual_review=True
    vulnerable_component: Optional[str]

    # Asset
    ip: Optional[str]
    hostname: Optional[str]
    fqdn: Optional[str]
    os: Optional[str]

    # IDs (remaining non-CVE ids stay on every expanded row)
    vuln_id_set: VulnIdSet

    # Severity / scoring
    severity: str
    cvss3: Optional[float]
    cvss2: Optional[float]

    # Remediation / description
    patch: Optional[str]
    how_to_fix: Optional[str]
    description: Optional[str]

    # Scanner metadata
    trend: Optional[bool]
    status: Optional[str]
    discovered_at: Optional[datetime]
    source: str = "maxpatrol_csv"

    # Routing flag, and the identifier that goes with it.  ``primary_bdu``
    # belongs with ``cve`` above conceptually — it is the identity field for a
    # BDU-keyed row — but it lives here so it can default to None: every other
    # producer of an ExpandedRow is CVE-keyed and has no BDU to name.
    is_manual_review: bool = False
    primary_bdu: Optional[str] = None

    # Original CSV row values (all strings) — persisted to findings.raw
    raw: Optional[dict] = None


# ---------------------------------------------------------------------------
# CSV reading
# ---------------------------------------------------------------------------

def read_csv(path: Path) -> "pd.DataFrame":  # type: ignore[name-defined]
    """Read a MaxPatrol PDQL-exported CSV into a DataFrame.

    Uses ``dtype=str`` to avoid pandas converting numeric-looking values
    (CVSS scores, IPs) — all type coercion happens in :func:`normalize_row`.
    """
    import pandas as pd

    df = pd.read_csv(
        path,
        sep=";",
        quotechar='"',
        dtype=str,
        keep_default_na=False,
        # utf-8-sig transparently strips a UTF-8 BOM; Windows exports often
        # carry one, and a BOM'd first header would fail the column check.
        encoding="utf-8-sig",
    )
    # Rename columns to canonical names.
    missing = _EXPECTED_COLUMNS - set(df.columns)
    if missing:
        raise ValueError(
            f"MaxPatrol CSV missing expected columns: {sorted(missing)}"
        )
    df = df.rename(columns=_COLUMN_MAP)
    return df


# ---------------------------------------------------------------------------
# Row normalization
# ---------------------------------------------------------------------------

def normalize_row(row: "pd.Series", idx: int = 0) -> NormalizedRow:  # type: ignore
    """Normalize one MaxPatrol CSV row into a :class:`NormalizedRow`.

    Never raises; parse errors are captured in ``gate_pass=False``.
    """
    raw = row.to_dict() if hasattr(row, "to_dict") else dict(row)

    ip = normalize_str(raw.get("ip")) or None
    hostname = normalize_str(raw.get("hostname")) or None
    fqdn = normalize_str(raw.get("fqdn")) or None
    os_str = normalize_str(raw.get("os")) or None

    akey = compute_asset_key(fqdn=fqdn, hostname=hostname, ip=ip)
    vuln_id_raw = (raw.get("vuln_id") or "").strip()
    vuln_id_set = parse_vuln_id(vuln_id_raw)

    # Import gate: need vuln_id AND at least one asset identifier.
    if not vuln_id_raw:
        return _gate_fail(raw, akey, vuln_id_raw, vuln_id_set, idx, "missing vuln_id")
    if akey is None:
        return _gate_fail(raw, akey, vuln_id_raw, vuln_id_set, idx,
                          "missing ip/hostname/fqdn")

    severity = normalize_severity(raw.get("severity")) or "unknown"
    cvss3 = normalize_cvss(raw.get("cvss3_raw"))
    cvss2 = normalize_cvss(raw.get("cvss2_raw"))

    patch = normalize_str(raw.get("patch")) or None
    how_to_fix = (raw.get("how_to_fix") or "").strip() or None
    description = (raw.get("description") or "").strip() or None
    status = normalize_str(raw.get("status")) or None

    trend = _parse_bool(raw.get("trend_raw"))
    discovered_at = _parse_dt(raw.get("discovered_at_raw"))

    vuln_component = (raw.get("vulnerable_component") or "").strip() or None

    return NormalizedRow(
        ip=ip,
        hostname=hostname,
        fqdn=fqdn,
        os=os_str,
        asset_key=akey,
        vulnerable_component=vuln_component,
        vuln_id_raw=vuln_id_raw,
        vuln_id_set=vuln_id_set,
        severity=severity,
        cvss3=cvss3,
        cvss2=cvss2,
        patch=patch,
        how_to_fix=how_to_fix,
        description=description,
        trend=trend,
        status=status,
        discovered_at=discovered_at,
        gate_pass=True,
        gate_reason=None,
        source_row_index=idx,
        raw=dict(raw),
    )


# ---------------------------------------------------------------------------
# CVE expansion
# ---------------------------------------------------------------------------

def expand_per_cve(row: NormalizedRow) -> list[ExpandedRow]:
    """Expand one :class:`NormalizedRow` into a list of :class:`ExpandedRow`.

    Rules (locked in PROJECT_PLAN.md):
    - Has CVEs → one ExpandedRow per CVE → ``findings``.
    - CVE-less + has BDU ids → one ExpandedRow per BDU id, is_manual_review=True
      → ``manual_review``.  The BDU id keys the finding in the CVE's place.
    - CVE-less + no BDU id → empty list (dropped at import gate).

    Severity does not enter into it: the caller has already dropped everything
    outside ``prioritisation.eligible_severities``, so whatever reaches here is
    by definition worth prioritising.  What decides the route is whether the
    scanner gave us an identifier we can key on.

    Gate must have already passed (``row.gate_pass == True``); call
    :func:`normalize_row` first.

    Raises
    ------
    ValueError
        If *row* never passed the import gate.  A gate-failed row has no usable
        identifier or no asset, so expanding it would write findings keyed on
        nothing.  This is a caller bug, and it must stay loud: ``python -O``
        strips ``assert``, which would turn the contract violation into silent
        bad data in exactly the optimised build a container is most likely to run.
    """
    if not row.gate_pass:
        raise ValueError(
            "expand_per_cve called on a row that failed the import gate "
            f"(asset_key={row.asset_key!r})"
        )

    ids = row.vuln_id_set

    if not ids.has_cve:
        # One row per BDU id, mirroring the per-CVE expansion above: two BDU
        # ids on one scanner row are two vulnerabilities, not one with an
        # alias, and collapsing them would silently drop the second.
        return [_make_manual_review(row, bdu) for bdu in ids.bdu_ids]

    # One expanded row per CVE.
    return [_make_expanded(row, cve) for cve in ids.cve_ids]


# ---------------------------------------------------------------------------
# Deduplication helper
# ---------------------------------------------------------------------------

def dedup_expanded_rows(rows: list[ExpandedRow]) -> list[ExpandedRow]:
    """Remove duplicate expanded rows using pandas drop_duplicates.

    Dedup key: the identity fingerprint itself — (asset_key, primary
    identifier, vulnerable_component) hashed exactly as the importer hashes it,
    where the primary identifier is the CVE or, for a BDU-keyed row, the BDU id.
    The FIRST occurrence wins (MaxPatrol may emit duplicate rows).

    **Hashing here rather than comparing the three columns is the point.**
    Listing them as a pandas subset compared the raw strings, while
    ``identity_fp`` lowercases and strips through ``_norm`` — so two rows
    differing only in the case of ``vulnerable_component`` ("OpenSSL 3.0.2" vs
    "openssl 3.0.2", different detection modules) survived dedup and then
    collapsed onto ONE fingerprint at insert.  Their content hashes differ, so
    each import tick saw the other row as "changed", reset the sent flags and
    re-notified — a Telegram card, an email and a Jira comment every tick for a
    finding that never changed, plus one audit_log row per tick forever.
    Deriving the key from the same function removes the possibility of drift
    rather than restating the rule in a second place.
    """
    if not rows:
        return []

    import pandas as pd

    from vulnaware.core.identity import identity_fp

    data = [
        {
            "_idx": i,
            "identity": identity_fp(
                r.asset_key, r.cve or r.primary_bdu, r.vulnerable_component,
            ),
        }
        for i, r in enumerate(rows)
    ]
    df = pd.DataFrame(data)
    kept_idx = df.drop_duplicates(
        subset=["identity"], keep="first",
    )["_idx"].tolist()
    return [rows[i] for i in kept_idx]


# ---------------------------------------------------------------------------
# Private helpers
# ---------------------------------------------------------------------------

def _gate_fail(
    raw: dict,
    akey: Optional[str],
    vuln_id_raw: str,
    vuln_id_set: VulnIdSet,
    idx: int,
    reason: str,
) -> NormalizedRow:
    severity = normalize_severity(raw.get("severity")) or "unknown"
    return NormalizedRow(
        ip=normalize_str(raw.get("ip")) or None,
        hostname=normalize_str(raw.get("hostname")) or None,
        fqdn=normalize_str(raw.get("fqdn")) or None,
        os=normalize_str(raw.get("os")) or None,
        asset_key=akey,
        vulnerable_component=(raw.get("vulnerable_component") or "").strip() or None,
        vuln_id_raw=vuln_id_raw,
        vuln_id_set=vuln_id_set,
        severity=severity,
        cvss3=None, cvss2=None,
        patch=None, how_to_fix=None, description=None,
        trend=None, status=None, discovered_at=None,
        gate_pass=False,
        gate_reason=reason,
        source_row_index=idx,
    )


def _make_expanded(row: NormalizedRow, cve: str) -> ExpandedRow:
    return ExpandedRow(
        asset_key=row.asset_key,
        cve=cve,
        vulnerable_component=row.vulnerable_component,
        ip=row.ip,
        hostname=row.hostname,
        fqdn=row.fqdn,
        os=row.os,
        vuln_id_set=row.vuln_id_set,
        severity=row.severity,
        cvss3=row.cvss3,
        cvss2=row.cvss2,
        patch=row.patch,
        how_to_fix=row.how_to_fix,
        description=row.description,
        trend=row.trend,
        status=row.status,
        discovered_at=row.discovered_at,
        raw=row.raw,
    )


def _make_manual_review(row: NormalizedRow, bdu: str) -> ExpandedRow:
    return ExpandedRow(
        asset_key=row.asset_key,
        cve=None,
        primary_bdu=bdu,
        vulnerable_component=row.vulnerable_component,
        ip=row.ip,
        hostname=row.hostname,
        fqdn=row.fqdn,
        os=row.os,
        vuln_id_set=row.vuln_id_set,
        severity=row.severity,
        cvss3=row.cvss3,
        cvss2=row.cvss2,
        patch=row.patch,
        how_to_fix=row.how_to_fix,
        description=row.description,
        trend=row.trend,
        status=row.status,
        discovered_at=row.discovered_at,
        is_manual_review=True,
        raw=row.raw,
    )


def _parse_bool(value: Optional[str]) -> Optional[bool]:
    if value is None:
        return None
    s = str(value).strip().lower()
    if s in {"true", "yes", "1"}:
        return True
    if s in {"false", "no", "0"}:
        return False
    return None


def _parse_dt(value: Optional[str]) -> Optional[datetime]:
    if not value or not value.strip():
        return None
    s = value.strip()
    # Handle ISO-8601 Z suffix (Python 3.7+ fromisoformat doesn't accept 'Z').
    if s.endswith("Z"):
        s = s[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(s)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt
    except ValueError:
        return None
