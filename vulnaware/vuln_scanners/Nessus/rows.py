"""Row types and row algebra for the Nessus importer.

Deliberately narrower than the MaxPatrol/custom_csv equivalent: Nessus rows
are always CVE-keyed. CVE-less rows are dropped outright — the locked rule in
``CLAUDE.md`` / ``PROJECT_PLAN.md`` is that only MaxPatrol VM's BDU-keyed rows
go to ``manual_review``; a Nessus plugin id is not a Positive
Technologies-resolved identifier and nothing downstream could tell it apart
from one. So there is no ``is_manual_review`` / ``primary_bdu`` here, and no
``manual_review`` bucket at all — see ``importer.py``.

This module is self-contained by design (see the package docstring): it does
not import anything from ``MaxpatrolVM`` or ``custom_csv``.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Optional

from vulnaware.core.vuln_id import VulnIdSet

# Import-gate failure reasons, as named constants rather than bare string
# literals repeated across this module, normalizer.py and importer.py.
# importer.py branches on GATE_REASON_MISSING_VULN_ID specifically (to fold
# a CVE-less row into the aggregated skipped_cve_less count rather than a
# per-row skipped_gate audit) — a future rewording of either literal that
# only touched one call site would silently misclassify every CVE-less row
# as a per-row audit again, which is exactly the audit_log growth this
# design exists to prevent. Sharing the constant removes that possibility.
GATE_REASON_MISSING_VULN_ID = "missing vuln_id"
GATE_REASON_MISSING_HOST = "missing ip/hostname/fqdn"


@dataclass
class NessusRow:
    """One Nessus CSV row after column-level normalization.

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
    vulnerable_component: Optional[str]   # Nessus plugin name ("Name" column)
    vuln_id_raw: str                      # raw "CVE" column value
    vuln_id_set: VulnIdSet
    severity: str
    cvss3: Optional[float]
    cvss2: Optional[float]
    how_to_fix: Optional[str]             # "Solution" column
    description: Optional[str]            # "Description" (fallback "Synopsis")

    # Import gate
    gate_pass: bool
    gate_reason: Optional[str]        # populated when gate_pass is False

    # Original row index (for error reporting)
    source_row_index: int = 0

    # Original CSV row values (all strings) — persisted to findings.raw
    raw: Optional[dict] = None


@dataclass
class ExpandedRow:
    """One ``findings``-table row: one CVE × one asset × one component.

    Always CVE-keyed — see the module docstring for why there is no
    BDU/manual_review routing here.
    """

    # Identity fields
    asset_key: str
    cve: str
    vulnerable_component: Optional[str]

    # Asset
    ip: Optional[str]
    hostname: Optional[str]
    fqdn: Optional[str]
    os: Optional[str]

    # IDs (any non-CVE ids parsed from the CVE cell stay on the row)
    vuln_id_set: VulnIdSet

    # Severity / scoring
    severity: str
    cvss3: Optional[float]
    cvss2: Optional[float]

    # Remediation / description
    how_to_fix: Optional[str]
    description: Optional[str]

    source: str = "nessus_csv"

    # Original CSV row values (all strings) — persisted to findings.raw
    raw: Optional[dict] = None


# ---------------------------------------------------------------------------
# CVE expansion
# ---------------------------------------------------------------------------

def expand_per_cve(row: NessusRow) -> list[ExpandedRow]:
    """Expand one :class:`NessusRow` into a list of :class:`ExpandedRow`.

    CVE-less rows are dropped (empty list) — the caller counts and audits
    that in aggregate as ``skipped_cve_less`` (see ``importer.py``), the same
    way the severity filter is aggregated, because Nessus reports far more
    CVE-less findings than MaxPatrol and ``audit_log`` is append-only with no
    purge.

    Gate must have already passed (``row.gate_pass == True``).

    Raises
    ------
    ValueError
        If *row* never passed the import gate — a caller bug that must stay
        loud (``python -O`` strips ``assert``, so this is a real exception,
        not an assertion).
    """
    if not row.gate_pass:
        raise ValueError(
            "expand_per_cve called on a row that failed the import gate "
            f"(asset_key={row.asset_key!r})"
        )

    return [_make_expanded(row, cve) for cve in row.vuln_id_set.cve_ids]


# ---------------------------------------------------------------------------
# Deduplication helper
# ---------------------------------------------------------------------------

def dedup_rows(rows: list[ExpandedRow]) -> list[ExpandedRow]:
    """Remove duplicate expanded rows using pandas drop_duplicates.

    Dedup key: the identity fingerprint itself — (asset_key, cve,
    vulnerable_component) hashed exactly as the importer hashes it. The FIRST
    occurrence wins (a host can appear more than once across scan exports in
    the same folder, or a plugin can list a CVE more than once).

    Hashing here rather than comparing the three raw columns is the point —
    see ``MaxpatrolVM/normalizer.py::dedup_expanded_rows`` for the case-only
    divergence bug this avoids; deriving the key from the same function
    Nessus's own ``_enrich`` uses (``importer.py``) removes the possibility of
    drift rather than restating the rule in a second place.
    """
    if not rows:
        return []

    import pandas as pd

    from vulnaware.core.identity import identity_fp

    data = [
        {
            "_idx": i,
            "identity": identity_fp(r.asset_key, r.cve, r.vulnerable_component),
        }
        for i, r in enumerate(rows)
    ]
    df = pd.DataFrame(data)
    kept_idx = df.drop_duplicates(
        subset=["identity"], keep="first",
    )["_idx"].tolist()
    return [rows[i] for i in kept_idx]


# ---------------------------------------------------------------------------
# Gate-failed row builder
# ---------------------------------------------------------------------------

def gate_fail(
    *,
    ip: Optional[str],
    hostname: Optional[str],
    fqdn: Optional[str],
    os: Optional[str],
    asset_key: Optional[str],
    vulnerable_component: Optional[str],
    severity: str,
    vuln_id_raw: str,
    vuln_id_set: VulnIdSet,
    idx: int,
    reason: str,
) -> NessusRow:
    """Build a gate-failed :class:`NessusRow` (helper for ``normalizer.py``).

    Takes the already-resolved asset/severity/component fields rather than
    re-deriving them from ``raw`` — unlike MaxPatrol's CSV, Nessus columns
    are not renamed to canonical names before this point (``read_csv`` keeps
    the Nessus header names as-is), so re-parsing here under generic keys
    like ``"severity"``/``"ip"`` would silently read nothing.
    """
    return NessusRow(
        ip=ip, hostname=hostname, fqdn=fqdn, os=os, asset_key=asset_key,
        vulnerable_component=vulnerable_component,
        vuln_id_raw=vuln_id_raw,
        vuln_id_set=vuln_id_set,
        severity=severity,
        cvss3=None, cvss2=None,
        how_to_fix=None, description=None,
        gate_pass=False,
        gate_reason=reason,
        source_row_index=idx,
    )


def _make_expanded(row: NessusRow, cve: str) -> ExpandedRow:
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
        how_to_fix=row.how_to_fix,
        description=row.description,
        raw=row.raw,
    )
