"""Row types and row algebra for the Greenbone importer.

Deliberately narrower than the MaxPatrol/custom_csv equivalent, matching
Nessus: Greenbone rows are always CVE-keyed. CVE-less rows are dropped
outright — the locked rule in ``CLAUDE.md`` is that only MaxPatrol VM's
BDU-keyed rows go to ``manual_review``; a Greenbone NVT OID is not a
Positive Technologies-resolved identifier and nothing downstream could tell
it apart from one. So there is no ``is_manual_review`` / ``primary_bdu``
here, and no ``manual_review`` bucket at all — see ``importer.py``.

This module is self-contained by design (see the package docstring): it does
not import anything from ``MaxpatrolVM``, ``custom_csv`` or ``Nessus``.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Optional

from vulnaware.core.vuln_id import VulnIdSet

# Import-gate failure reasons, as named constants — see Nessus/rows.py for
# why these are shared constants rather than repeated string literals:
# importer.py branches on GATE_REASON_MISSING_VULN_ID specifically (folding
# a CVE-less row into the aggregated skipped_cve_less count rather than a
# per-row skipped_gate audit).
GATE_REASON_MISSING_VULN_ID = "missing vuln_id"
GATE_REASON_MISSING_HOST = "missing ip/hostname/fqdn"


@dataclass
class GreenboneRow:
    """One Greenbone CSV row after column-level normalization.

    One row corresponds to one NVT result, which may reference SEVERAL CVEs
    (the "CVEs" column is comma-separated) — see ``normalizer.py`` for the
    per-row parse and ``expand_per_cve`` below for the fan-out.
    """

    # Asset (raw + canonical key)
    ip: Optional[str]
    hostname: Optional[str]
    fqdn: Optional[str]
    os: Optional[str]
    asset_key: Optional[str]          # None → import gate fails

    # Vulnerability
    vulnerable_component: Optional[str]   # "NVT Name" (+ port suffix)
    vuln_id_raw: str                      # raw "CVEs" column value
    vuln_id_set: VulnIdSet
    severity: str
    cvss3: Optional[float]
    cvss2: Optional[float]
    how_to_fix: Optional[str]             # "Solution" column
    description: Optional[str]            # "Summary" column (may be replaced
                                           # by an NVD description at import)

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

    # IDs (any non-CVE ids parsed from the CVEs cell stay on the row)
    vuln_id_set: VulnIdSet

    # Severity / scoring
    severity: str
    cvss3: Optional[float]
    cvss2: Optional[float]

    # Remediation / description
    how_to_fix: Optional[str]
    description: Optional[str]

    source: str = "greenbone_csv"

    # Original CSV row values (all strings) — persisted to findings.raw
    raw: Optional[dict] = None


# ---------------------------------------------------------------------------
# CVE expansion
# ---------------------------------------------------------------------------

def expand_per_cve(row: GreenboneRow) -> list[ExpandedRow]:
    """Expand one :class:`GreenboneRow` into a list of :class:`ExpandedRow`.

    This is the core of the Greenbone source: a single NVT result routinely
    references several CVEs in one comma-separated "CVEs" cell (26 of 42
    rows in a real sample export), and each becomes its own finding sharing
    the same ``vulnerable_component`` (the NVT name) — one finding per CVE,
    not one per affected package, since package/version detail in
    "Specific Result" cannot be attributed to any single CVE in a multi-CVE
    advisory.

    CVE-less rows are dropped (empty list) — the caller counts and audits
    that in aggregate as ``skipped_cve_less`` (see ``importer.py``), same
    reasoning as Nessus.

    Gate must have already passed (``row.gate_pass == True``).

    Raises
    ------
    ValueError
        If *row* never passed the import gate — a caller bug that must stay
        loud (``python -O`` strips ``assert``, so this is a real exception).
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
    occurrence wins (the same host/task pair can appear more than once
    across per-task CSVs in the same drop folder).

    Hashing here rather than comparing the three raw columns directly is
    deliberate — see ``Nessus/rows.py::dedup_rows`` for the case-only
    divergence bug this avoids; deriving the key from the same function
    Greenbone's own ``_enrich`` uses (``importer.py``) removes the
    possibility of drift rather than restating the rule in a second place.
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
) -> GreenboneRow:
    """Build a gate-failed :class:`GreenboneRow` (helper for ``normalizer.py``).

    Takes the already-resolved asset/severity/component fields rather than
    re-deriving them from ``raw`` — Greenbone columns are not renamed to
    canonical names before this point.
    """
    return GreenboneRow(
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


def _make_expanded(row: GreenboneRow, cve: str) -> ExpandedRow:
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
