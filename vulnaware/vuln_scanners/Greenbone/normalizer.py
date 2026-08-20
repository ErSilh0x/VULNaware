"""Greenbone CSV reading and row-level normalization.

Column names are pinned by a real Greenbone "CSV Results" export (see
``docs/source_greenbone.md`` and ``example_csv.csv``, both derived from a
sanitized real report) — no guesswork about the header contract:

    IP,Hostname,Port,Port Protocol,CVSS,Severity,QoD,Solution Type,NVT Name,
    Summary,Specific Result,NVT OID,CVEs,Task ID,Task Name,Timestamp,
    Result ID,Impact,Solution,Affected Software/OS,Vulnerability Insight,
    Vulnerability Detection Method,Product Detection Result,BIDs,CERTs,
    Other References

Only a minimal set is required, matching Nessus's approach, so both our
host-enriched export (``exporter.py`` appends ``Host FQDN`` / ``Host OS``)
and a hand-exported GSA CSV (no enrichment) parse.

Self-contained by design: no import from ``MaxpatrolVM``, ``custom_csv`` or
``Nessus``.
"""
from __future__ import annotations

import ipaddress
from typing import Optional

from vulnaware.core.normalize import (
    asset_key as compute_asset_key,
    normalize_cvss,
    normalize_severity,
    normalize_str,
)
from vulnaware.core.vuln_id import parse_vuln_id
from vulnaware.vuln_scanners.Greenbone.rows import (
    GATE_REASON_MISSING_HOST,
    GATE_REASON_MISSING_VULN_ID,
    GreenboneRow,
    gate_fail,
)

# The minimum a Greenbone CSV must have to be worth reading at all.
# Everything else (QoD, Solution, host-enrichment columns, the reference
# columns) is optional and defaults to None/absent when missing.
_REQUIRED_COLUMNS = {"IP", "CVEs", "Severity", "NVT Name"}


# ---------------------------------------------------------------------------
# CSV reading
# ---------------------------------------------------------------------------

def read_csv(path) -> "pd.DataFrame":  # type: ignore[name-defined]
    """Read a Greenbone-exported CSV into a DataFrame.

    ``dtype=str`` avoids pandas coercing numeric-looking values (CVSS
    scores, ports) — all type coercion happens in :func:`normalize_row`.

    A missing required column raises listing the columns actually observed,
    not just what's missing — Greenbone's CSV Results format can vary across
    gvmd versions, and a header rename should be a one-line diagnosis, not a
    silent zero-row import.
    """
    import pandas as pd

    df = pd.read_csv(
        path,
        sep=",",
        quotechar='"',
        dtype=str,
        keep_default_na=False,
        # utf-8-sig transparently strips a UTF-8 BOM.
        encoding="utf-8-sig",
    )
    missing = _REQUIRED_COLUMNS - set(df.columns)
    if missing:
        raise ValueError(
            f"Greenbone CSV missing required columns: {sorted(missing)} — "
            f"observed columns: {sorted(df.columns)}"
        )
    return df


# ---------------------------------------------------------------------------
# Host resolution
# ---------------------------------------------------------------------------

def _is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def _resolve_host(raw: dict) -> tuple:
    """Return ``(ip, fqdn, hostname)`` from ``IP`` plus the optional
    ``Host FQDN`` / ``Host OS`` enrichment columns written by ``exporter.py``.

    A real Greenbone export's ``Hostname`` column is empty for credentialed
    host checks (the majority of a real export — see module docstring), so
    ``asset_key`` would otherwise degrade to a bare IP and a host also
    scanned by another source would produce a SECOND dashboard card. The
    exporter enriches every tagged host from the GMP asset database
    (``GET`` via ``tagged_hosts()``) before writing the CSV; this falls back
    to the CSV's own ``Hostname`` column when enrichment found nothing for
    this host (no reverse DNS, or a hand-exported CSV with no enrichment at
    all), and finally degrades to IP-only.
    """
    ip = normalize_str(raw.get("IP")) or None
    name = normalize_str(raw.get("Host FQDN")) or normalize_str(raw.get("Hostname")) or None

    # A name-shaped field that is actually IP-formatted must never be
    # treated as a real fqdn/hostname — e.g. a stale PTR record putting a
    # DIFFERENT host's IP into Host FQDN. Checking name == ip below only
    # catches a name equal to THIS row's own IP; an unrelated IP string
    # (still containing dots, so it would otherwise pass the fqdn check)
    # would sail through as a bogus fqdn and produce a second, wrong asset
    # identity for one host. Same guard Nessus/normalizer.py's _is_ip()
    # already applies.
    if name and _is_ip(name):
        name = None

    fqdn = name if name and "." in name else None
    hostname = name if name and "." not in name else None

    # Guard: a resolved name equal to the ip string must not become a SECOND
    # identity for the same asset — see Nessus/normalizer.py::_resolve_host
    # for the "10.0.0.5|10.0.0.5" bug this avoids.
    if ip and hostname == ip:
        hostname = None
    if ip and fqdn == ip:
        fqdn = None

    return ip, fqdn, hostname


# ---------------------------------------------------------------------------
# Severity
# ---------------------------------------------------------------------------

def _severity_from_cvss(score: Optional[float]) -> Optional[str]:
    """CVSS-band fallback, used ONLY when the ``Severity`` cell is empty.

    Never used to override a present text value — a non-empty but
    unrecognized label (e.g. "Log") must stay excluded by the eligible-
    severities filter, not get reinterpreted into a scorable band.
    """
    if score is None:
        return None
    if score >= 9.0:
        return "critical"
    if score >= 7.0:
        return "high"
    if score >= 4.0:
        return "medium"
    if score > 0:
        return "low"
    return "info"


# ---------------------------------------------------------------------------
# Row normalization
# ---------------------------------------------------------------------------

def _component_with_port(name: Optional[str], raw: dict) -> Optional[str]:
    """Append " (protocol/port)" to the NVT name when a real port exists.

    Without this, two rows for the same NVT+CVE+host on different ports hash
    to the IDENTICAL identity fingerprint and dedup_rows silently discards
    the second, losing a real finding on a real listener. Most rows in a
    real Greenbone export are host-level credentialed package checks with no
    port at all (41 of 42 in a real sample) — those get no suffix, since
    there is nothing to disambiguate.
    """
    if not name:
        return name
    port = (raw.get("Port") or "").strip()
    if not port or port == "0":
        return name
    protocol = (raw.get("Port Protocol") or "").strip() or "tcp"
    return f"{name} ({protocol}/{port})"


def normalize_row(raw: dict, idx: int = 0) -> GreenboneRow:
    """Normalize one Greenbone CSV row into a :class:`GreenboneRow`.

    Never raises; parse errors are captured in ``gate_pass=False``. Host,
    severity and component are resolved *before* the gate check, so a
    gate-failed row still carries a usable severity/component for logging.
    """
    ip, fqdn, hostname = _resolve_host(raw)
    os_str = normalize_str(raw.get("Host OS")) or None
    component = _component_with_port((raw.get("NVT Name") or "").strip() or None, raw)

    raw_severity = (raw.get("Severity") or "").strip()
    if raw_severity:
        severity = normalize_severity(raw_severity)
    else:
        band = _severity_from_cvss(normalize_cvss(raw.get("CVSS")))
        severity = band or "unknown"

    akey = compute_asset_key(fqdn=fqdn, hostname=hostname, ip=ip)
    vuln_id_raw = (raw.get("CVEs") or "").strip()
    vuln_id_set = parse_vuln_id(vuln_id_raw)

    # Import gate: need vuln_id AND at least one asset identifier. Host
    # checked FIRST — a row missing both must classify as "missing host",
    # not "missing vuln_id" — importer.py folds "missing vuln_id" into the
    # aggregated CVE-less count, but a row with no host identifier at all is
    # a genuine, rare gate failure that belongs in the per-row skipped_gate
    # audit regardless of what else is also missing. Same rule as Nessus.
    if akey is None:
        return gate_fail(
            ip=ip, hostname=hostname, fqdn=fqdn, os=os_str, asset_key=akey,
            vulnerable_component=component, severity=severity,
            vuln_id_raw=vuln_id_raw, vuln_id_set=vuln_id_set,
            idx=idx, reason=GATE_REASON_MISSING_HOST,
        )
    if not vuln_id_raw:
        return gate_fail(
            ip=ip, hostname=hostname, fqdn=fqdn, os=os_str, asset_key=akey,
            vulnerable_component=component, severity=severity,
            vuln_id_raw=vuln_id_raw, vuln_id_set=vuln_id_set,
            idx=idx, reason=GATE_REASON_MISSING_VULN_ID,
        )

    cvss3 = normalize_cvss(raw.get("CVSS"))
    cvss2 = None
    how_to_fix = (raw.get("Solution") or "").strip() or None
    description = (raw.get("Summary") or "").strip() or None

    return GreenboneRow(
        ip=ip, hostname=hostname, fqdn=fqdn, os=os_str, asset_key=akey,
        vulnerable_component=component,
        vuln_id_raw=vuln_id_raw, vuln_id_set=vuln_id_set,
        severity=severity, cvss3=cvss3, cvss2=cvss2,
        how_to_fix=how_to_fix, description=description,
        gate_pass=True, gate_reason=None, source_row_index=idx,
        raw=dict(raw),
    )
