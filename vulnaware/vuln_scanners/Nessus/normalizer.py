"""Nessus CSV reading and row-level normalization.

Column names are pinned by ``GET /scans/{id}/export/formats`` (see
``api.py``/``exporter.py``) — no guesswork about the CSV header contract.
Unlike MaxPatrol's strict all-or-fail column check, only a minimal set is
required here, so both our host-enriched export (``exporter.py`` appends
``Host IP`` / ``Host FQDN`` / ``Host OS``) and a hand-copied Nessus UI export
(default columns only, no enrichment) parse.

Self-contained by design: no import from ``MaxpatrolVM`` or ``custom_csv``.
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
from vulnaware.vuln_scanners.Nessus.rows import (
    GATE_REASON_MISSING_HOST,
    GATE_REASON_MISSING_VULN_ID,
    NessusRow,
    gate_fail,
)

# The minimum a Nessus CSV must have to be worth reading at all. Everything
# else (CVSS columns, Solution, Description/Synopsis, the host-enrichment
# columns) is optional and defaults to None/absent when missing.
_REQUIRED_COLUMNS = {"Host", "CVE", "Risk", "Name"}


# ---------------------------------------------------------------------------
# CSV reading
# ---------------------------------------------------------------------------

def read_csv(path) -> "pd.DataFrame":  # type: ignore[name-defined]
    """Read a Nessus-exported CSV into a DataFrame.

    ``dtype=str`` avoids pandas coercing numeric-looking values (CVSS
    scores, IPs) — all type coercion happens in :func:`normalize_row`.
    """
    import pandas as pd

    df = pd.read_csv(
        path,
        sep=",",
        quotechar='"',
        dtype=str,
        keep_default_na=False,
        # utf-8-sig transparently strips a UTF-8 BOM; Windows exports often
        # carry one.
        encoding="utf-8-sig",
    )
    missing = _REQUIRED_COLUMNS - set(df.columns)
    if missing:
        raise ValueError(f"Nessus CSV missing required columns: {sorted(missing)}")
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
    """Return ``(ip, fqdn, hostname)`` from ``Host`` plus the optional
    ``Host IP`` / ``Host FQDN`` enrichment columns written by ``exporter.py``.

    The Nessus CSV's single ``Host`` column cannot on its own build the
    ``name|ip`` asset key ``asset_key()`` needs, so the exporter enriches it
    from ``GET /scans/{id}/hosts/{host_id}``. But that enrichment can itself
    lack an FQDN (an internal host with no reverse DNS, or a hand-copied UI
    export with no enrichment at all) — this must degrade gracefully rather
    than raise, so a bare-IP asset still gets a usable asset_key.
    """
    host_raw = normalize_str(raw.get("Host")) or None
    ip = normalize_str(raw.get("Host IP")) or None
    name = normalize_str(raw.get("Host FQDN")) or None

    # Fall back to classifying the bare Host column when the enrichment
    # columns are absent (hand-copied export) or came back empty for this
    # particular host (e.g. no reverse DNS).
    if not ip and host_raw and _is_ip(host_raw):
        ip = host_raw
    if not name and host_raw and not _is_ip(host_raw):
        name = host_raw

    fqdn = name if name and "." in name else None
    hostname = name if name and "." not in name else None

    # Guard: a resolved name equal to the ip string must not become a SECOND
    # identity for the same asset. Without this,
    # asset_key(hostname="10.0.0.5", ip="10.0.0.5") produces
    # "10.0.0.5|10.0.0.5" instead of the correct "10.0.0.5" — a silent
    # duplicate asset for a host with no name at all.
    if ip and hostname == ip:
        hostname = None
    if ip and fqdn == ip:
        fqdn = None

    return ip, fqdn, hostname


# ---------------------------------------------------------------------------
# Row normalization
# ---------------------------------------------------------------------------

def _component_with_port(name: Optional[str], raw: dict) -> Optional[str]:
    """Append " (protocol/port)" to the plugin name when a real port exists.

    Without this, two rows for the same plugin+CVE+host on different ports
    (routine for TLS/service plugins — e.g. tcp/443 and tcp/8443) hash to the
    *identical* identity fingerprint (asset_key + cve + vulnerable_component)
    and dedup_rows silently discards the second, losing a real finding on a
    real listener. Port "0" (or absent) means a host-level check with no
    specific port — e.g. the "Nessus Scan Information" plugin — and gets no
    suffix, since there is nothing to disambiguate.
    """
    if not name:
        return name
    port = (raw.get("Port") or "").strip()
    if not port or port == "0":
        return name
    protocol = (raw.get("Protocol") or "").strip() or "tcp"
    return f"{name} ({protocol}/{port})"


def normalize_row(raw: dict, idx: int = 0) -> NessusRow:
    """Normalize one Nessus CSV row into a :class:`NessusRow`.

    Never raises; parse errors are captured in ``gate_pass=False``. Host,
    severity and component are resolved *before* the gate check (they are
    cheap and gate-independent), so a gate-failed row still carries a usable
    severity/component for logging and audit rather than leaving them blank.
    """
    ip, fqdn, hostname = _resolve_host(raw)
    os_str = normalize_str(raw.get("Host OS")) or None
    component = _component_with_port((raw.get("Name") or "").strip() or None, raw)
    # "Risk" carries the textual severity (Critical/High/Medium/Low/None);
    # "Risk Factor" is requested as a fallback in case a given export omits
    # "Risk" (it never does for a scan export, but a hand-edited CSV might).
    severity = normalize_severity(raw.get("Risk") or raw.get("Risk Factor")) or "unknown"

    akey = compute_asset_key(fqdn=fqdn, hostname=hostname, ip=ip)
    vuln_id_raw = (raw.get("CVE") or "").strip()
    vuln_id_set = parse_vuln_id(vuln_id_raw)

    # Import gate: need vuln_id AND at least one asset identifier. Host
    # checked FIRST: a row missing both must classify as "missing host", not
    # "missing vuln_id" — importer.py folds "missing vuln_id" into the
    # aggregated CVE-less count, but a row with no host identifier at all is
    # a genuine, rare gate failure that belongs in the per-row skipped_gate
    # audit regardless of what else is also missing.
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

    cvss3 = normalize_cvss(raw.get("CVSS v3.0 Base Score"))
    cvss2 = normalize_cvss(raw.get("CVSS v2.0 Base Score"))
    how_to_fix = (raw.get("Solution") or "").strip() or None
    description = (raw.get("Description") or raw.get("Synopsis") or "").strip() or None

    return NessusRow(
        ip=ip, hostname=hostname, fqdn=fqdn, os=os_str, asset_key=akey,
        vulnerable_component=component,
        vuln_id_raw=vuln_id_raw, vuln_id_set=vuln_id_set,
        severity=severity, cvss3=cvss3, cvss2=cvss2,
        how_to_fix=how_to_fix, description=description,
        gate_pass=True, gate_reason=None, source_row_index=idx,
        raw=dict(raw),
    )
