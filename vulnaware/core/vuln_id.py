"""Vulnerability ID parser for Vulnaware.

MaxPatrol VM exports a ``vuln_id`` field that is a **newline-joined list** of
mixed identifier types for a single vulnerability.  A real example from the
sample CSV::

    BDU:2025-06251
    CVE-2025-43859
    CWE-444
    GHSA-vqfr-h8mv-ghfj
    PT-2025-17850
    PYSEC-2026-348

This module parses that raw string into typed buckets so each can be stored in
the correct column (``cve``, ``bdu_ids[]``, ``cwe_ids[]``, …) and the import
gate can check for a CVE presence.

Supported ID prefixes (case-insensitive matching, canonical output uppercased):

    CVE-YYYY-NNNNN+       → cve_ids     (we accept one "primary" CVE)
    BDU:YYYY-NNNNN+       → bdu_ids
    CWE-NNN+              → cwe_ids
    GHSA-XXXX-XXXX-XXXX   → ghsa_ids
    PT-YYYY-NNNNN+        → pt_ids      (Positive Technologies internal)
    PYSEC-YYYY-NNN+       → pysec_ids
    ASE-*                 → vendor_ids  (vendor-specific, e.g. Astra Linux SE)
    VENDOR-*              → vendor_ids
    anything else         → other_ids

Usage::

    from vulnaware.core.vuln_id import parse_vuln_id

    result = parse_vuln_id("CVE-2025-43859\\nBDU:2025-06251\\nCWE-444")
    result.cve_ids      # ["CVE-2025-43859"]
    result.bdu_ids      # ["BDU:2025-06251"]
    result.cwe_ids      # ["CWE-444"]
    result.has_cve      # True
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field

# ---------------------------------------------------------------------------
# Regex patterns
# ---------------------------------------------------------------------------

_RE_CVE    = re.compile(r"^CVE-\d{4}-\d+$", re.IGNORECASE)
_RE_BDU    = re.compile(r"^BDU:\d{4}-\d+$", re.IGNORECASE)
_RE_CWE    = re.compile(r"^CWE-\d+$", re.IGNORECASE)
_RE_GHSA   = re.compile(r"^GHSA-[0-9A-Za-z]{4}-[0-9A-Za-z]{4}-[0-9A-Za-z]{4}$", re.IGNORECASE)
_RE_PT     = re.compile(r"^PT-\d{4}-\d+$", re.IGNORECASE)
_RE_PYSEC  = re.compile(r"^PYSEC-\d{4}-\d+$", re.IGNORECASE)
_RE_VENDOR = re.compile(r"^(ASE|VENDOR)-", re.IGNORECASE)


# ---------------------------------------------------------------------------
# Result dataclass
# ---------------------------------------------------------------------------

@dataclass
class VulnIdSet:
    """Typed buckets for a parsed ``vuln_id`` field."""

    cve_ids:    list[str] = field(default_factory=list)
    bdu_ids:    list[str] = field(default_factory=list)
    cwe_ids:    list[str] = field(default_factory=list)
    ghsa_ids:   list[str] = field(default_factory=list)
    pt_ids:     list[str] = field(default_factory=list)
    pysec_ids:  list[str] = field(default_factory=list)
    vendor_ids: list[str] = field(default_factory=list)
    other_ids:  list[str] = field(default_factory=list)

    @property
    def has_cve(self) -> bool:
        """True when at least one CVE ID was extracted."""
        return bool(self.cve_ids)

    @property
    def primary_cve(self) -> str | None:
        """The first CVE ID, or ``None`` when no CVE is present."""
        return self.cve_ids[0] if self.cve_ids else None

    def all_ids(self) -> list[str]:
        """All IDs across every bucket, in parse order."""
        return (
            self.cve_ids + self.bdu_ids + self.cwe_ids + self.ghsa_ids
            + self.pt_ids + self.pysec_ids + self.vendor_ids + self.other_ids
        )


# ---------------------------------------------------------------------------
# Parser
# ---------------------------------------------------------------------------

def parse_vuln_id(raw: str | None) -> VulnIdSet:
    """Parse a raw MaxPatrol ``vuln_id`` string into a :class:`VulnIdSet`.

    The raw value may be:
    - ``None`` / empty string → empty :class:`VulnIdSet` (``has_cve = False``).
    - A single ID: ``"CVE-2025-43859"``.
    - Newline-joined IDs (MaxPatrol multi-id format): ``"CVE-2025-43859\\nCWE-444"``.
    - Whitespace / mixed delimiters are tolerated.
    """
    result = VulnIdSet()
    if not raw:
        return result

    # Split on any whitespace (space/tab/newline) or ;/, — no supported ID
    # type contains internal whitespace, so this is always safe.
    tokens = [t.strip() for t in re.split(r"[\s;,]", raw) if t.strip()]

    # Dedup across all buckets: a vuln_id repeating an id (MaxPatrol does emit
    # these) would otherwise store it twice in the array column, and the
    # dashboard's unnest(bdu_ids) search would return duplicate matches.
    seen: set[str] = set()

    for token in tokens:
        upper = token.upper()
        if upper in seen:
            continue
        seen.add(upper)
        if _RE_CVE.match(token):
            result.cve_ids.append(upper)
        elif _RE_BDU.match(token):
            result.bdu_ids.append(upper)
        elif _RE_CWE.match(token):
            result.cwe_ids.append(upper)
        elif _RE_GHSA.match(token):
            result.ghsa_ids.append(upper)
        elif _RE_PT.match(token):
            result.pt_ids.append(upper)
        elif _RE_PYSEC.match(token):
            result.pysec_ids.append(upper)
        elif _RE_VENDOR.match(token):
            result.vendor_ids.append(token)  # preserve original case for vendor ids
        else:
            result.other_ids.append(token)

    return result
