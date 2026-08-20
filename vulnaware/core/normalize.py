"""Asset key normalization for Vulnaware.

The *asset key* is the canonical host identifier used in the identity
fingerprint.  It is ``name|ip``, where the name is the first non-empty of
``fqdn > hostname``.  Both halves are lowercased, stripped of surrounding
whitespace, and Unicode-NFKC normalized so that visually identical strings
(e.g. full-width digits in Japanese hostnames) produce the same key.

The IP is part of the key because one hostname can carry several addresses
and each is a separate asset — see ``asset_key`` below.

Rules (locked in PROJECT_PLAN.md):
- ``os`` is intentionally excluded (noisy — changes with patch cycles).
- Empty / whitespace-only strings are treated as absent.
- ``ip`` is kept verbatim after stripping (IPv4 / IPv6).
"""
from __future__ import annotations

import unicodedata
from typing import Optional


def _clean(value: Optional[str]) -> str:
    """NFKC-normalize, lowercase, and strip *value*.  Returns ``""`` if absent."""
    if value is None:
        return ""
    return unicodedata.normalize("NFKC", value).strip().lower()


def asset_key(
    fqdn: Optional[str] = None,
    hostname: Optional[str] = None,
    ip: Optional[str] = None,
) -> Optional[str]:
    """Return the canonical asset key: ``name|ip``, name being fqdn > hostname.

    One hostname can carry several IP addresses, and each is a *different
    asset*.  The IP is therefore part of the key — with a name-only key the
    same CVE on the same hostname at a second address hashed to the same
    ``identity_fp`` and was dropped as a duplicate, losing a real finding.

    ``|`` cannot occur in a DNS name or in an IPv4/IPv6 literal, so a
    composite key can never be mistaken for a bare one.

    Returns ``None`` when all three are absent/empty — the caller should apply
    the import gate (skip the finding) in that case.

    Examples::

        asset_key(fqdn="Host1.example.com", hostname="Host1", ip="10.0.0.1")
        # → "host1.example.com|10.0.0.1"

        asset_key(hostname="HOST2", ip="10.0.0.2")
        # → "host2|10.0.0.2"

        asset_key(ip="10.0.0.3")
        # → "10.0.0.3"        (no name reported — the IP is the whole key)

        asset_key(fqdn="host4.corp")
        # → "host4.corp"      (no IP reported — nothing to append)

        asset_key()
        # → None   (triggers import gate — skip)
    """
    name = _clean(fqdn) or _clean(hostname)
    addr = _clean(ip)

    if name and addr:
        return f"{name}|{addr}"
    return name or addr or None


def normalize_str(value: Optional[str]) -> str:
    """Return a NFKC-normalized, stripped string (may be empty)."""
    return _clean(value)


# Localized severity labels → canonical English levels.  MaxPatrol VM and
# FSTEC BDU exports emit Russian labels (masculine + feminine forms) depending
# on the export locale; without this mapping a CVE-less "Критический" finding
# would bypass manual review and every RU-severity finding would fail the
# scope filter (eligible_severities is expressed in English).
_SEVERITY_MAP: dict[str, str] = {
    "критический": "critical",
    "критическая": "critical",
    "высокий": "high",
    "высокая": "high",
    "средний": "medium",
    "средняя": "medium",
    "низкий": "low",
    "низкая": "low",
    "информационный": "info",
    "информационная": "info",
    "informational": "info",
}


def normalize_severity(value: Optional[str]) -> str:
    """Lowercase + strip severity label, mapping localized labels to English.

    Accepted inputs (case-insensitive): critical, high, medium, low, info and
    their Russian equivalents (критический, высокий, средний, низкий,
    информационный + feminine forms).  Unknown values are passed through
    lowercased so they can be flagged by callers rather than silently dropped
    here.
    """
    cleaned = _clean(value)
    return _SEVERITY_MAP.get(cleaned, cleaned)


def normalize_cvss(value: Optional[str]) -> Optional[float]:
    """Parse a CVSS score string to float, handling comma-as-decimal.

    MaxPatrol exports use a comma as the decimal separator (e.g. "3,3", "9,1").
    Returns ``None`` for absent or unparseable values.
    """
    if value is None:
        return None
    cleaned = str(value).strip().replace(",", ".")
    if not cleaned:
        return None
    try:
        score = float(cleaned)
    except ValueError:
        return None
    # Sanity-clamp: CVSS scores are 0.0–10.0.
    if not (0.0 <= score <= 10.0):
        return None
    return score
