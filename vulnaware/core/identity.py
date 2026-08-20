"""Identity and content hashing for Vulnaware findings.

Two SHA-256 hashes implement the dual-hash model locked in PROJECT_PLAN.md:

**Identity fingerprint** — ``identity_fp``
    Identifies *which* finding this is (asset + CVE + component).  Stable
    across re-imports; used as the dedup key and the ``finding_state`` PK.

    Input fields (os is intentionally excluded — too noisy):
        asset_key + cve + vulnerable_component

    ``asset_key`` is ``name|ip`` (see :func:`vulnaware.core.normalize.asset_key`),
    so one hostname at two IP addresses yields two distinct fingerprints —
    they are different assets and their findings are imported separately.

**Content hash** — ``content_hash``
    Detects whether mutable fields have changed since last import (CVSS
    escalation, severity change, new remediation text, trend flip).  When
    the content hash changes the finding record is updated and the state
    machine may trigger a re-notification.

    Input fields:
        cvss3 + cvss2 + severity + patch + how_to_fix + trend

All inputs are normalized (lowercased, stripped, None→"") before hashing so
trivial whitespace differences do not create spurious new identities.

Usage::

    from vulnaware.core.identity import identity_fp, content_hash

    fp = identity_fp(
        asset_key="host1.example.com|10.0.0.1",
        cve="CVE-2025-43859",
        vulnerable_component="Python 3.14.5 ...",
    )
    ch = content_hash(cvss3=9.1, severity="high", trend=True)
"""
from __future__ import annotations

import hashlib
from typing import Optional


# ---------------------------------------------------------------------------
# Internal helpers
# ---------------------------------------------------------------------------

def _norm(value: Optional[str | float | bool | int]) -> str:
    """Return a canonical string form for hashing.

    - None / empty → ""
    - float → rounded to 1 decimal place to absorb insignificant precision
      differences
    - bool → "true" / "false" (must come before int check; bool is int subclass)
    - int → str
    - str → stripped, lowercased
    """
    if value is None:
        return ""
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, float):
        return f"{value:.1f}"
    if isinstance(value, int):
        return str(value)
    return str(value).strip().lower()


def _sha256(*parts: str) -> str:
    """Return the lowercase hex SHA-256 of the UTF-8 encoded null-delimited parts."""
    # Null delimiter: prevents "ab"+"c" from colliding with "a"+"bc".
    payload = "\x00".join(parts)
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

def identity_fp(
    asset_key: Optional[str],
    cve: Optional[str],
    vulnerable_component: Optional[str],
) -> str:
    """Return the identity fingerprint (SHA-256 hex string) for a finding.

    Stable across re-imports as long as the three inputs are unchanged.
    ``asset_key`` is typically the output of
    :func:`vulnaware.core.normalize.asset_key`, which embeds the IP — the
    same hostname on a different address is a different asset, not a
    duplicate of this one.

    Note: ``os`` is deliberately excluded per the locked design rule —
    it changes with patch cycles and would break dedup.
    """
    return _sha256(
        _norm(asset_key),
        _norm(cve),
        _norm(vulnerable_component),
    )


def content_hash(
    cvss3: Optional[float] = None,
    cvss2: Optional[float] = None,
    severity: Optional[str] = None,
    patch: Optional[str] = None,
    how_to_fix: Optional[str] = None,
    trend: Optional[bool] = None,
) -> str:
    """Return the content hash (SHA-256 hex string) for mutable finding fields.

    When this value changes between imports, the finding record is updated
    and the state machine may schedule a re-notification.
    """
    return _sha256(
        _norm(cvss3),
        _norm(cvss2),
        _norm(severity),
        _norm(patch),
        _norm(how_to_fix),
        _norm(trend),
    )
