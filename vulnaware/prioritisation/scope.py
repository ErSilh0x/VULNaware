"""Scope and action gates for Vulnaware prioritisation.

Two separate questions, deliberately kept apart:

**Scope** — is this finding worth scoring and showing?
  1. Severity must be in ``prioritisation.eligible_severities``.
  2. A CVSS score must exist from some source.

Severity is the floor, not CVSS.  The scanner's severity is the authoritative
judgement: it may have been levelled up in the scanner environment for reasons
Vulnaware cannot see, so it legitimately diverges from the CVSS base score.  A
numeric CVSS floor would second-guess that judgement and silently drop findings
the operator already decided were important, which is why there is no longer
one.  CVSS is kept purely as the *ranking* input — :func:`score_finding` scores
from it, so a finding with no score from any source cannot be ranked at all and
stays out of scope.

**Action** — is this finding worth interrupting a human for?
  Scope, plus at least one exploitation signal (see :func:`has_signal`).

A high-severity finding that no feed associates with exploitation is real, is
stored, is scored, and is listed in the dashboard — but it is never notified or
ticketed.  Acting on everything severe is how the SOC channel becomes noise;
the signal tags are what make the queue actionable.

Asset criticality is deliberately not a gate here: which hosts are worth
watching is decided at the scanner source, so everything that reaches
Vulnaware is already in scope by construction.

All functions are pure (no DB access) and depend only on the finding's
fields and config values.

Config keys used:
  prioritisation.eligible_severities   — list of severity strings, e.g. ["critical", "high"]
"""
from __future__ import annotations

from typing import FrozenSet, Optional


# Default value (used when settings are absent)
_DEFAULT_ELIGIBLE_SEVERITIES: frozenset[str] = frozenset({"critical", "high"})


# The action gate as a SQL fragment, for the queries that select what to send.
# Defined once here so the notification dispatcher and both Jira loaders cannot
# drift apart — a host ticket whose body was built with a different predicate
# than the one that chose the host would list findings nobody was notified
# about.  Assumes the ``fp`` alias for finding_priority, which all three use.
SIGNAL_SQL = (
    "(fp.is_kev OR fp.is_trending OR fp.has_exploit OR fp.known_ransomware)"
)


def load_scope_config(settings) -> frozenset:
    """Extract the eligible severities from settings."""
    if settings is None:
        return _DEFAULT_ELIGIBLE_SEVERITIES

    sev_list = settings.get("prioritisation.eligible_severities",
                             list(_DEFAULT_ELIGIBLE_SEVERITIES))
    if isinstance(sev_list, (list, tuple)):
        return frozenset(s.strip().lower() for s in sev_list if s)
    return _DEFAULT_ELIGIBLE_SEVERITIES


def is_scope_eligible(
    severity: Optional[str],
    cvss_score: Optional[float],
    eligible_severities: FrozenSet[str],
) -> tuple[bool, Optional[str]]:
    """Return ``(eligible, reason_if_not)`` for a single finding.

    ``reason_if_not`` is a short human-readable string explaining why the
    finding was excluded; it is written to the explainability trace.
    Returns ``(True, None)`` when both criteria pass.

    Passing this gate means the finding is scored and shown — not that anyone
    is told about it.  That is :func:`has_signal`'s decision.
    """
    sev = (severity or "").strip().lower()
    if sev not in eligible_severities:
        return False, f"severity={sev!r} not in eligible_severities={sorted(eligible_severities)}"

    if cvss_score is None:
        return False, "no CVSS score available from any source"

    return True, None


def has_signal(
    *,
    is_kev: bool,
    is_trending: bool,
    has_exploit: bool,
    known_ransomware: bool,
) -> bool:
    """True when a finding carries at least one exploitation signal.

    The four flags as stored on ``finding_priority``:
      is_kev           — listed by CISA KEV and/or VulnCheck KEV
      is_trending      — Positive Technologies trend flag (MaxPatrol VM export)
      has_exploit      — a public exploit exists (VulnCheck XDB)
      known_ransomware — the CVE is used in ransomware campaigns

    The last two are currently only ever set on CVEs that are already KEV (the
    engine reads them off the KEV entry), so today they add nothing the first
    flag does not already cover.  They are named anyway so the gate stays
    correct if an exploit source that is not a KEV catalogue is ever added.

    Feed staleness is handled upstream: the engine zeroes flags from a stale
    feed under the HOLD rule, so stale intel can never make a finding
    actionable.  The SQL equivalent of this function is :data:`SIGNAL_SQL`.
    """
    return bool(is_kev or is_trending or has_exploit or known_ransomware)
