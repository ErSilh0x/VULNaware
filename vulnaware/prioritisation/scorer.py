"""Deterministic priority scorer for Vulnaware.

All functions are pure (no DB, no side effects) and therefore fully unit-testable
without a running database.

CVSS selection (score-first rule)
----------------------------------
The highest CVSS score across all available sources is chosen, regardless of
version.  When two sources produce the same numeric score, v3.x is preferred
over v2.0.  The chosen score, version, and source are recorded in the trace
so the prioritisation decision is fully auditable.

Priority score formula
----------------------
priority_score = chosen_cvss + applicable_bonuses

Bonuses (only applied when the relevant feed is NOT stale):
  +kev_bonus       — CVE is in CISA KEV or VulnCheck KEV (default +3.0)
  +trending_bonus  — Positive Technologies trending flag from the MaxPatrol VM
                     CSV export (findings.trend); other scanners give no
                     signal, so the bonus is simply skipped (default +2.0)
  +ransomware_bonus— CVE associated with ransomware campaigns (default +1.0)
  +exploit_bonus   — Public exploit exists (VulnCheck XDB) (default +1.0)

FSTEC BDU presence is deliberately NOT scored: a BDU record is an alternate
vulnerability *identifier* (like a CVE), not an exploitation signal, so it must
not influence priority.  The ids themselves are merged into
``findings.bdu_ids`` and displayed under the CVE; there is no BDU flag.

Weights are read from ``prioritisation.score_weights.*`` in config.yaml.
No AI is involved in this path.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Optional


# ---------------------------------------------------------------------------
# Score weights
# ---------------------------------------------------------------------------

@dataclass
class ScoreWeights:
    """Configurable bonus values for enrichment flags.

    Load from settings with :func:`ScoreWeights.from_settings`.
    """

    kev_bonus: float = 3.0
    trending_bonus: float = 2.0
    ransomware_bonus: float = 1.0
    exploit_bonus: float = 1.0

    @classmethod
    def from_settings(cls, settings) -> "ScoreWeights":
        if settings is None:
            return cls()

        def _get(key: str, default: float) -> float:
            # `value or default` was wrong: 0 is falsy, so a weight explicitly
            # set to 0 fell back to the default — silently re-enabling the very
            # bonus the operator had turned off.  It also disagreed with itself
            # (YAML `0` gave the default, YAML `"0"` gave 0.0) and with the
            # config validator, which accepts 0 as valid.  Only a missing or
            # unparseable value may fall back.
            value = settings.get(f"prioritisation.score_weights.{key}", default)
            if value is None or value == "":
                return default
            try:
                return float(value)
            except (TypeError, ValueError):
                return default

        return cls(
            kev_bonus=_get("kev_bonus", 3.0),
            trending_bonus=_get("trending_bonus", 2.0),
            ransomware_bonus=_get("ransomware_bonus", 1.0),
            exploit_bonus=_get("exploit_bonus", 1.0),
        )


# ---------------------------------------------------------------------------
# CVSS selection
# ---------------------------------------------------------------------------

@dataclass
class CvssSelection:
    """The chosen CVSS entry (score-first rule)."""

    score: float
    version: str    # e.g. "3.1", "3.0", "2.0"
    source: str     # "scanner", "nvd" or "fstec_bdu"

    def is_v3(self) -> bool:
        return self.version.startswith("3")


# Tie-break ranking when two sources report the same score at the same CVSS
# version.  The scanner's value is the operator-adjusted one and wins; FSTEC
# BDU outranks NVD because it is only ever consulted for BDU-keyed findings,
# which by definition have no CVE for NVD to have scored in the first place.
_SOURCE_RANK = {"scanner": 2, "fstec_bdu": 1, "nvd": 0}


def pick_cvss(
    scanner_cvss3: Optional[float],
    scanner_cvss2: Optional[float],
    nvd_cvss3: Optional[float],
    nvd_cvss3_version: Optional[str],
    nvd_cvss2: Optional[float],
    bdu_cvss3: Optional[float] = None,
    bdu_cvss2: Optional[float] = None,
) -> Optional[CvssSelection]:
    """Return the best CVSS entry using the score-first rule.

    All available (score, version, source) candidates are collected.
    The one with the highest numeric score wins.  Ties are broken by
    preferring v3.x over v2.0, then by :data:`_SOURCE_RANK`.

    ``bdu_cvss3`` / ``bdu_cvss2`` come from ``fstec_bdu_entry`` and are passed
    only for BDU-keyed findings — the ones with no CVE, whose scanner CVSS
    cells are often the only other candidate.  Without them a BDU finding
    whose export carried no CVSS has no score at all, and no score means no
    scope: it would be stored and then never shown.

    Returns ``None`` when no CVSS is available from any source.
    """
    candidates: list[CvssSelection] = []

    if scanner_cvss3 is not None:
        candidates.append(CvssSelection(
            score=float(scanner_cvss3),
            version="3.x",
            source="scanner",
        ))
    if nvd_cvss3 is not None:
        candidates.append(CvssSelection(
            score=float(nvd_cvss3),
            version=nvd_cvss3_version or "3.x",
            source="nvd",
        ))
    if bdu_cvss3 is not None:
        candidates.append(CvssSelection(
            score=float(bdu_cvss3),
            version="3.x",
            source="fstec_bdu",
        ))
    if scanner_cvss2 is not None:
        candidates.append(CvssSelection(
            score=float(scanner_cvss2),
            version="2.0",
            source="scanner",
        ))
    if nvd_cvss2 is not None:
        candidates.append(CvssSelection(
            score=float(nvd_cvss2),
            version="2.0",
            source="nvd",
        ))
    if bdu_cvss2 is not None:
        candidates.append(CvssSelection(
            score=float(bdu_cvss2),
            version="2.0",
            source="fstec_bdu",
        ))

    if not candidates:
        return None

    # Sort key: (score DESC, v3_preference DESC, source_rank DESC)
    def _sort_key(c: CvssSelection):
        return (
            c.score,
            1 if c.is_v3() else 0,
            _SOURCE_RANK.get(c.source, 0),
        )

    return max(candidates, key=_sort_key)


# ---------------------------------------------------------------------------
# Scoring
# ---------------------------------------------------------------------------

@dataclass
class ScoreBreakdown:
    """Full breakdown of a finding's priority score for explainability."""

    chosen_cvss: float
    kev_applied: float = 0.0
    trending_applied: float = 0.0
    ransomware_applied: float = 0.0
    exploit_applied: float = 0.0

    @property
    def total(self) -> float:
        return round(
            self.chosen_cvss
            + self.kev_applied
            + self.trending_applied
            + self.ransomware_applied
            + self.exploit_applied,
            2,
        )

    def to_dict(self) -> dict:
        return {
            "base_cvss": self.chosen_cvss,
            "kev_bonus": self.kev_applied,
            "trending_bonus": self.trending_applied,
            "ransomware_bonus": self.ransomware_applied,
            "exploit_bonus": self.exploit_applied,
            "total": self.total,
        }


def score_finding(
    cvss_score: float,
    *,
    is_kev: bool,
    is_trending: bool,
    known_ransomware: bool,
    has_exploit: bool,
    weights: ScoreWeights,
) -> ScoreBreakdown:
    """Calculate the priority score for a finding.

    Flags that are False because the relevant feed is stale must have already
    been zeroed out by the caller (the engine sets them to False when the feed
    is in the stale list).  This function is purely mechanical.

    Note: FSTEC BDU presence is intentionally NOT a scoring input — a BDU
    entry is an alternate vulnerability identifier, not an exploitation
    signal, so it must never bias priority.  The ids live on
    ``findings.bdu_ids``; no BDU flag reaches this function at all.
    """
    breakdown = ScoreBreakdown(chosen_cvss=cvss_score)
    if is_kev:
        breakdown.kev_applied = weights.kev_bonus
    if is_trending:
        breakdown.trending_applied = weights.trending_bonus
    if known_ransomware:
        breakdown.ransomware_applied = weights.ransomware_bonus
    if has_exploit:
        breakdown.exploit_applied = weights.exploit_bonus
    return breakdown
