"""Feed enrichment loader for the prioritisation engine.

Fetches enrichment data from the Phase 2 feed tables for a batch of CVE IDs
using a small number of efficient queries (one query per feed table).

The loaded data is cached in ``FeedEnrichment`` — a lightweight dataclass
the scorer uses as a lookup dict.  Feeds that are currently stale contribute
no enrichment (their entries are treated as absent) so the HOLD rule is
applied automatically: stale data never elevates a finding's score.

DB schema used (read-only queries):
  kev_entries(cve, source, known_ransomware, has_exploit)
                            — one row per (cve, source); flags OR-merge and
                              sources accumulate across non-stale feeds
  nvd_cve_cvss(cve, cvss3_score, cvss3_version, cvss2_score)
  fstec_bdu_entry(bdu_id, cvss3_score, cvss2_score)
                            — CVSS for BDU-*keyed* findings only (see below)

Only feeds that influence the *score* are loaded here.  One signal is
deliberately absent:

  Trending — a per-finding scanner attribute (``findings.trend`` from the
  MaxPatrol CSV), not a per-CVE feed lookup, so the engine reads it straight
  off the finding row.

FSTEC BDU has two distinct roles, and conflating them would be a scoring bug:

  For a **CVE finding** it is an alternate *identifier* and nothing more.  The
  ids are merged into ``findings.bdu_ids`` by the back-fill in engine.py, and
  the CVSS on those entries is never consulted — the CVE has NVD for that.

  For a **BDU-keyed finding** (``manual_review``, no CVE at all) it is the only
  feed that knows anything about the vulnerability, so its CVSS is loaded here
  and offered to ``pick_cvss`` alongside the scanner's own.
"""
from __future__ import annotations

import logging
from dataclasses import dataclass, field
from typing import Optional

log = logging.getLogger("vulnaware.prioritisation.enrichment")


# ---------------------------------------------------------------------------
# NVD CVSS tuple
# ---------------------------------------------------------------------------

@dataclass
class NvdCvssData:
    cvss3_score: Optional[float]
    cvss3_version: Optional[str]
    cvss2_score: Optional[float]


# ---------------------------------------------------------------------------
# FSTEC BDU CVSS tuple
# ---------------------------------------------------------------------------

@dataclass
class BduCvssData:
    """CVSS carried by an ``fstec_bdu_entry``, keyed by BDU id.

    No version column: the dataset stores a v3 and a v2 score without
    distinguishing 3.0 from 3.1, so the caller labels the v3 value "3.x".
    """

    cvss3_score: Optional[float]
    cvss2_score: Optional[float]


# ---------------------------------------------------------------------------
# KEV entry tuple
# ---------------------------------------------------------------------------

@dataclass
class KevData:
    known_ransomware: bool
    has_exploit: bool
    # Which feeds listed this CVE — "cisa_kev" and/or "vulncheck_kev".  The
    # dashboard renders them as distinct tags: CISA's catalogue is the federal
    # one with remediation due dates, VulnCheck's is a broader superset.
    sources: frozenset = frozenset()


# ---------------------------------------------------------------------------
# Feed enrichment container
# ---------------------------------------------------------------------------

@dataclass
class FeedEnrichment:
    """All feed enrichment for a batch of CVEs, pre-loaded from the DB.

    Attributes
    ----------
    kev_data      : CVE → KevData (None if not in KEV or if kev feed stale)
    nvd_data      : CVE → NvdCvssData (None if not in NVD or if nvd feed stale)
    bdu_data      : BDU id → BduCvssData (None if unknown or if BDU feed stale)
    stale_feeds   : list of feed names that were stale at load time
    """

    kev_data: dict = field(default_factory=dict)
    nvd_data: dict = field(default_factory=dict)
    bdu_data: dict = field(default_factory=dict)
    stale_feeds: list = field(default_factory=list)

    def is_kev(self, cve: str) -> bool:
        return cve in self.kev_data

    def kev_flags(self, cve: str) -> KevData:
        return self.kev_data.get(cve) or KevData(
            known_ransomware=False, has_exploit=False, sources=frozenset(),
        )

    def nvd(self, cve: str) -> Optional[NvdCvssData]:
        return self.nvd_data.get(cve)

    def bdu(self, bdu_id: str) -> Optional[BduCvssData]:
        return self.bdu_data.get(bdu_id)

    @classmethod
    def load(
        cls,
        session,
        cve_ids: list[str],
        stale_feeds: list[str],
        bdu_ids: Optional[list[str]] = None,
    ) -> "FeedEnrichment":
        """Load all feed enrichment for *cve_ids* / *bdu_ids* in one batch each.

        *bdu_ids* are the primary identifiers of BDU-keyed findings — pass
        those, not the ``bdu_ids`` alias array hanging off a CVE finding, which
        is display metadata and must never influence a CVE's score.

        Feeds in *stale_feeds* are skipped entirely — their data is not
        queried.  This enforces the HOLD rule: stale data never enriches.

        **Raises on a query failure.**  "The query failed" and "this CVE has no
        KEV entry" are not the same fact, and a caller that cannot tell them
        apart will happily persist the second when it saw the first.  The
        engine's run() treats the exception as a failed run and writes nothing,
        which is the conservative reading the HOLD rule asks for.
        """
        from sqlalchemy import text

        stale = set(stale_feeds)
        cve_ids = [c for c in cve_ids if c]
        bdu_ids = [b for b in (bdu_ids or []) if b]
        if not cve_ids and not bdu_ids:
            return cls(stale_feeds=list(stale))

        enrichment = cls(stale_feeds=list(stale))

        # -- KEV (cisa_kev and vulncheck_kev each own a (cve, source) row) --
        # Per-feed HOLD = filter by the non-stale sources — a stale feed's
        # rows must not add bonuses.  A CVE listed by several non-stale
        # sources yields one row per source; flags are OR-merged (a bonus
        # signal from any fresh source counts).
        kev_sources = [
            s for s in ("cisa_kev", "vulncheck_kev") if s not in stale
        ]
        if kev_sources and cve_ids:
            # Deliberately NOT wrapped in try/except.  A failed query is not
            # "this CVE is not in KEV" — but swallowing it produced exactly
            # that: the engine went on to upsert every finding with
            # is_kev=false, closing the notify and ticket gates fleet-wide and
            # dropping every KEV tag from the dashboard.  Worse, the next
            # successful run then saw every KEV finding as newly exploited,
            # cleared its sent flags and re-sent the lot.  Letting this
            # propagate reaches PrioritisationEngine.run's handler, which
            # rolls back and writes nothing — the HOLD rule's "never guess".
            rows = session.execute(
                text(
                    "SELECT cve, known_ransomware, has_exploit, source"
                    " FROM kev_entries WHERE cve = ANY(:cves)"
                    " AND source = ANY(:sources)"
                ),
                {"cves": cve_ids, "sources": kev_sources},
            ).fetchall()
            for row in rows:
                prev = enrichment.kev_data.get(row[0])
                enrichment.kev_data[row[0]] = KevData(
                    known_ransomware=bool(row[1])
                    or (prev.known_ransomware if prev else False),
                    has_exploit=bool(row[2])
                    or (prev.has_exploit if prev else False),
                    # Accumulated, not overwritten: a CVE listed by both
                    # feeds yields one row per source and must end up
                    # tagged with both.
                    sources=(prev.sources if prev else frozenset())
                    | {row[3]},
                )
            log.debug("KEV enrichment loaded", extra={"cves": len(enrichment.kev_data)})
        else:
            log.info("No non-stale KEV source — skipping KEV enrichment")

        # -- NVD++ CVSS --
        if "vulncheck_nvd" not in stale and cve_ids:
            # Same reasoning as the KEV query above: a failed lookup must abort
            # the run, not silently score every finding on scanner CVSS alone.
            rows = session.execute(
                text(
                    "SELECT cve, cvss3_score, cvss3_version, cvss2_score"
                    " FROM nvd_cve_cvss WHERE cve = ANY(:cves)"
                ),
                {"cves": cve_ids},
            ).fetchall()
            for row in rows:
                enrichment.nvd_data[row[0]] = NvdCvssData(
                    cvss3_score=float(row[1]) if row[1] is not None else None,
                    cvss3_version=row[2],
                    cvss2_score=float(row[3]) if row[3] is not None else None,
                )
            log.debug("NVD enrichment loaded", extra={"cves": len(enrichment.nvd_data)})
        else:
            log.info("NVD feed stale — skipping NVD CVSS enrichment")

        # -- FSTEC BDU CVSS (BDU-keyed findings only) --
        # Looked up by bdu_id, not by CVE: these findings have no CVE, which is
        # exactly why they are keyed on a BDU id.  Same failure contract as the
        # two queries above.
        if "fstec_bdu" not in stale and bdu_ids:
            rows = session.execute(
                text(
                    "SELECT bdu_id, cvss3_score, cvss2_score"
                    " FROM fstec_bdu_entry WHERE bdu_id = ANY(:bdus)"
                ),
                {"bdus": bdu_ids},
            ).fetchall()
            for row in rows:
                enrichment.bdu_data[row[0]] = BduCvssData(
                    cvss3_score=float(row[1]) if row[1] is not None else None,
                    cvss2_score=float(row[2]) if row[2] is not None else None,
                )
            log.debug("FSTEC BDU enrichment loaded",
                      extra={"bdu_ids": len(enrichment.bdu_data)})
        elif bdu_ids:
            log.info("FSTEC BDU feed stale — skipping BDU CVSS enrichment")

        return enrichment
