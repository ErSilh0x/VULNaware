# BDU-keyed Findings

Some MaxPatrol VM rows carry no CVE but do carry a `BDU:` identifier — the FSTEC Bank of Threats
id. They are real, resolvable vulnerabilities; they just have no CVE to key on. Vulnaware stores
them in a separate table (`manual_review`) with the **BDU id in place of the CVE**, and they
appear in the findings table exactly like any other finding, with `BDU:2025-06251` in the CVE
column. Search, sorting, the card, the buttons and the notification/ticket path all work
unchanged.

Two things behave differently, both because there is no CVE to look anything up with:

- **The only exploitation signal they can carry is Trending.** KEV, Exploit and Ransomware
  come from CVE-indexed feeds, so those flags are always false. MaxPatrol's own `trend` column
  needs no CVE, so a trending BDU finding is notified and ticketed like any other; an untagged
  one stays stored, scored and visible but is never sent — the same rule as CVE findings.
- **Their CVSS comes from the scanner or from the FSTEC BDU feed.** The export's own CVSS3 /
  CVSS2 cells are preferred; when they are empty, the score is looked up in the FSTEC BDU feed
  by BDU id and the card shows `fstec_bdu` as the CVSS source. If both are missing, the finding
  has no score, and with no score it cannot be ranked — it stays stored but out of scope, with
  the reason on its card.

That second point has a consequence worth knowing: **while the FSTEC BDU feed is stale, BDU
findings that relied on it for their score drop out of the list.** That is the HOLD rule doing
its job — Vulnaware never guesses a score from stale intel — and the card records both the
scope reason and `fstec_bdu` in its stale-feed badge. Keep the feed fresh, or keep CVSS in 
PDQL query export, and it will not arise.

A row with **neither** a CVE nor a BDU id is dropped at import at any severity, and counted as
`cve_less_drop=` in the import summary. There is nothing to key such a finding on, so storing it
would produce a row that can never be deduplicated, ranked or looked up.