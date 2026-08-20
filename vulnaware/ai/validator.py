"""Vulnaware Phase 6 — AI output validator (hallucination guard).

Design rule (CLAUDE.md):
  "a validator rejects any CVE/version/package/hostname not present in the
   input, falling back to fact-only.  LLM never originates fix facts."

Strategy
--------
The validator builds a *whitelist* by concatenating all input fields into a
single lowercase string.  It then scans the LLM output for three categories
of concrete claims:

1. CVE IDs (``CVE-YYYY-NNNNN``)
   Any CVE found in the output must appear verbatim in the whitelist.
   This is the hardest rule — a completely wrong CVE ID is an unambiguous
   hallucination.

2. Version strings (``X.Y.Z`` or ``X.Y.Z.W``)
   Any numeric dot-separated version with three or more parts found in the
   output must appear in the whitelist.  Short two-part versions (``3.1``)
   are ignored to reduce false positives on incidental numbers.

3. FQDNs (``something.example.com``, three or more labels)
   Any pattern that looks like a multi-label hostname found in the output
   must appear in the whitelist.

A mismatch in any category immediately fails validation and triggers the
fact-only fallback — no human gate required.

**Package names are deliberately not a category.**  Matching them would mean
tokenising free prose and checking each candidate against the input, which is
lossy in both directions: it misses a package written differently from the
scanner's spelling, and rejects ordinary English that happens to look like a
package name.  The version rule already covers the actionable half of a
remediation claim ("upgrade to X.Y.Z"), and everything the model says still
rides on top of a deterministic fact-only body it cannot edit.  This is a known
limit, pinned by a test — see CLAUDE.md for the guarantee as stated.

All functions are pure (no I/O, no imports beyond stdlib), so they can be
tested without any external dependencies.
"""
from __future__ import annotations

import re
import unicodedata
from typing import Tuple

# CVE-YYYY-NNNNN (case-insensitive, 4+ digit suffix)
_CVE_RE = re.compile(r"CVE-[0-9]{4}-[0-9]{4,}", re.IGNORECASE)

# Unicode dashes that a model may emit in place of an ASCII hyphen.  NFKC does
# NOT fold these (verified: U+2011 normalises to itself), so without an explicit
# table "CVE‑2021‑45046" written with U+2011 matches no rule and a fabricated CVE
# rides through untouched.  Typographic dashes are idiomatic Russian punctuation
# and ai.language defaults to ru, so this is the likely spelling, not the exotic
# one.
_DASH_TABLE = {cp: "-" for cp in (0x2010, 0x2011, 0x2012, 0x2013, 0x2014,
                                  0x2015, 0x2212, 0xFE58, 0xFE63, 0xFF0D)}


def _canon(text: str) -> str:
    """Fold *text* to a form the rule regexes can actually see.

    NFKC collapses fullwidth and compatibility forms (``ＣＶＥ`` → ``CVE``);
    the dash table then folds every Unicode dash to ASCII ``-``.  Applied to
    the output *and* the whitelist so a legitimate match still succeeds.
    """
    if not text:
        return ""
    return unicodedata.normalize("NFKC", text).translate(_DASH_TABLE)

# Version strings with at least three numeric parts, e.g. 2.14.1 or 10.3.2.1.
# The lookbehind (instead of \b) also catches letter-prefixed forms like
# "v9.99.9" — a word boundary would never fire between "v" and "9".
_VERSION_RE = re.compile(r"(?<![\d.])(\d+\.\d+\.\d[\d.]*)\b")

# FQDN-like patterns: at least three dot-separated labels, no leading digit in TLD
_FQDN_RE = re.compile(
    r"\b([a-z0-9](?:[a-z0-9\-]{0,61}[a-z0-9])?"
    r"(?:\.[a-z0-9](?:[a-z0-9\-]{0,61}[a-z0-9])?){2,})\b",
    re.IGNORECASE,
)

# Known benign advisory / vendor domains that may legitimately appear in AI
# output citing NVD / MITRE pages — these are never treated as hallucinations.
_ALLOW_DOMAINS = frozenset(
    {
        "nvd.nist.gov",
        "cve.mitre.org",
        "cvedetails.com",
        "vulncheck.com",
        "cisa.gov",
        "github.com",
        "gitlab.com",
        "python.org",
        "apache.org",
        "debian.org",
        "ubuntu.com",
        "redhat.com",
        "microsoft.com",
        "oracle.com",
        "security.snyk.io",
        "packetstormsecurity.com",
        "exploit-db.com",
    }
)


# Host-shaped tokens in free prose.  The final label must be alphabetic, which
# is what keeps version strings out: "2.14.1" and "v9.99.9" end in digits and
# are left alone, while "srv-db-01.corp.local" matches.  IPv4 is a separate
# pattern for the same reason — the FQDN shape would never catch it.
_HOSTISH_RE = re.compile(
    r"\b(?:[a-z0-9](?:[a-z0-9\-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}\b",
    re.IGNORECASE,
)
# Octet-accurate on purpose.  A naive \d{1,3} pattern scrubbed the front of
# longer dotted-numerics — "1.2.3.4.5" became "[host].5" — and would eat build
# numbers like "10.0.19041.1", which are exactly the remediation facts worth
# keeping.  Requiring 0-255 per part separates a real address from a version,
# and the boundary guards stop a match landing inside a longer run of digits.
_OCTET = r"(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)"
_IPV4_RE = re.compile(
    r"(?<![\d.])(?:" + _OCTET + r"\.){3}" + _OCTET + r"(?!\.?\d)"
)

# Free-text fields carrying scanner/feed prose.  These are the fields an asset
# name can ride in on, so they are scrubbed before use.
_FREE_TEXT_FIELDS = ("description", "nvd_description", "kev_description",
                     "patch", "how_to_fix")

_HOST_PLACEHOLDER = "[host]"


def scrub_hosts(text: str) -> str:
    """Strip host-shaped tokens out of free prose.

    ``build_fact_block`` omits the asset *columns*, but ``description``,
    ``patch`` and ``how_to_fix`` are free text straight off the scanner, and a
    remediation note routinely names the box ("Apply KB5034441 on
    srv-db-01.corp.local").  Left alone, that host reaches the prompt *and* the
    whitelist, so the model may echo it and this validator would then accept it
    — onto a card where every other field renders ``[HIDDEN]``.

    Advisory domains survive: the model should still be able to cite NVD.
    """
    if not text:
        return ""

    def _sub(match):
        host = match.group(0)
        low = host.lower()
        if any(low == d or low.endswith("." + d) for d in _ALLOW_DOMAINS):
            return host
        return _HOST_PLACEHOLDER

    return _IPV4_RE.sub(_HOST_PLACEHOLDER, _HOSTISH_RE.sub(_sub, text))


def _build_whitelist(finding: dict) -> str:
    """Concatenate all finding fields into a single lowercase whitelist string.

    **Every field the prompt injects must be listed here.**  The whitelist and
    the fact block are two views of the same input: a version or product name
    that reaches the prompt but not this list makes the model's own source
    material look hallucinated, and every response gets rejected.  When
    prompt_builder.build_fact_block gains a field, add it here in the same
    commit.

    **Asset identifiers are deliberately absent.**  ``build_fact_block`` never
    injects the host, so the model is never given one — which means any host in
    the output is invented and must be rejected, whatever the finding row
    happens to carry.  Listing them here would whitelist a hostname the model
    could only have guessed, and would do it precisely on the manual path,
    whose row still has those columns.  The empty hostname whitelist is what
    the redaction guarantee in docs/ai.md actually rests on.

    Omitting the asset *columns* is not sufficient on its own: the free-text
    fields are scanner prose and routinely name the box, which put a real host
    in this whitelist and made the guarantee above false.  They go through
    ``scrub_hosts`` here and in ``build_context``, so both views agree.
    """
    parts = []
    for key in (
        "cve",
        "vulnerable_component",
        "description",
        # Feed-sourced prompt context — see build_fact_block.
        "nvd_description",
        "kev_name",
        "kev_description",
        "vendor_project",
        "product",
        "cvss_vector",
        # These four are injected by build_fact_block but were missing here,
        # breaking the invariant this docstring states.  Harmless only while
        # every value stays two-part ("9.8", "3.1") or dotless ("nvd"), because
        # _VERSION_RE ignores those by design — the moment a CVSS v4 vector or
        # any three-part value lands in one, the model's own source material
        # reads as a hallucinated version and EVERY response for that finding
        # is rejected.
        "cvss_score",
        "cvss_version",
        "cvss_source",
        "priority_score",
        "patch",
        "how_to_fix",
        "severity",
        "nvd_severity",
        # status/source are not injected by the fact block.  Kept because a
        # whitelist entry can only ever make the validator more permissive
        # about text the model was never shown, and dropping them would be a
        # behaviour change with no defect behind it.
        "status",
        "source",
    ):
        val = finding.get(key)
        if val:
            # Free prose is scrubbed on the way in, exactly as it is on the way
            # into the prompt, so the two views stay identical.  Without this the
            # whitelist would bless a host the fact block never showed the model.
            parts.append(scrub_hosts(str(val)) if key in _FREE_TEXT_FIELDS
                         else str(val))
    # Also include bdu_ids / cwe_ids / other_ids lists
    for list_key in ("bdu_ids", "cwe_ids", "other_ids"):
        lst = finding.get(list_key) or []
        if isinstance(lst, (list, tuple)):
            parts.extend(str(v) for v in lst if v)
    return " ".join(parts).lower()


def validate(text: str, finding: dict) -> Tuple[bool, str]:
    """Validate AI-generated *text* against known facts in *finding*.

    Returns
    -------
    (True, "")
        Output is clean — all concrete claims are backed by input facts.
    (False, reason)
        Hallucination detected.  *reason* describes the first offence.
        The caller should discard *text* and render the fact-only template.
    """
    if not text or not text.strip():
        return False, "empty output"

    # Canonicalise both sides before any rule runs — see _canon.
    text = _canon(text)
    whitelist = _canon(_build_whitelist(finding))
    text_lower = text.lower()

    # Extract exact tokens from the whitelist with the SAME regexes used on
    # the output.  Substring containment is unsound: "2.1.1" is a substring
    # of "12.1.10" and a truncated "CVE-2024-1234" is a prefix of
    # "CVE-2024-12345" — both would sail through a `in whitelist` check.
    wl_cves = {c.lower() for c in _CVE_RE.findall(whitelist)}
    wl_versions = set(_VERSION_RE.findall(whitelist))
    wl_fqdns = {m.group(1) for m in _FQDN_RE.finditer(whitelist)}

    # 1. CVE IDs — strict: any CVE in output must appear in whitelist
    for cve in _CVE_RE.findall(text):
        if cve.lower() not in wl_cves:
            return False, "hallucinated CVE: {}".format(cve)

    # 2. Version strings — any X.Y.Z+ in output must appear in whitelist
    for ver in _VERSION_RE.findall(text):
        if ver not in wl_versions:
            return False, "hallucinated version: {}".format(ver)

    # 3. FQDNs — skip allow-listed advisory domains; rest must be in whitelist
    for fqdn_match in _FQDN_RE.finditer(text_lower):
        fqdn = fqdn_match.group(1)
        # Skip if it's a known benign advisory/vendor domain or a suffix of one
        if any(fqdn == d or fqdn.endswith("." + d) for d in _ALLOW_DOMAINS):
            continue
        # Letter-prefixed versions ("v2.17.1") also match the FQDN pattern.
        # Their numeric part was already vetted by the version rule above,
        # so don't re-reject an accepted version as a hostname.
        stripped = fqdn.lstrip("abcdefghijklmnopqrstuvwxyz")
        if stripped != fqdn and stripped in wl_versions:
            continue
        if fqdn not in wl_fqdns:
            return False, "hallucinated hostname/domain: {}".format(fqdn)

    return True, ""


# An unbroken run of letters — one "word" for script purposes.  Deliberately
# letters ONLY: digits, hyphens, apostrophes and punctuation all split.  That
# is what keeps ordinary Russian compounds off the report — "IP-адрес" is two
# words (Latin "IP", Cyrillic "адрес"), not one mixed one, and so are
# "e-mail адрес" and "по-русски".  Widening this to include hyphens would make
# the check fire on almost every well-formed Russian analysis — and on the
# system prompt's own "IP-адрес".  Pinned by a test.
_WORD_RE = re.compile(r"[^\W\d_]+", re.UNICODE)
_CYRILLIC_RE = re.compile(r"[Ѐ-ӿ]")
_LATIN_RE = re.compile(r"[A-Za-z]")


def find_mixed_script_words(text: str) -> list:
    """Words containing both Cyrillic and Latin letters, deduplicated.

    A single word spanning two alphabets is a code-switching artifact, not a
    style choice: ``Вulnerability`` is Cyrillic В followed by Latin
    ``ulnerability``.  Small quantised models do this when asked in one
    language to write in another — which is why the prompt is now written in
    the output language (see ai_templates) rather than translated into it.

    **Detects; never repairs.**  Repair looks tempting and is guesswork:
    Cyrillic В maps to Latin B by shape but to V by sound, so ``Вulnerability``
    "normalises" to either ``Bulnerability`` or ``Vulnerability`` — and the
    right answer was ``уязвимость``, a different word entirely.  Only
    regeneration from a correct prompt produces that.

    Deliberately word-scoped rather than text-scoped: a Russian analysis
    legitimately contains Latin identifiers and product names
    ("Уязвимость в Apache Log4j (CVE-2021-44228)"), so a whole-text script
    check would fire on every well-formed output.
    """
    if not text:
        return []
    seen = set()
    out = []
    for word in _WORD_RE.findall(text):
        if _CYRILLIC_RE.search(word) and _LATIN_RE.search(word):
            if word not in seen:
                seen.add(word)
                out.append(word)
    return out


def extract_cves(text: str) -> list:
    """Return all CVE IDs found in *text* (uppercased, deduplicated)."""
    seen = set()
    result = []
    for cve in _CVE_RE.findall(_canon(text)):
        upper = cve.upper()
        if upper not in seen:
            seen.add(upper)
            result.append(upper)
    return result


def extract_versions(text: str) -> list:
    """Return all version strings (X.Y.Z+) found in *text* (deduplicated)."""
    seen = set()
    result = []
    for ver in _VERSION_RE.findall(_canon(text)):
        if ver not in seen:
            seen.add(ver)
            result.append(ver)
    return result
