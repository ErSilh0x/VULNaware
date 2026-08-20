"""Vulnaware Phase 6 — LLM prompt builder.

Constructs the system and user prompts by injecting all known vulnerability
facts as literal text.  The LLM is never asked to supply facts — only to
rephrase what is given.

Fact sources, in the order the fact block prefers them:

- **Name / description / severity / CVSS vector** come from the *feeds* when
  the finding has a CVE — ``nvd_cve_cvss.description_en`` is the authoritative
  text and ``kev_entries.vulnerability_name`` the canonical name.  The scanner
  description is the fallback.
- **BDU-keyed findings** (no CVE) match no CVE-indexed feed, so both joins come
  back NULL and the scanner description is used.  That falls out of the data;
  there is no branch for it.
- **Component and remediation** always come from the scanner — the feeds do not
  know which build is installed or what the local fix is.

**No asset identifiers are ever injected.**  The stored text is reused by
channels that disagree about ``hide_assets``, so it cannot be tailored per
channel at send time; leaving the host out makes one row safe everywhere, and
the validator's hostname whitelist is then empty, so any host the model emits
is rejected outright.

All functions are pure (no I/O).  Jinja2 is used only if present; when
unavailable (Python 3.7 dev machine without Jinja2) a plain-text fact block
is returned so the module degrades gracefully.
"""
from __future__ import annotations

from vulnaware.ai.ai_templates import (
    FLAGS_RU,
    get_analysis_prompt,
    get_fact_labels,
    get_language_name,
    get_system_prompt,
)
from vulnaware.ai.validator import scrub_hosts

# Generous caps: the whole point of joining the feeds is a fuller prompt, and
# NVD descriptions carry the detail the scanner's one-liner lacks.
#
# Sized against the runner's **context_size: 4096** (docker-compose.ai.yml —
# the models: block lives in that overlay, not in docker-compose.yml).  These
# three plus the metadata lines and the prompt itself come to roughly 4,500
# characters worst case.  Read the ratio before raising them: English costs
# ~4 chars per token, Cyrillic closer to ~2.5, so a Russian scanner
# description is nearly twice the tokens of the same length in English.  Worst
# case lands around 1,800 tokens, leaving room for a 512-token answer inside
# 4096 — but not much more than that.
_MAX_DESCRIPTION = 2000
_MAX_KEV_DESCRIPTION = 600
_MAX_FIX = 600


def _render(template_str: str, context: dict) -> str:
    """Render a Jinja2 template string.  Falls back to simple substitution if Jinja2 absent."""
    try:
        from jinja2 import Environment, Undefined  # type: ignore
    except ImportError:
        # Degrade to basic {{ key }} substitution so prompts still contain
        # the injected facts on the dev machine (where Jinja2 may be absent).
        #
        # fact_block goes in LAST.  It carries scanner-supplied prose
        # (description, patch, component), so substituting it first left any
        # "{{ language_name }}" inside that text to be expanded by the
        # following passes — scanner data editing the prompt template.  Jinja2
        # (the path every real deployment takes) is not affected: findings
        # arrive as context values, never as template source.
        result = template_str
        ordered = sorted(context.items(), key=lambda kv: kv[0] == "fact_block")
        for k, v in ordered:
            placeholder = "{{ " + k + " }}"
            result = result.replace(placeholder, str(v) if v is not None else "")
        return result

    env = Environment(
        autoescape=False,
        undefined=Undefined,
        keep_trailing_newline=True,
    )
    return env.from_string(template_str).render(**context)


def _flag_list(finding: dict, language: str) -> list:
    """Build a human-readable list of active threat-intel flags."""
    flags_en = []
    if finding.get("is_kev"):
        flags_en.append("KEV")
    if finding.get("is_trending"):
        flags_en.append("Trending")
    if finding.get("known_ransomware"):
        flags_en.append("Ransomware")
    if finding.get("has_exploit"):
        flags_en.append("Exploit")

    if language == "ru":
        flags = [FLAGS_RU.get(f, f) for f in flags_en]
    else:
        flags = flags_en

    # BDU ids are appended verbatim in both languages: they are identifiers,
    # not flags, so there is nothing to translate — and stating the actual id
    # also whitelists it for the hallucination validator, which builds its
    # allow-list from the same finding dict.
    flags.extend(finding.get("bdu_ids") or [])
    return flags


def build_context(finding: dict, language: str) -> dict:
    """Build the Jinja2 template context dict from a finding record dict.

    The *finding* dict uses the ORM column names (as produced by the
    prioritisation engine or a plain dict for tests).
    """
    sev = (finding.get("severity") or "").lower()
    score = finding.get("priority_score") or finding.get("score") or 0.0

    # Feed text beats scanner text: NVD writes the authoritative description of
    # what the vulnerability *is*, the scanner writes a terse one-liner about
    # what it found.  A BDU-keyed finding matches no CVE-indexed feed, so
    # nvd_description arrives empty and the scanner's is used — no branch.
    # Scrubbed, not just omitted.  Leaving the asset columns out of the fact
    # block does not keep the host out of the prompt: this prose comes straight
    # off the scanner and a remediation note routinely names the box.  The
    # validator scrubs the same fields building its whitelist, so the two views
    # stay identical — see validator.scrub_hosts.
    nvd_desc = scrub_hosts((finding.get("nvd_description") or "").strip())
    scanner_desc = scrub_hosts((finding.get("description") or "").strip())

    return {
        "cve": finding.get("cve") or "",
        "severity": sev,
        "nvd_severity": (finding.get("nvd_severity") or "").strip(),
        "priority_score": float(score),
        "cvss_score": finding.get("cvss_score"),
        "cvss_version": (finding.get("cvss_version") or "").strip(),
        "cvss_source": (finding.get("cvss_source") or "").strip(),
        "cvss_vector": (finding.get("cvss_vector") or "").strip(),
        "kev_name": (finding.get("kev_name") or "").strip(),
        "vendor_project": (finding.get("vendor_project") or "").strip(),
        "product": (finding.get("product") or "").strip(),
        "kev_description": scrub_hosts((finding.get("kev_description") or "").strip()),
        "vulnerable_component": finding.get("vulnerable_component") or "",
        "description": nvd_desc or scanner_desc,
        "description_source": "nvd" if nvd_desc else "scanner",
        "patch": scrub_hosts(
            (finding.get("patch") or finding.get("how_to_fix") or "").strip()),
        "flags": _flag_list(finding, language),
        "language_name": get_language_name(language),
        "fact_block": "",  # filled in below for LLM prompts
    }


def _truncate(value: str, limit: int) -> str:
    return value if len(value) <= limit else value[:limit] + "…"


def build_fact_block(finding: dict, language: str) -> str:
    """Produce a structured plain-text fact block for injection into LLM prompts.

    This is what prevents hallucination: the LLM only ever sees the facts we
    explicitly provide here — nothing more.

    Deliberately carries no asset_key / ip / hostname / fqdn.  See the module
    docstring: one stored text serves channels with different ``hide_assets``
    settings, so the host is left out entirely rather than redacted per send.

    **Labels follow the output language; values never do.**  The block is the
    last thing the model reads before writing, so English labels in front of a
    Russian answer are a standing invitation to answer in English — which is
    how ``Вulnerability`` got emitted instead of ``уязвимость``.  The values
    stay exactly as the feeds and the scanner wrote them: translating a fact
    would be the model originating one.
    """
    ctx = build_context(finding, language)
    lbl = get_fact_labels(language)
    lines = ["{}: {}".format(lbl["cve"], ctx["cve"] or "N/A")]

    if ctx["kev_name"]:
        lines.append("{}: {}".format(lbl["name"], ctx["kev_name"]))
    if ctx["vendor_project"] or ctx["product"]:
        lines.append("{}: {}".format(lbl["vendor_product"],
            " / ".join(p for p in (ctx["vendor_project"], ctx["product"]) if p)
        ))

    # Both severities when the feed disagrees with the scanner — the
    # disagreement is itself signal, and CLAUDE.md's rule is that the
    # scanner's (operator-adjusted) severity outranks the base score.
    sev = ctx["severity"].upper() or lbl["unknown"]
    nvd_sev = ctx["nvd_severity"].upper()
    if nvd_sev and nvd_sev != sev:
        lines.append("{}: {} ({}) | {} (NVD)".format(
            lbl["severity"], sev, lbl["scanner"], nvd_sev,
        ))
    else:
        lines.append("{}: {}".format(lbl["severity"], sev))

    if ctx["cvss_score"] is not None:
        cvss = "{}: {}".format(lbl["cvss"], ctx["cvss_score"])
        detail = ", ".join(p for p in (ctx["cvss_version"], ctx["cvss_source"]) if p)
        if detail:
            cvss += " ({})".format(detail)
        lines.append(cvss)
    if ctx["cvss_vector"]:
        lines.append("{}: {}".format(lbl["vector"], ctx["cvss_vector"]))

    lines.append("{}: {:.1f}".format(lbl["score"], ctx["priority_score"]))

    if ctx["vulnerable_component"]:
        lines.append("{}: {}".format(lbl["component"], ctx["vulnerable_component"]))
    if ctx["flags"]:
        lines.append("{}: {}".format(lbl["flags"], ", ".join(ctx["flags"])))
    if ctx["description"]:
        lines.append("{}: {}".format(lbl["description"],
            _truncate(ctx["description"], _MAX_DESCRIPTION)
        ))
    if ctx["kev_description"]:
        lines.append("{}: {}".format(lbl["kev_description"],
            _truncate(ctx["kev_description"], _MAX_KEV_DESCRIPTION)
        ))
    if ctx["patch"]:
        lines.append("{}: {}".format(lbl["fix"],
            _truncate(ctx["patch"], _MAX_FIX)
        ))
    return "\n".join(lines)


def build_system_prompt(language: str) -> str:
    """The system prompt written *in* *language*.

    Selected, not interpolated: the old form rendered one English template with
    a "Write in {{ language_name }}" line, which put the English word the model
    was meant to translate directly in front of it.
    """
    return _render(get_system_prompt(language), {})


def build_user_prompt(finding: dict, language: str) -> str:
    """Render the user prompt with injected facts.

    One prompt for every consumer: the text it produces is stored once and
    reused by Telegram, email, Jira and the dashboard card.
    """
    return _render(
        get_analysis_prompt(language),
        {"fact_block": build_fact_block(finding, language)},
    )
