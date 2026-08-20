"""GLPI payload builder for Vulnaware host-tickets.

Ticket unit = host (asset_key), same convention as every other platform.
GLPI's v2 Ticket resource has no separate "Article" concept for the initial
description — the Ticket's own ``content`` field *is* the first article,
and the live OpenAPI schema declares it ``"format": "html"``, so the body is
built as HTML (matching osTicket's approach, not Znuny's plain text).

Self-contained: this module intentionally duplicates the small, genuinely
shared slice of the other platforms' builders — severity ranking, the
identifier columns, the prose budget constants — rather than importing from
any of them. Same standing decision as ``vuln_scanners/Nessus/`` versus
``MaxpatrolVM/``: independently correct renderers beat one shared one bent to
fit a fourth API, and a parity test (``tests/test_itsm_glpi.py``) keeps the
duplicated pieces from drifting apart.

Pure functions — no DB, no network.
"""
from __future__ import annotations

import html
from typing import Optional

_SEV_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}


def max_severity(findings: list) -> str:
    """Return the highest severity across *findings*."""
    best = "low"
    best_rank = 0
    for f in findings:
        sev = (f.get("severity") or "low").lower()
        rank = _SEV_RANK.get(sev, 0)
        if rank > best_rank:
            best_rank = rank
            best = sev
    return best


def build_summary(asset_key: str, findings: list) -> str:
    """One-line ticket title (GLPI's ``name`` field)."""
    n = len(findings)
    sev = max_severity(findings).upper()
    return f"[Vulnaware] {n} vulnerabilit{'y' if n == 1 else 'ies'} on {asset_key.replace('|', ' ')} [{sev}]"


_TABLE_HEADERS = ["CVE", "Score", "Severity", "Component", "Flags"]

# Every alternate identifier the importer splits off the vuln_id cell, in the
# order they are shown — same set and ordering as every sibling builder, so
# no platform disagrees about what counts as "an identifier" for a given
# finding. See atlassian_jira/payload_builder.py for the full reasoning.
_ID_COLUMNS = (
    "bdu_ids", "cwe_ids", "ghsa_ids", "pt_ids",
    "pysec_ids", "vendor_ids", "other_ids",
)

# Per-field caps for the prose fields — same values as every sibling builder;
# the reasoning (AI analysis and raw description overlap, so a finding
# carrying both spends the description budget once, not twice) is identical
# here.
_MAX_DESCRIPTION_PLAIN = 1200
_MAX_DESCRIPTION_WITH_AI = 700
_MAX_HOW_TO_FIX = 1200
_MAX_PATCH = 600
_MAX_AI_ANALYSIS = 600

# Total prose budget for the detail blocks — same conservative sizing as
# osTicket's 12_000 (measured as raw label+value text length, not rendered
# HTML, so this is an under-count of the real body size; that undercount
# errs safe, only ever triggering truncation earlier than strictly needed).
_DETAIL_BUDGET = 12_000

# The table is capped too, for the same reason as every sibling builder: an
# uncapped table on a host with hundreds of signalled findings can alone
# blow past any reasonable body size, and a truncated table naming the worst
# offenders beats no ticket at all. Overflow is reported through
# _TABLE_OMITTED_NOTE below.
_MAX_TABLE_ROWS = 150


def _truncate(value, limit: int) -> str:
    text = str(value or "").strip()
    return text if len(text) <= limit else text[:limit].rstrip() + "…"


def _finding_ids(f: dict) -> list:
    """Every alternate identifier on *f*, de-duplicated, order preserved."""
    out: list = []
    seen: set = set()
    for col in _ID_COLUMNS:
        for value in (f.get(col) or []):
            token = str(value).strip()
            if token and token not in seen:
                seen.add(token)
                out.append(token)
    return out


def _sorted_findings(findings: list) -> list:
    return sorted(
        findings, key=lambda f: float(f.get("priority_score") or 0), reverse=True
    )


def _table_rows(findings: list) -> list:
    """Rows for the overview table, highest priority first, raw (unescaped)
    values — HTML-escaping happens once, at render time, in
    :func:`build_content_html`.

    Capped at ``_MAX_TABLE_ROWS`` — see the constant for why.
    """
    return [
        {
            "cve": f.get("cve") or "—",
            "ids": _finding_ids(f),
            "score": f"{float(f.get('priority_score') or 0):.1f}",
            "severity": (f.get("severity") or "?").upper(),
            "component": (f.get("vulnerable_component") or "")[:60] or "—",
            # Exploitation signals only — identifiers sit under the CVE, not
            # here. Comma-delimited, not space: "CISA KEV" contains a space.
            "flags": ", ".join(filter(None, [
                "CISA KEV" if "cisa_kev" in (f.get("kev_sources") or []) else "",
                "KEV" if "vulncheck_kev" in (f.get("kev_sources") or []) else "",
                "Exploit" if f.get("is_kev") else "",
                "Trending" if f.get("is_trending") else "",
                "Ransomware" if f.get("known_ransomware") else "",
            ])) or "—",
        }
        for f in _sorted_findings(findings)[:_MAX_TABLE_ROWS]
    ]


def _table_omitted(findings: list) -> int:
    """How many findings the capped overview table left out."""
    return max(0, len(findings) - _MAX_TABLE_ROWS)


def _detail_fields(f: dict) -> list:
    """Ordered ``(label, value)`` pairs for one finding's detail block.

    Absent fields are skipped entirely rather than rendered empty.

    "AI analysis" comes last and is labelled, deliberately — same reasoning
    as every sibling builder: everything above it is database fact, this one
    is model prose, and a reader deciding what to patch must be able to tell
    which is which.
    """
    ai_text = _truncate(f.get("ai_text"), _MAX_AI_ANALYSIS)
    desc_cap = _MAX_DESCRIPTION_WITH_AI if ai_text else _MAX_DESCRIPTION_PLAIN
    pairs = [
        ("Identifiers", ", ".join(_finding_ids(f))),
        ("Component", (f.get("vulnerable_component") or "").strip()),
        ("Description", _truncate(f.get("description"), desc_cap)),
        ("Patch", _truncate(f.get("patch"), _MAX_PATCH)),
        ("How to fix", _truncate(f.get("how_to_fix"), _MAX_HOW_TO_FIX)),
        ("AI analysis", ai_text),
    ]
    return [(label, value) for label, value in pairs if value]


def _detail_heading(f: dict) -> str:
    return (
        f"{f.get('cve') or '—'} — "
        f"{float(f.get('priority_score') or 0):.1f} "
        f"{(f.get('severity') or '?').upper()}"
    )


def _detail_blocks(findings: list) -> tuple:
    """Return ``(blocks, omitted)`` within the total prose budget.

    Each block is ``(heading, [(label, value), …])``. Findings arrive sorted
    by priority, so when the budget runs out what survives is what matters
    most.
    """
    blocks: list = []
    spent = 0
    ordered = _sorted_findings(findings)
    for i, f in enumerate(ordered):
        fields = _detail_fields(f)
        cost = sum(len(label) + len(value) for label, value in fields)
        if blocks and spent + cost > _DETAIL_BUDGET:
            return blocks, len(ordered) - i
        blocks.append((_detail_heading(f), fields))
        spent += cost
    return blocks, 0


_OMITTED_NOTE = (
    "{n} further finding(s) are listed in the table above; "
    "details omitted to stay within the ticket size limit."
)

# Distinct from _OMITTED_NOTE, which promises the reader the finding IS
# listed in the table above — true for a detail block dropped by the prose
# budget, false for a row the table cap dropped entirely.
_TABLE_OMITTED_NOTE = (
    "{n} further lower-priority finding(s) on this host are not shown; "
    "the table lists the highest-priority ones to stay within the ticket "
    "size limit."
)


def _esc(value) -> str:
    return html.escape(str(value), quote=True)


def build_content_html(asset_key: str, findings: list) -> str:
    """Build the Ticket ``content`` field (the initial article) as an HTML
    fragment.

    Every interpolated value is escaped — scanner text, component strings
    and LLM prose all land inside markup here.
    """
    n = len(findings)
    parts = [
        "<h2>Vulnerability Summary</h2>",
        f"<p><b>Asset:</b> {_esc(asset_key.replace('|', ' '))} "
        f"&mdash; {n} finding(s) require attention</p>",
        '<table border="1" cellpadding="4" cellspacing="0">',
        "<tr>" + "".join(f"<th>{_esc(h)}</th>" for h in _TABLE_HEADERS) + "</tr>",
    ]
    for r in _table_rows(findings):
        cve_cell = _esc(r["cve"])
        if r["ids"]:
            cve_cell += "<br>" + _esc(", ".join(r["ids"]))
        cells = [
            cve_cell, _esc(r["score"]), _esc(r["severity"]),
            _esc(r["component"]), _esc(r["flags"]),
        ]
        parts.append("<tr>" + "".join(f"<td>{c}</td>" for c in cells) + "</tr>")
    parts.append("</table>")

    blocks, omitted = _detail_blocks(findings)
    if blocks:
        parts.append("<h2>Details</h2>")
    for heading, fields in blocks:
        parts.append(f"<h3>{_esc(heading)}</h3>")
        parts.append("<ul>")
        for label, value in fields:
            parts.append(f"<li><b>{_esc(label)}:</b> {_esc(value)}</li>")
        parts.append("</ul>")
    if omitted:
        parts.append(f"<p><i>{_esc(_OMITTED_NOTE.format(n=omitted))}</i></p>")
    t_omitted = _table_omitted(findings)
    if t_omitted:
        parts.append(f"<p><i>{_esc(_TABLE_OMITTED_NOTE.format(n=t_omitted))}</i></p>")

    parts.append("<p>Generated by Vulnaware. Do not edit this ticket manually.</p>")
    return "".join(parts)


def build_followup_html(asset_key: str, new_findings: list) -> str:
    """HTML body for a followup — only what is new this run.

    Mirrors Znuny's ``build_comment_body``: an update lists just the CVEs
    that triggered this tick, not the whole host again — the full picture
    stays in the ticket's original content and whatever detail an agent has
    since added.
    """
    new_cves = [f.get("cve") or "—" for f in new_findings if f.get("cve")]
    parts = [
        f"<p><b>Vulnaware:</b> {len(new_cves)} new finding(s) on "
        f"{_esc(asset_key.replace('|', ' '))}</p>",
    ]
    if new_cves:
        parts.append("<ul>" + "".join(f"<li>{_esc(cve)}</li>" for cve in new_cves) + "</ul>")
    else:
        parts.append("<p>(no new CVE-identified findings)</p>")
    return "".join(parts)


def _parse_urgency_names(raw: str) -> dict:
    """Parse ``"critical=5,high=4,medium=3,low=2,info=1"`` into a dict of
    severity -> urgency int (1-5). A bare token with no ``=``, or a value
    that isn't an integer in [1, 5], is silently dropped as malformed — an
    operator typo must not block ticket creation, and GLPI's own default
    (Medium, 3) is a reasonable fallback either way.
    """
    out: dict = {}
    for part in (raw or "").split(","):
        part = part.strip()
        if not part or "=" not in part:
            continue
        sev, _, value = part.partition("=")
        sev = sev.strip().lower()
        try:
            urgency = int(value.strip())
        except ValueError:
            continue
        if sev and 1 <= urgency <= 5:
            out[sev] = urgency
    return out


# GLPI's own "Medium" urgency, used whenever urgency_names is empty or
# doesn't cover the batch's severity.
_DEFAULT_URGENCY = 3


def urgency_for(findings: list, urgency_names: str) -> int:
    """The urgency (1-5) to send — never empty. Uses the operator's
    severity=>urgency mapping when it covers this batch's max severity, and
    ``_DEFAULT_URGENCY`` otherwise."""
    mapping = _parse_urgency_names(urgency_names)
    return mapping.get(max_severity(findings), _DEFAULT_URGENCY)


_TYPE_NAMES = {"incident": 1, "request": 2}
_DEFAULT_TYPE = 1  # incident


def type_for(type_name: str) -> int:
    """Map itsm.glpi.type's friendly string to GLPI's integer enum. An
    empty or unrecognised value falls back to Incident (1), the same
    fail-safe direction as _DEFAULT_URGENCY."""
    return _TYPE_NAMES.get((type_name or "").strip().lower(), _DEFAULT_TYPE)


def build_create_payload(
    asset_key: str,
    findings: list,
    *,
    type_name: str,
    urgency_names: str,
    itilcategories_id: Optional[int] = None,
) -> dict:
    """Build the ``POST /Assistance/Ticket`` body.

    Flat object — v2 has no ``{"input": ...}`` wrapper, unlike the legacy
    API. ``entities_id`` is deliberately not a parameter here: it travels as
    the ``GLPI-Entity`` header (the client sets it), not a body field —
    ``Ticket.entity.id`` is server-controlled (read-only) in the live schema.

    No field here is schema-required by GLPI (confirmed live), but every one
    is still sent explicitly — the risk on this platform is a silently
    under-specified, hard-to-find ticket, not a rejection, so nothing is left
    to GLPI's own defaults.
    """
    payload: dict = {
        "name": build_summary(asset_key, findings),
        "content": build_content_html(asset_key, findings),
        "type": type_for(type_name),
        "urgency": urgency_for(findings, urgency_names),
        "external_id": asset_key,
    }
    if itilcategories_id is not None:
        payload["category"] = {"id": itilcategories_id}
    return payload


def build_followup_payload(asset_key: str, new_findings: list) -> dict:
    """Build the ``POST /Assistance/Ticket/{id}/Timeline/Followup`` body.

    No ``itemtype``/``items_id`` — the parent ticket comes from the URL path
    on this API version (unlike the legacy one).

    ``is_private`` is pinned explicitly to ``True`` rather than left unset —
    the underlying application logic (``ITILFollowup::prepareInputForAdd``,
    shared by both API versions) defaults a followup's ``is_private`` to
    ``0`` (public/requester-visible) when omitted on the legacy API path;
    the v2 schema doesn't independently document its own default, so this
    is stated explicitly rather than assumed to match. Vulnaware content is
    remediation detail for internal staff — the same reasoning as every
    sibling platform's visibility flag, but the flag itself is **inverted**
    relative to Znuny's: GLPI's ``is_private`` is *true* = hidden from the
    requester, where Znuny's ``IsVisibleForCustomer`` is *0* = hidden. Both
    land on "hidden from the end customer/requester" — just spelled with
    opposite polarity, which is worth stating plainly here since it is the
    one flag on this platform that reads backwards from its sibling.
    """
    return {
        "content": build_followup_html(asset_key, new_findings),
        "is_private": True,
    }
