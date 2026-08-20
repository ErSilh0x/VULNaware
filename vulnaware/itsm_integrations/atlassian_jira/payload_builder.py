"""Jira payload builder for Vulnaware host-tickets.

Ticket unit = host (asset_key).  One JSM customer request groups all
actionable, unticket'd findings for a single host.

Three description formats, because the two APIs disagree:

  - **wiki markup** — what ``POST /rest/servicedeskapi/request`` takes.
    ``requestFieldValues`` accepts plain text with wiki formatting, never ADF,
    so this is the format every *new* ticket is created with.
  - **ADF** — API v3 / Jira Cloud, used by the platform-API *update* path.
  - **plain text** — API v2 / Jira Server / DC update path.

Pure functions — no DB, no network.
"""
from __future__ import annotations

from typing import Any, Optional

# Jira priority mapping keyed by Vulnaware severity (highest severity wins)
_JIRA_PRIORITY: dict = {
    "critical": "Highest",
    "high":     "High",
    "medium":   "Medium",
    "low":      "Low",
    "info":     "Lowest",
}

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


def jira_priority(severity: str) -> str:
    """Map Vulnaware severity to a Jira priority name."""
    return _JIRA_PRIORITY.get(severity.lower(), "Medium")


def build_summary(asset_key: str, findings: list) -> str:
    """One-line Jira issue summary."""
    n = len(findings)
    sev = max_severity(findings).upper()
    return f"[Vulnaware] {n} vulnerabilit{'y' if n == 1 else 'ies'} on {asset_key.replace("|", " ")} [{sev}]"


# ---------------------------------------------------------------------------
# ADF (Atlassian Document Format) helpers — Jira Cloud v3
# ---------------------------------------------------------------------------

def _adf_text(text: str) -> dict:
    return {"type": "text", "text": text}


def _adf_bold(text: str) -> dict:
    return {"type": "text", "text": text, "marks": [{"type": "strong"}]}


def _adf_paragraph(*inline_nodes) -> dict:
    return {"type": "paragraph", "content": list(inline_nodes)}


def _adf_heading(text: str, level: int = 2) -> dict:
    return {
        "type": "heading",
        "attrs": {"level": level},
        "content": [_adf_text(text)],
    }


def _adf_table(headers: list, rows: list) -> dict:
    """Build an ADF table node.

    A cell value may be a string, or a **list** of strings for a multi-line
    cell — one paragraph per entry.  That is how the identifiers sit under the
    CVE rather than beside it.
    """
    def cell(content, header=False):
        cell_type = "tableHeader" if header else "tableCell"
        lines = content if isinstance(content, (list, tuple)) else [content]
        return {
            "type": cell_type,
            "attrs": {},
            "content": [_adf_paragraph(_adf_text(str(v))) for v in lines],
        }

    header_row = {
        "type": "tableRow",
        "content": [cell(h, header=True) for h in headers],
    }
    data_rows = [
        {
            "type": "tableRow",
            "content": [cell(v) for v in row],
        }
        for row in rows
    ]
    return {
        "type": "table",
        "attrs": {"isNumberColumnEnabled": False, "layout": "default"},
        "content": [header_row] + data_rows,
    }


_TABLE_HEADERS = ["CVE", "Score", "Severity", "Component", "Flags"]

# Every alternate identifier the importer splits off the vuln_id cell, in the
# order they are shown.  All of them are *names for the vulnerability* — the
# same kind of thing as the CVE — which is why they belong under it rather
# than in the Flags column beside the exploitation signals.
_ID_COLUMNS = (
    "bdu_ids", "cwe_ids", "ghsa_ids", "pt_ids",
    "pysec_ids", "vendor_ids", "other_ids",
)

# Per-field caps for the prose fields.  The Telegram card uses 300/200
# (vuln_card.j2) because it is a chat message; a work item is where the
# remediation actually happens, so it carries more.
#
# The description cap is per finding, not global.  Paying for the AI analysis
# out of the description budget is only fair when there *is* an analysis: the
# raw scanner/NVD text is largely what it summarises, so carrying both at full
# length spends _DETAIL_BUDGET twice on the same information.  A finding with
# no stored analysis — every finding on a deployment with ai.enabled false —
# keeps the full cap, because it would otherwise lose detail and get nothing
# back.  The two together are near enough budget-neutral, which keeps the
# number of findings that fit in one ticket where it was.
_MAX_DESCRIPTION_PLAIN = 1200
_MAX_DESCRIPTION_WITH_AI = 700
_MAX_HOW_TO_FIX = 1200
_MAX_PATCH = 600
_MAX_AI_ANALYSIS = 600

# Total prose budget for the detail blocks.  Jira text fields cap at 32 767
# characters; going over means the create fails with HTTP 400, which is worse
# than a shortened ticket.  Detail blocks fill what is left after the overview
# table, highest priority first.  Well under the cap so the ADF encoding's JSON
# overhead still fits.
_DETAIL_BUDGET = 20_000

# The table is capped too.  This comment used to say the overview table "is
# always emitted in full", and _table_rows honoured that literally — but
# _load_all_findings_for_host has no LIMIT either, so a MaxPatrol host with
# several hundred signalled findings rendered a table larger than the entire
# field, the create returned HTTP 400, and that host was never ticketed at all.
# A truncated table naming the worst offenders beats no ticket; the overflow is
# reported through the same _OMITTED_NOTE the detail blocks use.  Sized for the
# densest encoding (ADF, where each cell carries JSON scaffolding) rather than
# plain text.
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
    """Rows for the overview table, highest priority first.

    Returns dicts rather than pre-flattened cells: the CVE cell spans two
    lines and each format expresses that differently (``\\\\`` in wiki markup,
    a second paragraph in ADF).  Both renderers read these same keys, so the
    table an update writes cannot drift from the one a create wrote.

    Capped at ``_MAX_TABLE_ROWS`` — see the constant for why an uncapped table
    could sink the whole ticket.
    """
    return [
        {
            "cve": f.get("cve") or "—",
            "ids": _finding_ids(f),
            "score": f"{float(f.get('priority_score') or 0):.1f}",
            "severity": (f.get("severity") or "?").upper(),
            "component": (f.get("vulnerable_component") or "")[:60] or "—",
            # Exploitation signals only.  Identifiers used to be joined in
            # here too, which made a regulator's BDU id read as a threat
            # signal; they now sit under the CVE where they belong.
            #
            # Comma-delimited, not space: "CISA KEV" contains a space, so a
            # space-joined cell would read as three separate flags.
            "flags": ", ".join(filter(None, [
                # KEV is two facts: CISA's federal catalogue and VulnCheck's
                # broader list. Exploit follows membership of either — that is
                # what "known exploited" means.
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

    Absent fields are skipped entirely rather than rendered empty.  Shared by
    both renderers so the wiki and ADF bodies always show the same fields.

    "AI analysis" comes last and is labelled, deliberately.  Every field above
    it is database fact; this one is model prose, and a reader deciding what to
    patch has to be able to tell which is which.  A finding the enricher has
    not reached has no ``ai_text``, so the filter below drops the field and the
    block renders exactly as it did before the AI layer existed.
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

    Each block is ``(heading, [(label, value), …])``.  Findings arrive sorted
    by priority, so when the budget runs out what survives is what matters
    most; *omitted* is the count the caller notes in the body.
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
    "details omitted to stay within Jira's description limit."
)

# Distinct from _OMITTED_NOTE, which promises the reader the finding is "listed
# in the table above" — true for a detail block dropped by the prose budget,
# false for a row the table cap dropped entirely.  Saying so plainly matters:
# the alternative reading is that the host has only _MAX_TABLE_ROWS findings.
_TABLE_OMITTED_NOTE = (
    "{n} further lower-priority finding(s) on this host are not shown; "
    "the table lists the highest-priority ones to stay within Jira's "
    "description limit."
)


def build_description_adf(asset_key: str, findings: list) -> dict:
    """Build Jira Cloud ADF description doc node (platform-API update path)."""
    rows = [
        # A list makes the ids a second paragraph inside the CVE cell.
        [([r["cve"]] + ([", ".join(r["ids"])] if r["ids"] else [])),
         r["score"], r["severity"], r["component"], r["flags"]]
        for r in _table_rows(findings)
    ]

    content = [
        _adf_heading("Vulnerability Summary", level=2),
        _adf_paragraph(
            _adf_text("Asset: "),
            _adf_bold(asset_key),
            _adf_text(f"  |  {len(findings)} finding(s) require attention"),
        ),
        _adf_table(_TABLE_HEADERS, rows),
    ]

    blocks, omitted = _detail_blocks(findings)
    if blocks:
        content.append(_adf_heading("Details", level=2))
    for heading, fields in blocks:
        content.append(_adf_heading(heading, level=3))
        for label, value in fields:
            content.append(
                _adf_paragraph(_adf_bold(f"{label}: "), _adf_text(value))
            )
    if omitted:
        content.append(_adf_paragraph(_adf_text(_OMITTED_NOTE.format(n=omitted))))
    t_omitted = _table_omitted(findings)
    if t_omitted:
        content.append(
            _adf_paragraph(_adf_text(_TABLE_OMITTED_NOTE.format(n=t_omitted)))
        )

    content.append(
        _adf_paragraph(_adf_text("Generated by Vulnaware. Do not edit this description manually."))
    )
    return {"version": 1, "type": "doc", "content": content}


def build_description_text(asset_key: str, findings: list) -> str:
    """Build plain-text description for Jira Server / DC (API v2)."""
    lines = [
        f"Vulnerability Summary — {asset_key}",
        f"{len(findings)} finding(s) require attention.",
        "",
        f"{'CVE':<20} {'Score':>6}  {'Severity':<10}  Component",
        "-" * 80,
    ]
    for r in _table_rows(findings):
        lines.append(
            f"{r['cve']:<20} {r['score']:>6}  {r['severity']:<10}  {r['component'][:40]}"
        )
        if r["ids"]:
            lines.append(f"{'':<20} {', '.join(r['ids'])}")

    blocks, omitted = _detail_blocks(findings)
    if blocks:
        lines.extend(["", "Details", "-" * 80])
    for heading, fields in blocks:
        lines.append("")
        lines.append(heading)
        for label, value in fields:
            lines.append(f"  {label}: {value}")
    if omitted:
        lines.extend(["", _OMITTED_NOTE.format(n=omitted)])
    t_omitted = _table_omitted(findings)
    if t_omitted:
        lines.extend(["", _TABLE_OMITTED_NOTE.format(n=t_omitted)])

    lines.append("")
    lines.append("Generated by Vulnaware. Do not edit this description manually.")
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# Wiki markup — Jira Service Management create (requestFieldValues)
# ---------------------------------------------------------------------------

def _wiki_inline(value) -> str:
    """Flatten a value onto one line for wiki markup.

    Scanner prose is routinely multi-line; inside a list item a hard return
    would end the item and leave the remainder of a long how_to_fix rendered
    as unlabelled body text.
    """
    text = str(value)
    return " ".join(text.replace("\r\n", "\n").replace("\r", "\n").split("\n")).strip()


def _wiki_cell(value) -> str:
    """Escape a value so it cannot break out of its table cell.

    ``|`` is the column separator and a newline ends the row, so a component
    string like ``libfoo|1.2`` would otherwise silently shift every later
    column one place left.
    """
    return _wiki_inline(value).replace("|", "\\|")


def build_description_wiki(asset_key: str, findings: list) -> str:
    """Build the JSM request description in Jira wiki markup.

    ``requestFieldValues.description`` takes wiki markup, not ADF — so this,
    not :func:`build_description_adf`, is what every new ticket is created
    with.  Same columns, ordering and detail fields as the ADF body, via
    _table_rows and _detail_blocks.
    """
    lines = [
        "h2. Vulnerability Summary",
        # _wiki_inline, not _wiki_cell: this line is not a table row, and
        # asset_key always contains a pipe (name|ip) that must render as one.
        f"*Asset:* {_wiki_inline(asset_key.replace("|", " "))}  |  "
        f"{len(findings)} finding(s) require attention",
        "",
        "||" + "||".join(_TABLE_HEADERS) + "||",
    ]
    for r in _table_rows(findings):
        # r"\\" is wiki markup's forced line break, so the identifiers sit
        # under the CVE inside the one cell.  It is composed *outside*
        # _wiki_cell, whose escaping still applies to each part.
        cve_cell = _wiki_cell(r["cve"])
        if r["ids"]:
            cve_cell += r" \\ " + _wiki_cell(", ".join(r["ids"]))
        cells = [cve_cell] + [
            _wiki_cell(r[k]) for k in ("score", "severity", "component", "flags")
        ]
        lines.append("|" + "|".join(cells) + "|")

    blocks, omitted = _detail_blocks(findings)
    if blocks:
        lines.extend(["", "h2. Details"])
    for heading, fields in blocks:
        lines.extend(["", f"h3. {heading}"])
        for label, value in fields:
            # Newlines flattened: a hard return would end the list item and
            # leave the rest of a multi-line how_to_fix unlabelled.
            lines.append(f"* *{label}:* {_wiki_inline(value)}")
    if omitted:
        lines.extend(["", f"_{_OMITTED_NOTE.format(n=omitted)}_"])
    t_omitted = _table_omitted(findings)
    if t_omitted:
        lines.extend(["", f"_{_TABLE_OMITTED_NOTE.format(n=t_omitted)}_"])

    lines.append("")
    lines.append("Generated by Vulnaware. Do not edit this description manually.")
    return "\n".join(lines)


def build_create_request_payload(
    asset_key: str,
    findings: list,
    *,
    service_desk_id,
    request_type_id,
) -> dict:
    """Build the JSM ``POST /rest/servicedeskapi/request`` body.

    Only ``summary`` and ``description`` are sent.  ``requestFieldValues``
    rejects anything not on the request type's form — "Field 'priority' cannot
    be set. It is not on the appropriate screen, or unknown." — and those two
    are the only fields every request type is guaranteed to carry.  Priority
    and labels are applied afterwards, best-effort, through the platform API
    (see :func:`build_priority_payload`).

    No issue/work type is sent: the request type determines it.
    """
    return {
        "serviceDeskId": str(service_desk_id),
        "requestTypeId": str(request_type_id),
        "requestFieldValues": {
            "summary": build_summary(asset_key, findings),
            "description": build_description_wiki(asset_key, findings),
        },
    }


def build_priority_payload(
    findings: list, *, labels: Optional[list] = None, include_labels: bool = True,
) -> dict:
    """Platform-API PUT body applying priority (and optionally labels).

    Best-effort by design: both fields may be absent from the project's edit
    screen, and neither is worth failing an already-created ticket over — which
    is exactly why they travel in their own request rather than riding along
    with the summary and description.

    ``include_labels`` is False on the *update* path.  Jira replaces the whole
    label array, so re-sending ours on every tick would silently strip any
    label an agent added to the ticket by hand.  The create still sets them.
    """
    fields: dict = {"priority": {"name": jira_priority(max_severity(findings))}}
    if include_labels:
        fields["labels"] = list(labels or []) + ["vulnaware", "vulnerability"]
    return {"fields": fields}


def build_update_payload(
    asset_key: str,
    findings: list,
    *,
    api_version: int = 3,
) -> dict:
    """Build the Jira issue update payload (PUT body).

    Re-generates the description with the current full set of findings.

    **Priority is deliberately not in here.**  Jira rejects an entire PUT when
    any one field is absent from the project's edit screen — "Field 'priority'
    cannot be set. It is not on the appropriate screen, or unknown." — and
    priority commonly is on a JSM project.  Bundling it would mean the summary
    and description silently stop updating on those projects, forever.  It goes
    in its own best-effort request; see :func:`build_priority_payload`, and the
    same reasoning that split it out of the create payload.
    """
    summary = build_summary(asset_key, findings)

    if api_version >= 3:
        description: Any = build_description_adf(asset_key, findings)
    else:
        description = build_description_text(asset_key, findings)

    return {
        "fields": {
            "summary": summary,
            "description": description,
        }
    }


def build_comment_text(new_cves: list) -> str:
    """Comment body noting newly added CVEs on an existing ticket.

    Plain text, not ADF: comments go through the Service Desk API, which takes
    wiki markup at every platform api_version.
    """
    cve_list = ", ".join(new_cves) if new_cves else "—"
    return f"Vulnaware update: New CVEs added: {cve_list}"
