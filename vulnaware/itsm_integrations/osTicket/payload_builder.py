"""osTicket payload builder for Vulnaware host-tickets.

Ticket unit = host (asset_key), same convention as Jira.  osTicket's REST API
is create-only (see ``client.py``), so there is exactly one description
format: an HTML body sent as an RFC 2397 data URI in the ``message`` field —
osTicket has no ADF or wiki-markup equivalent.

**Charset matters.**  ``message`` must be sent as
``data:text/html;charset=utf-8,<html>`` with the charset spelled out.  Without
it, osTicket's ``Format::parseRfc2397`` defaults to ``iso-8859-1`` and
transcodes the body through it — silently mangling any non-ASCII byte, which
matters directly here because ``ai.language: ru`` routinely puts Cyrillic
prose in ticket bodies (``3rdResources/ITSMs/osTicket/include/class.format.php:1027-1038``).

Self-contained: this module intentionally duplicates the small, genuinely
shared slice of ``atlassian_jira/payload_builder.py`` — severity ranking, the
identifier columns, the prose budget constants — rather than importing from
``atlassian_jira/``.  Same standing decision as ``vuln_scanners/Nessus/``
versus ``MaxpatrolVM/``: two independently correct renderers beat one shared
one bent to fit both APIs, and a parity test
(``tests/test_itsm_osticket.py``) keeps the duplicated pieces from drifting
apart.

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


def build_subject(asset_key: str, findings: list) -> str:
    """One-line ticket subject."""
    n = len(findings)
    sev = max_severity(findings).upper()
    return f"[Vulnaware] {n} vulnerabilit{'y' if n == 1 else 'ies'} on {asset_key.replace('|', ' ')} [{sev}]"


_TABLE_HEADERS = ["CVE", "Score", "Severity", "Component", "Flags"]

# Every alternate identifier the importer splits off the vuln_id cell, in the
# order they are shown — same set and ordering as Jira's builder, so the two
# platforms never disagree about what counts as "an identifier" for a given
# finding. See atlassian_jira/payload_builder.py for the full reasoning.
_ID_COLUMNS = (
    "bdu_ids", "cwe_ids", "ghsa_ids", "pt_ids",
    "pysec_ids", "vendor_ids", "other_ids",
)

# Per-field caps for the prose fields — same values as Jira's builder; the
# reasoning (AI analysis and raw description overlap, so a finding carrying
# both spends the description budget once, not twice) is identical here.
_MAX_DESCRIPTION_PLAIN = 1200
_MAX_DESCRIPTION_WITH_AI = 700
_MAX_HOW_TO_FIX = 1200
_MAX_PATCH = 600
_MAX_AI_ANALYSIS = 600

# Total prose budget for the detail blocks, measured the same way Jira's
# builder measures it — raw label+value text length, not the rendered HTML —
# so this is a conservative under-count of the real body size (HTML markup
# and entity-escaping both add overhead on top of it).  That undercount errs
# safe: it can only trigger truncation earlier than the rendered size would
# strictly require, never later.  Smaller than Jira's 20_000 specifically to
# leave headroom for that gap: osTicket's `message` thread-entry column is
# less generous than a Jira text field (32 767 chars), and an oversized body
# fails the create outright, same failure mode _MAX_TABLE_ROWS documents for
# Jira.
_DETAIL_BUDGET = 12_000

# The table is capped too, for the same reason as Jira's: an uncapped table
# on a host with hundreds of signalled findings can alone exceed the body
# limit, and a truncated table naming the worst offenders beats no ticket at
# all.  The overflow is reported through _TABLE_OMITTED_NOTE below.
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
    values.  HTML-escaping happens once, at render time, in
    :func:`build_message_html` — keeping it out of here means a future
    consumer of these rows (a text-only rendering, a test) is never handed
    values that have already been mangled for one specific output format.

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
            # here, so a regulator's BDU id never reads as a threat signal.
            # Comma-delimited, not space: "CISA KEV" contains a space.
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
    as Jira's builder: everything above it is database fact, this one is
    model prose, and a reader deciding what to patch must be able to tell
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

    Each block is ``(heading, [(label, value), …])``.  Findings arrive sorted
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


def build_message_html(asset_key: str, findings: list) -> str:
    """Build the ticket body as an HTML fragment.

    Every interpolated value is escaped — scanner text, component strings and
    LLM prose all land inside markup here, and osTicket sanitising
    server-side too is not a reason to skip escaping the table: a component
    string like ``libfoo<b>`` must not be able to shift or style a cell.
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
        # <br> is deliberately unescaped markup, composed *after* escaping
        # the CVE and the identifier list separately — same shape as Jira's
        # wiki r"\\" forced break, just HTML's equivalent.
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


def _parse_priority_ids(raw: str) -> dict:
    """Parse ``"critical=4,high=3,medium=2,low=1,info=1"`` into a dict.

    Malformed entries are dropped rather than raised on: a stray comma, a
    non-numeric id, or a non-positive one (osTicket priority ids are
    positive-integer primary keys, so 0 or negative can never match a real
    row) in an operator-edited config must not block ticket creation
    outright, and no priorityId is a valid, accepted payload (osTicket then
    applies its own default).
    """
    out: dict = {}
    for part in (raw or "").split(","):
        part = part.strip()
        if not part or "=" not in part:
            continue
        sev, _, pid = part.partition("=")
        sev = sev.strip().lower()
        try:
            pid_int = int(pid.strip())
        except ValueError:
            continue
        if pid_int > 0:
            out[sev] = pid_int
    return out


def _priority_id_for(findings: list, raw: str) -> Optional[int]:
    mapping = _parse_priority_ids(raw)
    if not mapping:
        return None
    return mapping.get(max_severity(findings))


def build_create_payload(
    asset_key: str,
    findings: list,
    *,
    name: str,
    email: str,
    topic_id: Optional[str] = None,
    priority_ids: str = "",
) -> dict:
    """Build the ``POST /api/http.php/tickets.json`` body.

    Sends only keys osTicket's request-structure whitelist accepts
    (``3rdResources/ITSMs/osTicket/include/api.tickets.php:11-65``) — an
    unrecognised key is a fatal 400.  ``topicId`` / ``priorityId`` are
    included only when configured; sending a priorityId that does not exist
    on the target install is a worse failure than sending none, and severity
    is already in the subject regardless.
    """
    payload: dict = {
        "alert": True,
        "autorespond": True,
        "source": "API",
        "name": name,
        "email": email,
        "subject": build_subject(asset_key, findings),
        "message": "data:text/html;charset=utf-8," + build_message_html(asset_key, findings),
    }
    if topic_id:
        try:
            payload["topicId"] = int(topic_id)
        except (TypeError, ValueError):
            pass
    priority_id = _priority_id_for(findings, priority_ids)
    if priority_id is not None:
        payload["priorityId"] = priority_id
    return payload
