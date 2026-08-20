"""Znuny payload builder for Vulnaware host-tickets.

Ticket unit = host (asset_key), same convention as Jira and osTicket. Znuny's
``TicketCreate``/``TicketUpdate`` article body has no markup dialect of its
own (no wiki markup, no ADF) — it is sent as plain text with
``MimeType: text/plain``, ``Charset: utf-8``.

Self-contained: this module intentionally duplicates the small, genuinely
shared slice of ``atlassian_jira/payload_builder.py`` — severity ranking, the
identifier columns, the prose budget constants — rather than importing from
``atlassian_jira/`` or ``osTicket/``. Same standing decision as
``vuln_scanners/Nessus/`` versus ``MaxpatrolVM/``: two independently correct
renderers beat one shared one bent to fit a third API, and a parity test
(``tests/test_itsm_znuny.py``) keeps the duplicated pieces from drifting
apart.

Pure functions — no DB, no network.
"""
from __future__ import annotations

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
    """One-line ticket title / article subject."""
    n = len(findings)
    sev = max_severity(findings).upper()
    return f"[Vulnaware] {n} vulnerabilit{'y' if n == 1 else 'ies'} on {asset_key.replace('|', ' ')} [{sev}]"


_TABLE_HEADERS = ["CVE", "Score", "Severity", "Component", "Flags"]

# Every alternate identifier the importer splits off the vuln_id cell, in the
# order they are shown — same set and ordering as Jira's and osTicket's
# builders, so no platform disagrees about what counts as "an identifier"
# for a given finding. See atlassian_jira/payload_builder.py for the full
# reasoning.
_ID_COLUMNS = (
    "bdu_ids", "cwe_ids", "ghsa_ids", "pt_ids",
    "pysec_ids", "vendor_ids", "other_ids",
)

# Per-field caps for the prose fields — same values as Jira's and osTicket's
# builders; the reasoning (AI analysis and raw description overlap, so a
# finding carrying both spends the description budget once, not twice) is
# identical here.
_MAX_DESCRIPTION_PLAIN = 1200
_MAX_DESCRIPTION_WITH_AI = 700
_MAX_HOW_TO_FIX = 1200
_MAX_PATCH = 600
_MAX_AI_ANALYSIS = 600

# Total prose budget for the detail blocks. Znuny's article Body is a Text
# column with no documented hard cap as tight as Jira's 32 767, but an
# unbounded body is still a bad ticket to read and a risk on whatever the
# DB column actually is — same conservative sizing as osTicket's 12_000.
_DETAIL_BUDGET = 12_000

# The table is capped too, for the same reason as Jira's and osTicket's: an
# uncapped table on a host with hundreds of signalled findings can alone
# blow the body past anything reasonable, and a truncated table naming the
# worst offenders beats no ticket at all. Overflow is reported through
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
    """Rows for the overview table, highest priority first.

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
    as Jira's and osTicket's builders: everything above it is database fact,
    this one is model prose, and a reader deciding what to patch must be
    able to tell which is which.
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


def _render_table(findings: list) -> list:
    """Plain-text table lines. No HTML/markup dialect exists for Znuny
    article bodies, so this is fixed-width-ish text, not markup."""
    lines = [" | ".join(_TABLE_HEADERS)]
    for r in _table_rows(findings):
        cve_cell = r["cve"]
        if r["ids"]:
            cve_cell += " (" + ", ".join(r["ids"]) + ")"
        lines.append(" | ".join([
            cve_cell, r["score"], r["severity"], r["component"], r["flags"],
        ]))
    return lines


def _render_body(asset_key: str, findings: list) -> str:
    """The full plain-text article body: summary + table + detail blocks."""
    n = len(findings)
    parts = [
        "Vulnerability Summary",
        f"Asset: {asset_key.replace('|', ' ')} — {n} finding(s) require attention",
        "",
        *_render_table(findings),
    ]

    blocks, omitted = _detail_blocks(findings)
    if blocks:
        parts += ["", "Details"]
    for heading, fields in blocks:
        parts += ["", heading]
        for label, value in fields:
            parts.append(f"  {label}: {value}")
    if omitted:
        parts += ["", _OMITTED_NOTE.format(n=omitted)]
    t_omitted = _table_omitted(findings)
    if t_omitted:
        parts += ["", _TABLE_OMITTED_NOTE.format(n=t_omitted)]

    parts += ["", "Generated by Vulnaware. Do not edit this ticket manually."]
    return "\n".join(parts)


def build_article_body(asset_key: str, findings: list) -> str:
    """Plain-text article body for a new ticket — the whole overview + detail."""
    return _render_body(asset_key, findings)


def build_comment_body(asset_key: str, new_findings: list) -> str:
    """Plain-text article body for an update — only what is new this run.

    Mirrors Jira's ``build_comment_text``/add-comment step and osTicket's
    (nonexistent, since it never updates) equivalent: an update article lists
    just the CVEs that triggered this tick, not the whole host again — the
    full picture stays in the original create article and whatever detail an
    agent has since added.
    """
    new_cves = [f.get("cve") or "—" for f in new_findings if f.get("cve")]
    lines = [
        f"Vulnaware: {len(new_cves)} new finding(s) on "
        f"{asset_key.replace('|', ' ')}",
        "",
    ]
    lines += [f"- {cve}" for cve in new_cves] or ["(no new CVE-identified findings)"]
    return "\n".join(lines)


def _parse_priority_names(raw: str) -> dict:
    """Parse ``"critical=4 high,high=4 high,medium=3 normal"`` into a dict.

    Unlike osTicket's ``priority_ids`` (numeric primary keys), Znuny's
    ``Priority`` field is a **name** — e.g. ``"3 normal"`` — so the value
    half is taken verbatim rather than parsed as an int. A bare token with no
    ``=`` is silently dropped as malformed, same rule as osTicket's
    ``priority_ids``: an operator typo must not block ticket creation.
    """
    out: dict = {}
    for part in (raw or "").split(","):
        part = part.strip()
        if not part or "=" not in part:
            continue
        sev, _, name = part.partition("=")
        sev = sev.strip().lower()
        name = name.strip()
        if sev and name:
            out[sev] = name
    return out


# Fallback Znuny Priority name, used whenever priority_names is empty or
# doesn't cover the batch's severity. Priority is, like CustomerUser,
# unconditionally required by Znuny's own TicketCreate._CheckTicket
# ("Ticket->PriorityID or Ticket->Priority parameter is required!") —
# omitting it is not a valid, Znuny-defaulted payload, despite what an
# earlier version of this comment claimed. "3 normal" is one of Znuny's
# stock seeded priority names (scripts/database/initial_insert.*.sql),
# same trust level as the "Raw" queue / "new" state defaults elsewhere in
# this integration — guaranteed on a fresh install, not guaranteed if an
# admin has renamed/removed the stock priorities.
_DEFAULT_PRIORITY = "3 normal"


def priority_for(findings: list, priority_names: str) -> str:
    """The Priority name to send — never empty. Uses the operator's
    severity=>name mapping when it covers this batch's max severity, and
    ``_DEFAULT_PRIORITY`` otherwise (empty ``priority_names``, or a severity
    the mapping doesn't mention)."""
    mapping = _parse_priority_names(priority_names)
    return mapping.get(max_severity(findings)) or _DEFAULT_PRIORITY


def build_create_payload(
    asset_key: str,
    findings: list,
    *,
    queue: str,
    state: str,
    customer_user: str,
    priority: str,
    type_: str = "",
) -> dict:
    """Build the ``POST /Ticket`` (TicketCreate) body.

    ``Subject``, ``Body`` and ``AutoResponseType`` are all mandatory on
    Znuny's side despite the upstream POD marking the last one optional —
    ``Kernel/GenericInterface/Operation/Ticket/TicketCreate.pm``'s
    ``_CheckArticle`` rejects the create without it. ``MimeType`` +
    ``Charset`` are supplied together rather than a single ``ContentType``,
    which is the other option Znuny accepts.

    ``CustomerUser`` is **required, not optional**, despite the upstream POD
    reading otherwise — ``TicketCreate.pm``'s ``_CheckTicket`` rejects the
    create outright without it (``for my $Needed (qw(Title CustomerUser))``),
    unconditionally, unlike ``Type`` which is only required when the target
    instance has the ``Ticket::Type`` SysConfig option turned on. It does
    *not* need to be a real registered Znuny customer — ``ValidateCustomer``
    falls back to accepting any syntactically valid email address when no
    matching customer record exists (see ``Common.pm``'s ``ValidateCustomer``/
    ``ValidateFrom``). No default here: the caller (the dispatcher) gates on
    it being configured before this is ever called, same as ``queue``/
    ``state``.

    ``IsVisibleForCustomer`` is pinned to ``0`` explicitly: Znuny's
    ``TicketCreate.pm`` defaults it to **1** (customer-portal visible) when
    omitted, which would expose raw vulnerability detail to a customer login
    — the wrong default for a ticket whose entire content is remediation
    detail for internal staff.

    ``Priority`` is **also required, not optional** — the same
    ``_CheckTicket`` rejects the create without ``PriorityID``/``Priority``
    just as it does for ``CustomerUser``, unconditionally. ``priority_for()``
    below never returns empty (it falls back to ``_DEFAULT_PRIORITY``), so
    this is always a real value by the time it gets here — see there for why.

    ``UserLogin``/``Password`` are injected by the client, not here.
    """
    ticket: dict = {
        "Title": build_summary(asset_key, findings),
        "Queue": queue,
        "State": state,
        "CustomerUser": customer_user,
        "Priority": priority,
    }
    if type_:
        ticket["Type"] = type_

    return {
        "Ticket": ticket,
        "Article": {
            "Subject": build_summary(asset_key, findings),
            "Body": build_article_body(asset_key, findings),
            "MimeType": "text/plain",
            "Charset": "utf-8",
            "AutoResponseType": "auto reply",
            "IsVisibleForCustomer": 0,
        },
    }


def build_update_payload(asset_key: str, new_findings: list) -> dict:
    """Build the ``PATCH /Ticket/{TicketID}`` (TicketUpdate) body.

    Article only — no ``Ticket`` block — so queue/state/priority an agent has
    since changed by hand are left untouched. Appends a new article rather
    than rebuilding the whole description, unlike Jira: Znuny's PATCH has no
    "replace the description" concept, only "add an article to the thread".
    """
    return {
        "Article": {
            "Subject": build_summary(asset_key, new_findings),
            "Body": build_comment_body(asset_key, new_findings),
            "MimeType": "text/plain",
            "Charset": "utf-8",
            "AutoResponseType": "auto reply",
            "IsVisibleForCustomer": 0,
        },
    }
