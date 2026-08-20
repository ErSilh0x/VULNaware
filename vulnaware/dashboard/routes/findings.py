"""Findings table route — main dashboard view.

GET / → paginated, searchable, sortable table of scope-eligible findings.

Query parameters:
  q    — full-text search (CVE, IP, FQDN, hostname, BDU)
  page — page number (1-based, default 1)
  sort — column key from _SORT_COLUMNS (default "score")
  dir  — "asc" or "desc" (default "desc")
"""
from __future__ import annotations

import logging
from math import ceil

from flask import Blueprint, g, render_template, request

from vulnaware.dashboard.auth import require_auth

log = logging.getLogger("vulnaware.dashboard.findings")
bp = Blueprint("findings", __name__)

_PAGE_SIZE = 25
# Ceiling on the requested page.  max(1, ...) bounds only the floor, so a
# hostile ?page= produced an OFFSET past bigint: psycopg then adapts it as
# numeric and Postgres raises DataError, which classify_exception does not
# treat as a setup problem — an unhandled 500.  index() still clamps down to
# the real last page; this only keeps that *first* query representable.
_MAX_PAGE = 1_000_000

# ORDER BY cannot be parameterised — the column has to be interpolated into the
# SQL string — so the request never supplies it.  It supplies a *key*, and only
# a key present here maps to a fragment; anything else falls back to the
# default.  Nothing from the query string reaches the statement.
_SORT_COLUMNS = {
    "cve": "f.cve",
    "score": "fp.priority_score",
    # Severity is ranked, not alphabetical: as text 'critical' sorts above
    # 'high' by luck and 'low' above 'medium' by accident, so a "sort by
    # severity" click would produce a plausible-looking wrong order.
    "severity": (
        "CASE lower(f.severity)"
        " WHEN 'critical' THEN 5 WHEN 'high' THEN 4 WHEN 'medium' THEN 3"
        " WHEN 'low' THEN 2 WHEN 'info' THEN 1 ELSE 0 END"
    ),
    "asset": "f.asset_key",
    "component": "f.vulnerable_component",
    "cvss": "fp.cvss_score",
    "notified": "COALESCE(fs.telegram_sent, false) OR COALESCE(fs.email_sent, false)",
    "first_seen": "f.first_seen",
}
_DEFAULT_SORT = "score"
_DEFAULT_DIR = "desc"


def _order_by(sort: str, direction: str) -> str:
    """Build the ORDER BY clause from whitelisted parts only.

    The trailing identity_fp is not decoration: priority_score already ties
    constantly and a severity sort ties in the thousands, and Postgres gives no
    stable order for equal keys across two separate queries.  Without a unique
    final key, paging shows one row twice and skips another.
    """
    column = _SORT_COLUMNS.get(sort, _SORT_COLUMNS[_DEFAULT_SORT])
    sql_dir = "ASC" if direction == "asc" else "DESC"
    return f"{column} {sql_dir} NULLS LAST, f.identity_fp"


def _sort_params():
    """The active (sort, dir), each normalised to a known value."""
    sort = request.args.get("sort", _DEFAULT_SORT)
    if sort not in _SORT_COLUMNS:
        sort = _DEFAULT_SORT
    direction = request.args.get("dir", _DEFAULT_DIR)
    if direction not in ("asc", "desc"):
        direction = _DEFAULT_DIR
    return sort, direction


def _page_arg() -> int:
    """The requested page, clamped to a sane range.

    The ceiling is the point: index() re-clamps to the real last page, but only
    after the first query has already run with whatever was asked for.
    """
    try:
        page = int(request.args.get("page", 1))
    except (TypeError, ValueError):
        return 1
    return min(_MAX_PAGE, max(1, page))


def _like_pattern(q: str) -> str:
    """Wrap *q* as a contains-pattern, escaping LIKE metacharacters.

    Without this a query containing % or _ silently over-matches ("10.0.0_1"
    would match "10.0.0X1").  Paired with ``ESCAPE '\\'`` on every ILIKE below.
    """
    escaped = q.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
    return f"%{escaped}%"


@bp.route("/")
@require_auth
def index():
    q = (request.args.get("q") or "").strip()
    page = _page_arg()
    sort, direction = _sort_params()

    rows, total = _query_findings(q, page, sort, direction)
    total_pages = max(1, ceil(total / _PAGE_SIZE))
    if page > total_pages:
        # Out-of-range page (stale link, shrunk result set): the empty
        # result would hide the pagination nav — nested in the template's
        # `{% if findings %}` — leaving the user stranded.  Clamp and
        # re-query (rare path, so the double query is fine).
        page = total_pages
        rows, total = _query_findings(q, page, sort, direction)

    return render_template(
        "findings.html",
        findings=rows,
        query=q,
        page=page,
        total_pages=total_pages,
        total_count=total,
        page_size=_PAGE_SIZE,
        sort=sort,
        dir=direction,
        # Outcome of the delete action, which lands here rather than on the
        # card it just removed.  Same fixed-code contract as the vuln card:
        # the template maps the code to a message, so nothing from the query
        # string reaches the page.
        result_code=request.args.get("r"),
        csrf_token=g.csrf_token,
        username=g.username,
    )


def _query_findings(q: str, page: int, sort: str = _DEFAULT_SORT,
                    direction: str = _DEFAULT_DIR):
    from sqlalchemy import text
    offset = (page - 1) * _PAGE_SIZE
    order_by = _order_by(sort, direction)

    if q:
        like = _like_pattern(q)
        count_sql = text(r"""
            SELECT COUNT(*) FROM all_findings f
            JOIN finding_priority fp ON f.identity_fp = fp.identity_fp
            WHERE fp.scope_eligible = true
              AND (
                f.cve ILIKE :q ESCAPE '\'
                OR f.ip ILIKE :q ESCAPE '\'
                OR f.fqdn ILIKE :q ESCAPE '\'
                OR f.hostname ILIKE :q ESCAPE '\'
                OR f.identity_fp = :exact
                OR EXISTS (
                    SELECT 1 FROM unnest(f.bdu_ids) AS b
                     WHERE b ILIKE :q ESCAPE '\'
                )
              )
        """)
        data_sql = text(rf"""
            SELECT
                f.identity_fp, f.cve, f.asset_key, f.ip, f.hostname, f.fqdn,
                f.severity, f.vulnerable_component, f.status,
                f.first_seen, f.last_seen, f.bdu_ids, f.is_bdu_only,
                fp.priority_score, fp.is_kev, fp.is_trending, fp.kev_sources,
                fp.known_ransomware, fp.has_exploit,
                fp.cvss_score, fp.cvss_version, fp.cvss_source,
                fp.stale_feeds, fp.scored_at,
                COALESCE(fs.telegram_sent, false) AS telegram_sent,
                COALESCE(fs.email_sent, false)    AS email_sent,
                COALESCE(fs.itsm_sent, false)     AS itsm_sent,
                fs.ticket_id, fs.ticket_ref
            FROM all_findings f
            JOIN finding_priority fp ON f.identity_fp = fp.identity_fp
            LEFT JOIN finding_state fs ON f.identity_fp = fs.identity_fp
            WHERE fp.scope_eligible = true
              AND (
                f.cve ILIKE :q ESCAPE '\'
                OR f.ip ILIKE :q ESCAPE '\'
                OR f.fqdn ILIKE :q ESCAPE '\'
                OR f.hostname ILIKE :q ESCAPE '\'
                OR f.identity_fp = :exact
                OR EXISTS (
                    SELECT 1 FROM unnest(f.bdu_ids) AS b
                     WHERE b ILIKE :q ESCAPE '\'
                )
              )
            ORDER BY {order_by}
            LIMIT :lim OFFSET :off
        """)
        params = {"q": like, "exact": q, "lim": _PAGE_SIZE, "off": offset}
    else:
        count_sql = text("""
            SELECT COUNT(*) FROM all_findings f
            JOIN finding_priority fp ON f.identity_fp = fp.identity_fp
            WHERE fp.scope_eligible = true
        """)
        data_sql = text(f"""
            SELECT
                f.identity_fp, f.cve, f.asset_key, f.ip, f.hostname, f.fqdn,
                f.severity, f.vulnerable_component, f.status,
                f.first_seen, f.last_seen, f.bdu_ids, f.is_bdu_only,
                fp.priority_score, fp.is_kev, fp.is_trending, fp.kev_sources,
                fp.known_ransomware, fp.has_exploit,
                fp.cvss_score, fp.cvss_version, fp.cvss_source,
                fp.stale_feeds, fp.scored_at,
                COALESCE(fs.telegram_sent, false) AS telegram_sent,
                COALESCE(fs.email_sent, false)    AS email_sent,
                COALESCE(fs.itsm_sent, false)     AS itsm_sent,
                fs.ticket_id, fs.ticket_ref
            FROM all_findings f
            JOIN finding_priority fp ON f.identity_fp = fp.identity_fp
            LEFT JOIN finding_state fs ON f.identity_fp = fs.identity_fp
            WHERE fp.scope_eligible = true
            -- _order_by() always appends the identity_fp tiebreaker; see the
            -- reasoning there.
            ORDER BY {order_by}
            LIMIT :lim OFFSET :off
        """)
        params = {"lim": _PAGE_SIZE, "off": offset}

    total = g.db.execute(count_sql, params if q else {}).scalar() or 0
    rows = [dict(r) for r in g.db.execute(data_sql, params).mappings().all()]
    return rows, total
