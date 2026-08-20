"""Finding actions — the vulnerability card's buttons.

GET  /finding/<fp>/delete/confirm    → confirmation page for the delete below
POST /finding/<fp>/delete            → dismiss + delete the finding
POST /finding/<fp>/notify/telegram   → send this card now
POST /finding/<fp>/notify/email      → send this finding as a digest now
POST /finding/<fp>/itsm              → create/update this finding's HOST ticket

These are the only state-mutating routes on the dashboard besides login and
logout.  Three things hold them together:

* **CSRF** is already enforced on every POST by the ``before_request`` hook in
  ``app.py``; each form carries the hidden ``csrf_token`` the way the logout
  form in ``base.html`` does.  Nothing extra is wired here.
* **Manual overrides the signal gate.**  The scheduled path only sends
  findings carrying an exploitation signal.  These do not check that: the
  dashboard lists untagged findings so a human can judge them, and a button
  that refuses on exactly those has little purpose.  Every action is audited
  with the operator's username so the override is on record.
* **POST-redirect-GET.**  There is no Flask ``secret_key`` and no ``flash()``
  — the app uses its own DB-backed sessions — so the redirect carries a short
  *result code* which the card template maps to a message.  Codes are a fixed
  set; no request text is ever echoed back.
"""
from __future__ import annotations

import logging

from flask import Blueprint, abort, g, redirect, render_template, url_for

from vulnaware.dashboard.auth import require_auth

log = logging.getLogger("vulnaware.dashboard.actions")
bp = Blueprint("actions", __name__)

# Every outcome code a route here can put in the redirect.  templates/_macros.html
# maps each to a message; a parity test asserts the two agree in both directions,
# so an unmapped code fails the suite instead of rendering a blank page.
RESULT_CODES = frozenset({
    "tg_sent", "tg_disabled", "tg_unconfigured", "tg_failed",
    "email_sent", "email_disabled", "email_unconfigured", "email_failed",
    "itsm_sent", "itsm_disabled", "itsm_unconfigured", "itsm_resolve_failed",
    "itsm_failed", "itsm_linked", "itsm_ambiguous",
    "deleted", "delete_failed",
    # Returned by all three dispatch methods when the finding disappears between
    # the route's existence check and the send.
    "not_found",
})


def _back(identity_fp: str, code: str):
    """POST-redirect-GET to the card, carrying the outcome."""
    return redirect(url_for("vuln_card.detail", identity_fp=identity_fp, r=code))


def _finding_exists(identity_fp: str) -> bool:
    from sqlalchemy import text
    return g.db.execute(
        text("SELECT 1 FROM all_findings WHERE identity_fp = :fp"),
        {"fp": identity_fp},
    ).first() is not None


@bp.route("/finding/<identity_fp>/notify/telegram", methods=["POST"])
@require_auth
def notify_telegram(identity_fp: str):
    if not _finding_exists(identity_fp):
        abort(404)
    from vulnaware.notification.dispatcher import NotificationDispatcher
    d = NotificationDispatcher(g.db, g.app_settings)
    try:
        code = d.send_telegram_now(identity_fp, g.username)
    except Exception:                              # never 500 the card
        log.exception("manual telegram send failed for %s", identity_fp)
        g.db.rollback()
        code = "tg_failed"
    return _back(identity_fp, code)


@bp.route("/finding/<identity_fp>/notify/email", methods=["POST"])
@require_auth
def notify_email(identity_fp: str):
    if not _finding_exists(identity_fp):
        abort(404)
    from vulnaware.notification.dispatcher import NotificationDispatcher
    d = NotificationDispatcher(g.db, g.app_settings)
    try:
        code = d.send_email_now(identity_fp, g.username)
    except Exception:
        log.exception("manual email send failed for %s", identity_fp)
        g.db.rollback()
        code = "email_failed"
    return _back(identity_fp, code)


@bp.route("/finding/<identity_fp>/itsm", methods=["POST"])
@require_auth
def push_itsm(identity_fp: str):
    if not _finding_exists(identity_fp):
        abort(404)
    from vulnaware.itsm_integrations import get_dispatcher
    d, err = get_dispatcher(g.db, g.app_settings)
    if err:
        return _back(identity_fp, "itsm_ambiguous")
    if d is None:
        return _back(identity_fp, "itsm_disabled")
    try:
        code = d.push_host_now(identity_fp, g.username)
    except Exception:
        log.exception("manual ITSM push failed for %s", identity_fp)
        g.db.rollback()
        code = "itsm_failed"
    return _back(identity_fp, code)


@bp.route("/finding/<identity_fp>/delete/confirm")
@require_auth
def confirm_delete(identity_fp: str):
    """Confirmation page for the destructive route below.

    A server-rendered step rather than a javascript ``confirm()``: the app
    sends ``script-src 'none'`` (dashboard/app.py), which blocks inline event
    handlers, so an ``onsubmit`` guard would never fire and one click would
    delete the row.  This also gives somewhere to say what deleting an already
    ticketed finding does — which is the part an analyst cannot see from the
    card.

    GET, so no CSRF token is needed to reach it; the POST it submits to still
    requires one.
    """
    from sqlalchemy import text

    row = g.db.execute(
        text("""
            SELECT f.identity_fp, f.cve, f.asset_key, f.severity,
                   f.vulnerable_component,
                   COALESCE(fs.telegram_sent, false) AS telegram_sent,
                   COALESCE(fs.email_sent, false)    AS email_sent,
                   COALESCE(fs.itsm_sent, false)     AS itsm_sent,
                   fs.ticket_id, fs.ticket_ref
            FROM all_findings f
            LEFT JOIN finding_state fs ON f.identity_fp = fs.identity_fp
            WHERE f.identity_fp = :fp
        """),
        {"fp": identity_fp},
    ).mappings().first()
    if row is None:
        abort(404)

    return render_template(
        "confirm_delete.html",
        f=dict(row),
        csrf_token=g.csrf_token,
        username=g.username,
    )


@bp.route("/finding/<identity_fp>/delete", methods=["POST"])
@require_auth
def delete(identity_fp: str):
    """Dismiss and delete the finding.

    The dismissal is what makes the deletion stick: the scanner import runs
    every few minutes and would otherwise re-insert the row on the next tick.
    It records the finding's *content hash*, so the suppression lasts only
    while the finding stays as it is — see migration 0011.

    finding_priority, finding_state and finding_ai_text are deleted explicitly:
    their ON DELETE CASCADE went away with the foreign key onto findings,
    because a finding now lives in either ``findings`` or ``manual_review``
    (see migration 0012).
    The audit entry is written first and has no FK, so the record of the
    deletion outlives the record deleted.
    """
    from sqlalchemy import text

    # findings.content_hash, not the finding_state mirror: this column is the
    # authoritative "what the finding looks like right now" and is NOT NULL,
    # and it is what the importer compares against.  COALESCE onto the mirror
    # would prefer a value that only tracks notification bookkeeping — and
    # COALESCE does not fall back on '', so an empty mirror would write a
    # dismissal that matches nothing and the finding would return on the very
    # next import tick.
    row = g.db.execute(
        text("""
            SELECT f.identity_fp, f.cve, f.asset_key, f.content_hash,
                   f.is_bdu_only
            FROM all_findings f
            WHERE f.identity_fp = :fp
        """),
        {"fp": identity_fp},
    ).mappings().first()
    if row is None:
        abort(404)

    try:
        g.db.execute(
            text("""
                INSERT INTO audit_log (identity_fp, actor, action, message)
                VALUES (:fp, :actor, 'dismissed', :msg)
            """),
            {
                "fp": identity_fp, "actor": g.username,
                "msg": f"deleted from dashboard: {row['cve'] or '—'} on {row['asset_key']}",
            },
        )
        g.db.execute(
            text("""
                INSERT INTO dismissed_findings
                    (identity_fp, content_hash, dismissed_by)
                VALUES (:fp, :ch, :by)
                ON CONFLICT (identity_fp) DO UPDATE
                SET content_hash = :ch, dismissed_by = :by, dismissed_at = now()
            """),
            {"fp": identity_fp, "ch": row["content_hash"], "by": g.username},
        )
        # The view is not deletable — go to whichever base table owns the row.
        owner = "manual_review" if row["is_bdu_only"] else "findings"
        g.db.execute(
            text(f"DELETE FROM {owner} WHERE identity_fp = :fp"),
            {"fp": identity_fp},
        )
        for child in ("finding_state", "finding_priority", "finding_ai_text"):
            g.db.execute(
                text(f"DELETE FROM {child} WHERE identity_fp = :fp"),
                {"fp": identity_fp},
            )
        g.db.commit()
    except Exception:
        log.exception("delete failed for %s", identity_fp)
        g.db.rollback()
        return _back(identity_fp, "delete_failed")

    log.info(
        "dashboard: %s deleted finding %s (%s on %s)",
        g.username, identity_fp[:12], row["cve"], row["asset_key"],
    )
    # The card is gone, so return to the list rather than a 404.
    return redirect(url_for("findings.index", r="deleted"))
