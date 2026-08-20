"""Login / logout routes.

GET  /login   → render login form
POST /login   → verify credentials → set session cookie → redirect /
POST /logout  → delete session → clear cookie → redirect /login
"""
from __future__ import annotations

import logging

from flask import (
    Blueprint,
    g,
    make_response,
    redirect,
    render_template,
    request,
    url_for,
)

from vulnaware.dashboard.auth import (
    _COOKIE_NAME,
    create_session,
    delete_session,
    get_session,
    get_user,
    verify_password,
)

log = logging.getLogger("vulnaware.dashboard.login")
bp = Blueprint("login", __name__)

_SESSION_COOKIE_KWARGS = {
    "httponly": True,
    "secure": True,
    "samesite": "Strict",
    "path": "/",
}

# A throwaway argon2 hash, verified against when the username does not exist or
# the account is disabled.  Without it the checks short-circuit and never reach
# argon2, so a missing user answers in microseconds while a real one costs the
# full ~50-100 ms verify — a difference big enough to read over the network and
# enumerate the user table.  Burning the same work on both paths removes the
# signal.  Built lazily and cached: hashing at import time would cost every
# process start, including the worker, which never serves a login.
_dummy_hash: "str | None" = None


def _burn_password_time(password: str) -> None:
    """Spend a password-verify's worth of time on a hash that cannot match."""
    global _dummy_hash
    try:
        if _dummy_hash is None:
            from vulnaware.dashboard.auth import hash_password
            _dummy_hash = hash_password("vulnaware-nonexistent-account")
        verify_password(password, _dummy_hash)
    except Exception:          # argon2 unavailable — never break the login path
        log.debug("dummy verify skipped", exc_info=True)


@bp.route("/login", methods=["GET"])
def login_page():
    # Already logged in?
    sid = request.cookies.get(_COOKIE_NAME)
    if sid and getattr(g, "db", None) is not None:
        sess = get_session(g.db, sid)
        if sess:
            return redirect(url_for("findings.index"))
    return render_template("login.html", error=None)


@bp.route("/login", methods=["POST"])
def login_submit():
    username = (request.form.get("username") or "").strip()
    password = request.form.get("password") or ""

    if not username or not password:
        return render_template("login.html", error="Username and password required."), 400

    if getattr(g, "db", None) is None:
        # Defence in depth only.  Session creation is lazy, so open_db rarely
        # fails here: an unreachable or unmigrated database is caught by the
        # check_db_ready gate in app.py (which serves the setup page) or by
        # the DB error handlers registered on the app.
        return render_template(
            "login.html",
            error="Service temporarily unavailable — database is not reachable.",
        ), 503

    user = get_user(g.db, username)
    # Evaluated in this order, never short-circuited past argon2: an absent or
    # disabled account must cost the same as a real one — see _burn_password_time.
    if not user or not user.get("is_active"):
        _burn_password_time(password)
        authenticated = False
    else:
        authenticated = verify_password(password, user["password_hash"])
    if not authenticated:
        # One message for every failure mode: "no such user", "account
        # disabled" and "wrong password" are the same answer to the client.
        log.warning("login failed for username=%r ip=%s", username, request.remote_addr)
        return render_template("login.html", error="Invalid credentials."), 401

    lifetime = int(g.app_settings.get("dashboard.session_lifetime", 28800))
    session_id = create_session(
        g.db,
        username,
        lifetime_seconds=lifetime,
        ip_address=request.remote_addr,
        user_agent=request.headers.get("User-Agent"),
    )
    log.info("login ok username=%r ip=%s", username, request.remote_addr)
    resp = make_response(redirect(url_for("findings.index")))
    resp.set_cookie(
        _COOKIE_NAME,
        session_id,
        max_age=lifetime,
        **_SESSION_COOKIE_KWARGS,
    )
    return resp


@bp.route("/logout", methods=["POST"])
def logout():
    sid = request.cookies.get(_COOKIE_NAME)
    # g.db is always set by open_db but may be None (DB unreachable) — this
    # path is reachable with a stale cookie, so guard the value, not just
    # the attribute.
    if sid and getattr(g, "db", None) is not None:
        delete_session(g.db, sid)
    resp = make_response(redirect(url_for("login.login_page")))
    resp.delete_cookie(_COOKIE_NAME, path="/")
    return resp
