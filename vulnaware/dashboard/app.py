"""Flask application factory for the Vulnaware dashboard.

Usage::

    from vulnaware.dashboard.app import create_app
    app = create_app(settings)
    app.run(ssl_context=("cert.pem", "key.pem"), host="127.0.0.1", port=443)

Security controls applied here:
  - HttpOnly + Secure + SameSite=Strict session cookies
  - Security headers on every response (CSP / HSTS / nosniff / X-Frame-Options)
  - Jinja2 autoescaping on all templates (XSS prevention)
  - CSRF token validated on every POST by before_request hook
  - DB session opened per-request, closed in teardown

The app config SECRET_KEY is generated fresh per process and is used only
for Flask internals (signed cookies, if any).  Real auth is via DB sessions.
"""
from __future__ import annotations

import logging
import os
import secrets
from datetime import timezone as dt_timezone
from typing import Optional

log = logging.getLogger("vulnaware.dashboard.app")

# Jinja2 custom filters ----------------------------------------------------- #

def _make_strftime(tz):
    """Build the strftime filter bound to the configured display timezone.

    Timestamps are stored as TIMESTAMPTZ (absolute instants) and come back
    from the driver in UTC, so every rendered time — findings table, vuln
    card, audit trail — is converted here rather than at each call site.
    """
    def _strftime(value, fmt="%Y-%m-%d %H:%M"):
        if value is None:
            return "—"
        try:
            if getattr(value, "tzinfo", None) is None:
                # astimezone() on a naive value assumes the *system* zone,
                # which would silently shift it twice.  Stored values are UTC.
                value = value.replace(tzinfo=dt_timezone.utc)
            return value.astimezone(tz).strftime(fmt)
        except Exception:
            return str(value)

    return _strftime


def _sev_class(severity: Optional[str]) -> str:
    return f"sev-{(severity or 'unknown').lower()}"


def _score_fmt(value) -> str:
    if value is None:
        return "—"
    try:
        return f"{float(value):.1f}"
    except (TypeError, ValueError):
        return str(value)


# Setup-page copy -------------------------------------------------------------- #
# Both failure states are ordinary first-run conditions, so each gets the exact
# command that fixes it rather than a generic error.

_DB_SETUP_COPY = {
    "not_initialised": (
        "Database not initialised",
        "Postgres is running, but the Vulnaware schema has not been created yet. "
        "Run the migrations and create the first dashboard login — postgres has no "
        "host port, so these must run inside a container that can reach it.",
        "docker compose run --rm app python run_config.py\n"
        "  (config)> db init\n"
        "  (config)> add_user <name>",
    ),
    "unreachable": (
        "Database unreachable",
        "The dashboard cannot connect to Postgres. Check the container is up and "
        "that database.host / database.port and the DB_USER / DB_PASSWORD entries "
        "in .env are correct.",
        "docker compose up -d postgres\n"
        "docker compose run --rm app python run_config.py\n"
        "  (config)> db check",
    ),
}


def _render_db_setup(state):
    """Render the setup page for *state*, returning a (body, 503) tuple."""
    from flask import render_template

    title, message, commands = _DB_SETUP_COPY[state.value]
    return render_template(
        "db_setup.html", title=title, message=message, commands=commands,
    ), 503


# App factory ---------------------------------------------------------------- #

def create_app(settings=None):
    """Create and configure the Flask application.

    Parameters
    ----------
    settings:
        ``vulnaware.config.Settings`` instance.  When None, the app still
        starts but DB-backed routes will fail (useful for template tests).
    """
    from flask import Flask, g, request, redirect, url_for

    app = Flask(
        __name__,
        template_folder="templates",
        static_folder="static",
    )
    app.config["SECRET_KEY"] = os.environ.get("FLASK_SECRET_KEY") or secrets.token_hex(32)
    app.config["VULNAWARE_SETTINGS"] = settings

    # -- Jinja2 filters ------------------------------------------------------
    from vulnaware.logging_setup import resolve_tz
    tz_name = settings.get("timezone", "UTC") if settings is not None else "UTC"
    app.jinja_env.filters["strftime"] = _make_strftime(resolve_tz(tz_name))
    app.jinja_env.filters["sev_class"] = _sev_class
    app.jinja_env.filters["score_fmt"] = _score_fmt

    # -- Engine mode, available to every template ---------------------------
    # A context processor rather than a per-route render_template argument:
    # the navbar in base.html needs it on every page, including the ones whose
    # routes have no reason to know about dispatch modes.  Resolved once at
    # startup — the worker reads the same file at ITS startup, so a mode change
    # already means restarting both containers.
    from vulnaware.config import engine_mode
    mode = engine_mode(settings)

    @app.context_processor
    def inject_engine_mode():
        return {"engine_mode": mode, "manual_mode": mode == "manual"}

    # -- DB session per request ----------------------------------------------
    @app.before_request
    def open_db():
        if settings is not None:
            try:
                from vulnaware.db.session import get_session as make_db_session
                g.db = make_db_session(settings)
                g.app_settings = settings
            except Exception as exc:
                log.error("Failed to open DB session: %s", exc)
                g.db = None
                g.app_settings = settings
        else:
            g.db = None
            g.app_settings = None

    # -- First-run gate: schema missing / DB down ---------------------------
    # create_engine() and Session() are lazy, so open_db above cannot detect
    # either condition — the failure only surfaces when a route runs its first
    # query.  Checking here means the operator gets the setup page on GET
    # /login too, not just after submitting credentials.  cached_state() stops
    # caching once OK, so the steady-state cost is zero.
    @app.before_request
    def check_db_ready():
        if settings is None:
            return None
        # /health must keep answering: it is the container healthcheck, and
        # the process really is alive.  Static files render the page itself.
        if request.endpoint in ("health", "static"):
            return None
        from vulnaware.db.status import DbState, cached_state
        state = cached_state(settings)
        if state is not DbState.OK:
            return _render_db_setup(state)
        return None

    @app.teardown_appcontext
    def close_db(exc):
        db = g.pop("db", None)
        if db is not None:
            try:
                db.close()
            except Exception:
                pass

    # -- CSRF enforcement on POST -------------------------------------------
    @app.before_request
    def check_csrf():
        if request.method not in ("POST", "PUT", "PATCH", "DELETE"):
            return
        if request.path in ("/login",):  # login submits its own CSRF-free form
            return
        from flask import abort
        from vulnaware.dashboard.csrf import validate
        from vulnaware.dashboard.auth import _COOKIE_NAME, get_session
        session_id = request.cookies.get(_COOKIE_NAME)
        sess = None
        if session_id and getattr(g, "db", None) is not None:
            sess = get_session(g.db, session_id)
        if not sess:
            # No valid session — nothing a CSRF token could protect.  Let
            # /logout through so a user with an expired session can still
            # clear the stale cookie (it previously 403'd here); everything
            # else keeps failing closed.  When a valid session DOES exist,
            # logout still requires a CSRF token (no forced-logout CSRF).
            if request.path == "/logout":
                return
            abort(403)
        submitted = request.form.get("csrf_token") or request.headers.get("X-CSRF-Token", "")
        if not validate(submitted, sess["csrf_token"]):
            log.warning("CSRF validation failed path=%s user=%s", request.path, sess.get("username"))
            abort(403)

    # -- Security headers ---------------------------------------------------
    @app.after_request
    def add_security_headers(response):
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; "
            "style-src 'self' 'unsafe-inline'; "
            "script-src 'none'; "
            "img-src 'self' data:; "
            "frame-ancestors 'none';"
        )
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Permissions-Policy"] = "geolocation=(), microphone=(), camera=()"
        # Every page behind the login renders vulnerability and asset detail.
        # Without this the browser keeps it in the back-button cache, so after
        # logout the next person at the same machine can still page through the
        # findings table.  Static assets are exempt — they carry nothing, and
        # re-fetching the stylesheet on every request is pure waste.
        if request.endpoint != "static":
            response.headers["Cache-Control"] = "no-store, no-cache, must-revalidate"
            response.headers["Pragma"] = "no-cache"
        return response

    # -- Blueprints ---------------------------------------------------------
    from vulnaware.dashboard.routes.login import bp as login_bp
    from vulnaware.dashboard.routes.findings import bp as findings_bp
    from vulnaware.dashboard.routes.vuln_card import bp as vuln_card_bp
    from vulnaware.dashboard.routes.actions import bp as actions_bp

    app.register_blueprint(login_bp)
    app.register_blueprint(findings_bp)
    app.register_blueprint(vuln_card_bp)
    app.register_blueprint(actions_bp)

    # Root redirect
    @app.route("/health")
    def health():
        from flask import jsonify
        return jsonify({"status": "ok"})

    # -- DB error handlers --------------------------------------------------
    # Safety net behind the before_request gate: catches a database that drops
    # mid-request, and any query path the gate raced past.  Anything that is
    # not a setup problem is re-raised so real bugs still 500 rather than
    # being dressed up as a tidy setup page.
    try:
        from sqlalchemy.exc import OperationalError, ProgrammingError
    except ImportError:      # pragma: no cover - SQLAlchemy always installed
        pass
    else:
        def _handle_db_error(exc):
            from vulnaware.db.status import classify_exception
            state = classify_exception(exc)
            if state is None:
                raise exc
            log.error("database %s during request: %s", state.value, exc)
            return _render_db_setup(state)

        app.register_error_handler(OperationalError, _handle_db_error)
        app.register_error_handler(ProgrammingError, _handle_db_error)

    return app


def run_with_tls(settings=None) -> None:
    """Start the app with TLS on the configured port/host.

    Called from the ``app`` container entrypoint.
    """
    app = create_app(settings)

    host = "127.0.0.1"
    port = 443
    tls_cert = "/run/secrets/vulnaware.crt"
    tls_key = "/run/secrets/vulnaware.key"

    if settings is not None:
        host = str(settings.get("dashboard.bind_host", "127.0.0.1"))
        port = int(settings.get("dashboard.bind_port", 443))
        tls_cert = str(settings.get("dashboard.tls_cert", tls_cert))
        tls_key = str(settings.get("dashboard.tls_key", tls_key))

    import os.path
    missing = [p for p in (tls_cert, tls_key) if not os.path.isfile(p)]
    if missing:
        log.critical(
            "Dashboard TLS cert/key not found: %s. Generate them on the host "
            "(docker-compose bind-mounts ./certs to /run/secrets):\n"
            "  mkdir -p certs && openssl req -x509 -newkey rsa:4096 -sha256 "
            "-days 825 -nodes -keyout certs/vulnaware.key "
            "-out certs/vulnaware.crt -subj \"/CN=vulnaware\"",
            ", ".join(missing),
        )
        raise SystemExit(1)

    import ssl
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(tls_cert, tls_key)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2

    # Surface a missing schema / dead database in the logs at startup, but do
    # NOT exit: the dashboard stays up precisely so it can serve the setup
    # page that tells the operator how to fix it.
    if settings is not None:
        from vulnaware.db.status import DbState, check_state
        state = check_state(settings)
        if state is DbState.NOT_INITIALISED:
            log.critical(
                "Database schema not initialised — the dashboard will serve a "
                "setup page until migrations run:\n"
                "  docker compose run --rm app python run_config.py\n"
                "  (config)> db init\n"
                "  (config)> add_user <name>"
            )
        elif state is DbState.UNREACHABLE:
            log.critical(
                "Database unreachable at %s:%s — the dashboard will serve a "
                "setup page until it can connect.",
                settings.get("database.host"), settings.get("database.port"),
            )

    log.info("dashboard starting host=%s port=%d", host, port)
    app.run(host=host, port=port, ssl_context=ctx, debug=False, use_reloader=False)


def main() -> None:
    """Container entrypoint: ``python -m vulnaware.dashboard.app``."""
    from vulnaware.config import load_settings
    from vulnaware.logging_setup import configure as configure_logging

    settings = load_settings()
    configure_logging(settings)
    run_with_tls(settings)


if __name__ == "__main__":
    main()
