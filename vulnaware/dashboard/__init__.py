"""Vulnaware Phase 4 — server-rendered web dashboard.

No REST API.  Jinja2 templates, session cookies, CSRF, argon2 passwords.
TLS is terminated by the app itself on port 443, bound to loopback.

Entry point::

    from vulnaware.dashboard.app import create_app
    app = create_app(settings)
"""
