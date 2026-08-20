"""Jinja2 template renderer for both notification channels.

Pure: no DB, no network.  Takes a context dict and a relative template path,
renders from the ``templates/`` directory next to this file.

Jinja2 is a Flask dependency — it will always be installed in production.
On the Python 3.7 dev machine without Flask, import of this module will fail
only if jinja2 is not installed; import it lazily where needed.
"""
from __future__ import annotations

from pathlib import Path
from typing import Any

_TEMPLATE_DIR = Path(__file__).parent / "templates"


def _make_env():
    from jinja2 import Environment, FileSystemLoader
    # autoescape=True unconditionally: every template here targets an HTML
    # context — Telegram messages are sent with parse_mode=HTML and the email
    # digest is HTML.  (select_autoescape matches by filename suffix and
    # never matches *.j2, which silently disabled escaping — unescaped
    # scanner text with '<'/'&' made Telegram reject the message.)
    return Environment(
        loader=FileSystemLoader(str(_TEMPLATE_DIR)),
        autoescape=True,
        trim_blocks=True,
        lstrip_blocks=True,
        keep_trailing_newline=True,
    )


def render(template_path: str, context: dict) -> str:
    """Render *template_path* (relative to templates dir) with *context*."""
    env = _make_env()
    tmpl = env.get_template(template_path)
    return tmpl.render(**context)


def render_string(source: str, context: dict) -> str:
    """Render an inline template string — useful for unit tests."""
    from jinja2 import Environment
    env = Environment(autoescape=False, trim_blocks=True, lstrip_blocks=True)
    return env.from_string(source).render(**context)
