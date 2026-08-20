"""CSRF token generation and validation for Vulnaware dashboard.

Each session carries a unique csrf_token stored in the user_sessions table.
Every state-mutating request (POST) must submit the token in the hidden field
``csrf_token``.  Requests missing or mismatching the token are rejected 403.

Using stdlib secrets — no external dependency.
"""
from __future__ import annotations

import secrets


_TOKEN_BYTES = 32


def generate_token() -> str:
    """Generate a cryptographically random CSRF token (URL-safe base64)."""
    return secrets.token_urlsafe(_TOKEN_BYTES)


def validate(submitted: str, expected: str) -> bool:
    """Return True iff *submitted* matches *expected* (constant-time compare)."""
    if not submitted or not expected:
        return False
    return secrets.compare_digest(submitted, expected)
