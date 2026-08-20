"""GLPI v2 ("high-level") REST API client — OAuth2 password grant + Ticket
create/followup.

Endpoint shape, verified live against this GLPI instance's own hosted
OpenAPI spec (``https://<base_url>/api.php/v2.3.0/doc.json``) and cross-checked
against the vendored PHP source (``3rdResources/ITSMs/glpi``) — not
``apirest.md``, which only documents the older, unrelated legacy API::

    POST {base_url}/api.php/token                                Get an OAuth token
    POST {base_url}/api.php/v2/Assistance/Ticket                 Create a ticket
    POST {base_url}/api.php/v2/Assistance/Ticket/{id}/Timeline/Followup  Add a followup

The ``v2`` segment is optional — GLPI's router (``src/Glpi/Controller/
ApiController.php``) treats every ``/api.php{...}`` request as a single catch-all,
strips a leading ``/vN(.N)*/`` prefix if present (defaulting to the server's
own current version otherwise) and dispatches on what's left. Pinning to
``v2`` here is deliberate: it survives GLPI being upgraded to a newer default
API version later, rather than silently following whatever "current" means
on any given day. ``/api.php/token`` has no version prefix — confirmed by the
OpenAPI spec's own ``tokenUrl``.

Auth: OAuth2 **password grant** (``POST /api.php/token``, form-encoded, not
JSON) — this is the flow GLPI's own security scheme exposes for a service
account with a username/password rather than an interactive login. Returns a
bearer ``access_token`` (1 hour TTL per the vendored ``Glpi/OAuth/Server.php``),
sent as ``Authorization: Bearer <token>`` on every subsequent call. An expired
or invalid token on any call triggers exactly one re-fetch-and-retry, in case
the token expired mid-run.

**An expired token is not a 401.** ``Router.php::handleAuth()`` runs the
token through league/oauth2-server's ``ResourceServer`` and, on any
``OAuthServerException`` (expired, revoked, malformed), the router's catch
block returns **HTTP 400** with ``{"title": "Invalid OAuth token", ...}`` —
confirmed against the vendored source, not assumed from the HTTP status
alone. The only real 401 in the router fires when the ``Authorization``
header is missing entirely (``ERROR_UNAUTHENTICATED``), which cannot happen
once this client holds a token. So the retry trigger matches on the response
*body*, not just the status code — see ``_is_expired_token``.

**Request/response shape is simpler than Znuny's** — no risk of the
inconsistent-error-branches bug found there: GLPI's v2 error body
(``AbstractController::getErrorResponseBody()`` — ``{"status", "title",
"detail", "additional_messages"?}``) is the same JSON object shape regardless
of whether it arrives via a normal 200-family open or an HTTPError-raising
4xx/5xx, so both paths route through one parser here rather than two that can
silently drift apart. Note: GLPI returns **HTTP 500**, not a 4xx, for
business-logic add/update failures (e.g. an empty followup body) — only
request-shape violations get 400. Callers must not treat a 500 as an
unexpected crash; it is parsed exactly like any other error status.

Unlike the legacy API, the v2 request body for a Ticket create is the flat
Ticket object itself — no ``{"input": {...}}`` wrapper, and no separate
Article sub-object: the Ticket's own ``content`` field *is* its initial
description/article (confirmed: ``content`` has ``"format": "html"`` in the
live schema). Only a later followup needs its own call.

All HTTP I/O uses stdlib ``urllib`` — no extra dependencies, mirrors every
sibling client. No retries beyond the one 401 re-auth.
"""
from __future__ import annotations

import json
import logging
import urllib.error
import urllib.parse
import urllib.request
from typing import Optional

log = logging.getLogger("vulnaware.itsm.glpi.client")

_TIMEOUT = 20  # seconds


class GlpiClient:
    """Thin GLPI v2 REST API wrapper.

    Parameters
    ----------
    base_url:
        Root of the GLPI instance, e.g. ``https://192.168.0.3:8440``.
    client_id, client_secret:
        OAuth client credentials (Setup > OAuth clients in GLPI; the client
        must have the password grant allowed). From .env
        (``GLPI_CLIENT_ID`` / ``GLPI_CLIENT_SECRET``).
    user, password:
        GLPI account credentials for the password grant, from .env
        (``GLPI_USER`` / ``GLPI_PASSWORD``). Never logged.
    opener:
        Optional ``urllib.request.OpenerDirector`` — pass
        ``net_proxy.build_opener(settings, "itsm", ssl_context=...)`` to route
        calls through the configured outbound proxy and trust the target's
        (likely self-signed) certificate.
    """

    def __init__(
        self,
        base_url: str,
        client_id: str,
        client_secret: str,
        user: str,
        password: str,
        *,
        opener: Optional[urllib.request.OpenerDirector] = None,
    ) -> None:
        self._base = base_url.rstrip("/")
        self._client_id = client_id
        self._client_secret = client_secret
        self._user = user
        self._password = password
        self._opener = opener or urllib.request.build_opener()
        self._access_token: Optional[str] = None

    def create_ticket(
        self, payload: dict, *, entities_id: Optional[int] = None,
    ) -> tuple[bool, Optional[dict], Optional[str]]:
        """POST /Assistance/Ticket → ``(ok, data, error_text)``.

        On success, *data* carries ``id`` (the numeric ticket id — what
        :meth:`add_followup` needs) and ``href``.

        ``entities_id`` — when given — is sent as the ``GLPI-Entity`` header,
        not a body field: the Ticket schema's own ``entity.id`` is
        server-controlled (read-only), confirmed live.
        """
        headers = {}
        if entities_id is not None:
            headers["GLPI-Entity"] = str(entities_id)
        return self._request(
            "POST", "/api.php/v2/Assistance/Ticket", payload, extra_headers=headers,
        )

    def add_followup(
        self, ticket_id, payload: dict,
    ) -> tuple[bool, Optional[dict], Optional[str]]:
        """POST /Assistance/Ticket/{id}/Timeline/Followup → ``(ok, data, error_text)``.

        The parent ticket id comes from the URL path — confirmed by both the
        PHP source and the live route definition — so *payload* is just
        ``{"content": ..., "is_private": ...}``, no ``itemtype``/``items_id``
        re-statement needed (unlike the legacy API's followup endpoint).
        """
        return self._request(
            "POST", f"/api.php/v2/Assistance/Ticket/{ticket_id}/Timeline/Followup", payload,
        )

    # -- Internal -------------------------------------------------------- #

    def _ensure_token(self) -> bool:
        if self._access_token:
            return True
        return self._fetch_token()

    def _fetch_token(self) -> bool:
        """POST /api.php/token (OAuth2 password grant, form-encoded)."""
        form = urllib.parse.urlencode({
            "grant_type": "password",
            "client_id": self._client_id,
            "client_secret": self._client_secret,
            "username": self._user,
            "password": self._password,
            "scope": "api",
        }).encode("utf-8")
        req = urllib.request.Request(
            self._base + "/api.php/token",
            data=form,
            method="POST",
            headers={
                "Content-Type": "application/x-www-form-urlencoded",
                "Accept": "application/json",
            },
        )
        try:
            with self._opener.open(req, timeout=_TIMEOUT) as resp:
                raw = resp.read().decode("utf-8", errors="replace")
                status = resp.status
        except urllib.error.HTTPError as exc:
            raw = exc.read().decode("utf-8", errors="replace")
            log.error(
                "glpi.token → HTTP %s: %s", exc.code,
                self._format_error(self._safe_parse(raw)) or raw[:300],
            )
            return False
        except Exception as exc:
            log.error("glpi.token error: %s", exc)
            return False

        # /api.php/token is answered by league/oauth2-server directly, not
        # AbstractController — the real opener always raises HTTPError on a
        # non-2xx (net_proxy.build_opener keeps urllib's default
        # HTTPErrorProcessor), so this branch is defence-in-depth against a
        # proxy or a future opener that doesn't.
        if not (200 <= status < 300):
            log.error(
                "glpi.token → HTTP %s: %s", status,
                self._format_error(self._safe_parse(raw)) or raw[:300],
            )
            return False

        parsed = self._safe_parse(raw)
        token = parsed.get("access_token") if isinstance(parsed, dict) else None
        if not token:
            log.error("glpi.token: response carried no access_token")
            return False
        self._access_token = token
        return True

    def _request(
        self, method: str, path: str, data: dict, *,
        extra_headers: Optional[dict] = None, _retried: bool = False,
    ) -> tuple[bool, Optional[dict], Optional[str]]:
        if not self._ensure_token():
            return False, None, "could not obtain an OAuth access token"

        headers = {
            "Content-Type": "application/json",
            "Accept": "application/json",
            "Authorization": f"Bearer {self._access_token}",
        }
        if extra_headers:
            headers.update(extra_headers)
        encoded = json.dumps(data).encode("utf-8")
        req = urllib.request.Request(
            self._base + path, data=encoded, method=method, headers=headers,
        )

        try:
            with self._opener.open(req, timeout=_TIMEOUT) as resp:
                raw = resp.read().decode("utf-8", errors="replace")
                status = resp.status
        except urllib.error.HTTPError as exc:
            raw = exc.read().decode("utf-8", errors="replace")
            status = exc.code
        except Exception as exc:
            log.error("glpi.%s %s error: %s", method, path, exc)
            return False, None, str(exc)

        parsed = self._safe_parse(raw)

        # One retry, re-authenticating first — a token can expire mid-run
        # (1h TTL) on a long-running worker tick. Body-parsed before this
        # check: a real expired/invalid token comes back as HTTP 400 with
        # {"title": "Invalid OAuth token"}, not a literal 401 — see the
        # module docstring and _is_expired_token.
        if not _retried and self._is_expired_token(status, parsed):
            log.info(
                "glpi.%s %s → HTTP %s (expired/invalid token), "
                "refreshing token and retrying once", method, path, status,
            )
            self._access_token = None
            return self._request(
                method, path, data, extra_headers=extra_headers, _retried=True,
            )

        if parsed is _UNPARSEABLE:
            msg = f"unparseable response (HTTP {status}): {raw[:200]!r}"
            log.error("glpi.%s %s → %s", method, path, msg)
            return False, None, msg

        # Same parser regardless of which branch (open() vs HTTPError)
        # delivered the body — GLPI's error shape is identical either way,
        # unlike the inconsistency this bit Znuny with.
        if 200 <= status < 300:
            return True, parsed, None

        msg = self._format_error(parsed) or f"HTTP {status}"
        log.error("glpi.%s %s → HTTP %s: %s", method, path, status, msg)
        return False, None, msg

    @staticmethod
    def _is_expired_token(status: int, parsed) -> bool:
        """True when *status*/*parsed* is GLPI's shape for an expired,
        revoked or malformed OAuth token — see the module docstring for the
        source references. Deliberately narrow: a genuine schema-violation
        400 (missing/invalid request parameters) must NOT retry, since
        retrying would just resend the same bad payload.
        """
        if status == 401:
            return True
        if status != 400 or not isinstance(parsed, dict):
            return False
        if parsed.get("title") == "Invalid OAuth token":
            return True
        return parsed.get("status") == "ERROR_UNAUTHENTICATED"

    @staticmethod
    def _safe_parse(raw: str):
        if not raw.strip():
            return {}
        try:
            return json.loads(raw)
        except ValueError:
            return _UNPARSEABLE

    @staticmethod
    def _format_error(parsed) -> Optional[str]:
        """Build a human-readable message from either of GLPI's two error
        shapes.

        AbstractController's shape (every HL-API endpoint, including
        non-2xx followup/ticket responses): ``{"title", "detail",
        "additional_messages"?}``. ``detail`` is ``string|array|null`` in
        the PHP signature (``AbstractController.php``), and
        ``additional_messages`` — when present — is a list of
        ``{"priority", "message"}`` dicts carrying the actual reason
        (``getInvalidParametersErrorResponse``'s missing/invalid parameter
        list; ``getCRUDErrorResponse``'s session messages on a business-
        logic 500). Both are flattened to plain text here rather than
        left for ``str()`` to repr as a Python list/dict.

        ``/api.php/token`` is a different endpoint entirely — answered by
        league/oauth2-server, not AbstractController — with its own shape:
        ``{"error", "error_description", "hint"}``, no ``title``/``detail``
        at all.
        """
        if not isinstance(parsed, dict):
            return None

        detail = parsed.get("detail")
        if isinstance(detail, list):
            detail = "; ".join(str(d) for d in detail)
        parts = [str(p) for p in (parsed.get("title"), detail) if p]
        msg = ": ".join(parts) if parts else None

        extra = parsed.get("additional_messages")
        if extra:
            flat = "; ".join(
                str(e.get("message", e)) if isinstance(e, dict) else str(e)
                for e in extra
            )
            msg = f"{msg}: {flat}" if msg else flat

        if msg is None and ("error" in parsed or "error_description" in parsed):
            oauth_parts = [
                str(p) for p in (parsed.get("error_description") or parsed.get("error"),)
                if p
            ]
            hint = parsed.get("hint")
            if hint:
                oauth_parts.append(str(hint))
            msg = ": ".join(oauth_parts) if oauth_parts else None

        return msg


# Sentinel distinguishing "body was valid JSON null/empty" from "body could
# not be parsed as JSON at all" — a bare `None` return from _safe_parse would
# be ambiguous between those two cases.
_UNPARSEABLE = object()
