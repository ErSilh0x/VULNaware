"""Znuny GenericInterface REST client — ticket create + update.

Znuny (an OTRS fork) exposes ticketing over a **GenericInterface web
service**: a YAML-defined connector the operator imports under a name, whose
routes then live at::

    {base_url}/znuny/nph-genericinterface.pl/Webservice/{webservice}/...

``znuny/`` is Znuny's rename of OTRS's ``otrs/`` script alias
(``Kernel/Config/Defaults.pm`` in the vendored source at
``3rdResources/ITSMs/Znuny``); ``{webservice}`` is whatever name the operator
gave the connector when importing it (``itsm.znuny.webservice`` must match —
see ``docs/itsm_znuny.md``). This client only ever uses the two Ticket
routes from the stock ``GenericTicketConnectorREST`` YAML::

    POST  /Ticket            TicketCreate
    PATCH /Ticket/:TicketID  TicketUpdate

Auth: ``UserLogin`` + ``Password`` in the JSON body (``Kernel::GenericInterface::
Operation::Common::Auth``). Every call this client makes is POST or PATCH, so
a body always exists — there is no need for Znuny's query-string or
``X-OTRS-Header-*`` alternatives, and credentials never reach an access log.

**Znuny signals an operation failure with HTTP 200 and an ``Error`` body**,
not a 4xx/5xx status — ``TicketCreate``/``TicketUpdate`` POD:
``Data => { ..., Error => { ErrorCode => '...', ErrorMessage => '...' } }``.
Checking only the status code would record a ticket that was never created,
so ``_request`` inspects the body regardless of status.

All HTTP I/O uses stdlib ``urllib`` — no extra dependencies, mirrors
``atlassian_jira/client.py`` and ``osTicket/client.py``. No retries.
"""
from __future__ import annotations

import json
import logging
import urllib.error
import urllib.request
from typing import Optional

log = logging.getLogger("vulnaware.itsm.znuny.client")

_TIMEOUT = 20  # seconds


class ZnunyClient:
    """Thin Znuny GenericInterface REST wrapper.

    Parameters
    ----------
    base_url:
        Root of the Znuny instance, e.g. ``https://192.168.0.3:8443``.
    webservice:
        Name the GenericInterface web service was imported under
        (``itsm.znuny.webservice``), e.g. ``GenericTicketConnectorREST``.
    user, password:
        Znuny agent credentials from .env (``ZNUNY_USER`` / ``ZNUNY_PASSWORD``).
        Never logged.
    opener:
        Optional ``urllib.request.OpenerDirector`` — pass
        ``net_proxy.build_opener(settings, "itsm", ssl_context=...)`` to route
        calls through the configured outbound proxy and trust the target's
        (likely self-signed) certificate.
    """

    def __init__(
        self,
        base_url: str,
        webservice: str,
        user: str,
        password: str,
        *,
        opener: Optional[urllib.request.OpenerDirector] = None,
    ) -> None:
        self._base = (
            base_url.rstrip("/")
            + f"/znuny/nph-genericinterface.pl/Webservice/{webservice}"
        )
        self._user = user
        self._password = password
        self._opener = opener or urllib.request.build_opener()

    def create_ticket(self, payload: dict) -> tuple[bool, Optional[dict], Optional[str]]:
        """POST /Ticket → ``(ok, data, error_text)``.

        On success, *data* carries ``TicketID`` (numeric API handle — what
        :meth:`update_ticket` needs) and ``TicketNumber`` (the human-facing
        identifier shown in Znuny's UI).
        """
        return self._request("POST", "/Ticket", payload)

    def update_ticket(
        self, ticket_id, payload: dict,
    ) -> tuple[bool, Optional[dict], Optional[str]]:
        """PATCH /Ticket/{TicketID} → ``(ok, data, error_text)``.

        *payload* carries only an ``Article`` block (no ``Ticket`` block) to
        append a new article without touching queue/state/priority an agent
        may have since changed by hand.
        """
        return self._request("PATCH", f"/Ticket/{ticket_id}", payload)

    # -- Internal ------------------------------------------------------------ #

    def _request(
        self, method: str, path: str, data: dict,
    ) -> tuple[bool, Optional[dict], Optional[str]]:
        body = dict(data)
        body["UserLogin"] = self._user
        body["Password"] = self._password
        url = self._base + path
        encoded = json.dumps(body).encode("utf-8")
        req = urllib.request.Request(
            url,
            data=encoded,
            method=method,
            headers={
                "Content-Type": "application/json",
                "Accept": "application/json",
            },
        )
        try:
            with self._opener.open(req, timeout=_TIMEOUT) as resp:
                raw = resp.read().decode("utf-8", errors="replace")
        except urllib.error.HTTPError as exc:
            raw = exc.read().decode("utf-8", errors="replace")
            try:
                parsed = json.loads(raw) if raw.strip() else {}
            except ValueError:
                parsed = {}
            err = parsed.get("Error") or {}
            # Same shape as the HTTP-200-with-Error-body branch below: keep
            # ErrorCode attached whenever one is present. Znuny normally
            # signals a GenericInterface failure via HTTP 200 (see the module
            # docstring), but its ErrorHandling::REST backend — or a fronting
            # reverse proxy — can map the same error onto a real HTTP status
            # instead. Dropping the code here (as this branch used to) meant
            # ZnunyDispatcher's config-error abort, which matches on
            # ErrorCode, silently never fired for that path.
            if err.get("ErrorCode"):
                msg = f"{err['ErrorCode']}: {err.get('ErrorMessage', '?')}"
            else:
                msg = err.get("ErrorMessage") or raw or str(exc)
            log.error("znuny.%s %s → HTTP %s: %s", method, path, exc.code, msg)
            return False, None, msg
        except Exception as exc:
            log.error("znuny.%s %s error: %s", method, path, exc)
            return False, None, str(exc)

        try:
            parsed = json.loads(raw) if raw.strip() else {}
        except ValueError as exc:
            log.error("znuny.%s %s → unparseable response: %s", method, path, exc)
            return False, None, f"unparseable response: {raw[:200]!r}"

        # HTTP 200 with an Error body is Znuny's normal failure signal for a
        # GenericInterface operation — see the module docstring.
        err = parsed.get("Error")
        if err:
            msg = f"{err.get('ErrorCode', '?')}: {err.get('ErrorMessage', '?')}"
            log.error("znuny.%s %s → %s", method, path, msg)
            return False, None, msg

        return True, parsed, None
