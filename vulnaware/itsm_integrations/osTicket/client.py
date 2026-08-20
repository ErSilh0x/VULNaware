"""osTicket REST API client — ticket creation only.

osTicket's stock API supports exactly one operation: ``POST /tickets.json``
(or ``.xml`` / ``.email``) to create a ticket.  There is no GET/PUT/PATCH/
DELETE for tickets and no lookup-by-number — see ``dispatcher.py``'s module
docstring for why that shapes the whole integration as "one ticket per host,
ever".

Path: ``POST {base_url}/api/http.php/tickets.json`` — not the prettier
``/api/tickets.json``, which only works when the target's ``mod_rewrite`` +
``AllowOverride`` are both enabled (``api/.htaccess``); the ``http.php`` form
reaches the same dispatcher unconditionally
(``3rdResources/ITSMs/osTicket/api/http.php:19-29``).

Auth: ``X-API-Key`` header.  The key is bound server-side to a single source
IP with no CIDR/wildcard support — a 401 here most often means the key is
registered to the wrong IP (e.g. a Docker gateway address, not the host's LAN
IP), not that the key itself is wrong.

Response: success is HTTP 201 with the bare ticket **number** as the
plain-text body — no JSON envelope.  Failure status codes are unreliable:
osTicket's ``Http::header_code_verbose`` only recognises a fixed list, so a
415 or 501 arrives as a bare 500.  Callers must read the response body, not
just the status code, for the real reason.

All HTTP I/O uses stdlib ``urllib`` — no extra dependencies, mirrors
``atlassian_jira/client.py``.
"""
from __future__ import annotations

import json
import logging
import urllib.error
import urllib.request
from typing import Optional

log = logging.getLogger("vulnaware.itsm.osticket.client")

_TIMEOUT = 20  # seconds


class OsTicketClient:
    """Thin osTicket REST API wrapper — create-only.

    Parameters
    ----------
    base_url:
        Root of the osTicket instance, e.g. ``http://192.168.0.3:8081``.
    api_key:
        osTicket API key from .env (``OSTICKET_API_KEY``).  Never logged.
        Must be registered in Admin > Manage > API Keys with
        "Can Create Tickets" checked, and bound to this process's outbound
        source IP.
    opener:
        Optional ``urllib.request.OpenerDirector`` — pass
        ``net_proxy.build_opener(settings, "itsm")`` to route API calls
        through the configured outbound proxy.
    """

    def __init__(
        self,
        base_url: str,
        api_key: str,
        *,
        opener: Optional[urllib.request.OpenerDirector] = None,
    ) -> None:
        self._base = base_url.rstrip("/")
        self._key = api_key
        self._opener = opener or urllib.request.build_opener()

    def create_ticket(self, payload: dict) -> tuple[bool, Optional[str], Optional[str]]:
        """POST /api/http.php/tickets.json → ``(ok, ticket_number, error_text)``.

        Success is HTTP 201 with a non-empty body — that body *is* the ticket
        number.  Anything else is a failure, and the response body (not the
        status code, which osTicket flattens for several real error classes —
        see the module docstring) is returned as the diagnostic.
        """
        url = self._base + "/api/http.php/tickets.json"
        data = json.dumps(payload).encode("utf-8")
        req = urllib.request.Request(
            url,
            data=data,
            method="POST",
            headers={
                "X-API-Key": self._key,
                "Content-Type": "application/json",
            },
        )
        try:
            with self._opener.open(req, timeout=_TIMEOUT) as resp:
                body = resp.read().decode("utf-8", errors="replace").strip()
                if resp.status == 201 and body:
                    return True, body, None
                log.error(
                    "osticket.create %s → HTTP %s with an unexpected body",
                    url, resp.status,
                )
                return False, None, body or f"HTTP {resp.status} with an empty body"
        except urllib.error.HTTPError as exc:
            body = exc.read().decode("utf-8", errors="replace").strip()
            log.error("osticket.create %s → HTTP %s: %s", url, exc.code, body)
            return False, None, body or str(exc)
        except Exception as exc:
            log.error("osticket.create %s error: %s", url, exc)
            return False, None, str(exc)
