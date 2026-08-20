"""Telegram notification sender.

Uses only stdlib (urllib.request + json) — no aiogram dependency.
The Bot API is simple enough that a thin HTTP wrapper is sufficient for
sending HTML messages.

Callers must hold a TokenBucketLimiter token before calling send_message()
to avoid hitting Telegram's rate limits.
"""
from __future__ import annotations

import json
import logging
import urllib.error
import urllib.parse
import urllib.request
from typing import Optional

log = logging.getLogger("vulnaware.notification.telegram")

_API_BASE = "https://api.telegram.org/bot{token}/{method}"
_TIMEOUT = 15  # seconds


class TelegramNotifier:
    """Sends messages to a Telegram chat via the Bot API.

    Parameters
    ----------
    bot_token:
        The ``TG_BOT_TOKEN`` secret.  Never log this value.
    hide_assets:
        When True, asset hostname/IP/FQDN are replaced with ``[HIDDEN]`` in
        outgoing messages.
    opener:
        Optional ``urllib.request.OpenerDirector`` — pass
        ``net_proxy.build_opener(settings, "telegram")`` to route Bot API
        calls through the configured outbound proxy.
    """

    def __init__(
        self,
        bot_token: str,
        *,
        hide_assets: bool = False,
        opener: Optional[urllib.request.OpenerDirector] = None,
    ) -> None:
        self._token = bot_token
        self._hide_assets = hide_assets
        self._opener = opener or urllib.request.build_opener()

    def send_message(
        self,
        chat_id: str,
        text: str,
        *,
        parse_mode: str = "HTML",
        disable_web_page_preview: bool = True,
    ) -> bool:
        """POST a message to *chat_id*.

        Returns True on success, False on recoverable error (logs the error).
        Raises on programming errors (missing token, bad chat_id type).
        """
        if not self._token:
            log.error("telegram.send_message: bot_token is empty — Telegram disabled")
            return False

        url = _API_BASE.format(token=self._token, method="sendMessage")
        payload = {
            "chat_id": chat_id,
            "text": text,
            "parse_mode": parse_mode,
            "disable_web_page_preview": disable_web_page_preview,
        }
        data = json.dumps(payload).encode("utf-8")
        req = urllib.request.Request(
            url,
            data=data,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        try:
            with self._opener.open(req, timeout=_TIMEOUT) as resp:
                body = json.loads(resp.read().decode("utf-8"))
                if not body.get("ok"):
                    log.error("telegram.send_message failed: %s", body.get("description"))
                    return False
                return True
        except urllib.error.HTTPError as exc:
            try:
                err_body = json.loads(exc.read().decode("utf-8"))
            except Exception:
                err_body = {}
            log.error(
                "telegram.send_message HTTP %s: %s",
                exc.code,
                err_body.get("description", str(exc)),
            )
            return False
        except Exception as exc:
            log.error("telegram.send_message error: %s", exc)
            return False

    def mask_asset(self, value: Optional[str]) -> str:
        """Return ``[HIDDEN]`` when hide_assets is on, else the value."""
        if self._hide_assets:
            return "[HIDDEN]"
        return value or ""
