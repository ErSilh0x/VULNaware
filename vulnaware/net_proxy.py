"""Outbound proxy support — config keys ``proxy.*``.

One shared proxy endpoint (``proxy.url``: http://, socks4://, socks5://,
socks5h://) with independent per-category toggles:

  - ``proxy.feeds.enabled``    — feed downloads (CISA KEV, VulnCheck, FSTEC, PT)
  - ``proxy.telegram.enabled`` — Telegram Bot API calls
  - ``proxy.itsm.enabled``     — ITSM API calls (Jira, osTicket, …)

Credentials are optional and live in .env (``proxy.username`` → PROXY_USER,
``proxy.password`` → PROXY_PASSWORD, set via run_config.py's ``set_secret``).
SOCKS proxies need the PySocks package (listed in requirements.txt); it is
imported lazily so a deployment that never configures a socks:// URL does not
require it. ``socks5h`` resolves DNS on the proxy side, ``socks5`` locally.
"""

from __future__ import annotations

import os
import ssl
import urllib.parse
import urllib.request
from contextlib import contextmanager
from typing import Optional

from vulnaware.config import setting_truthy

_CATEGORIES = frozenset({"feeds", "telegram", "itsm"})
_SOCKS_SCHEMES = frozenset({"socks4", "socks5", "socks5h"})


def _proxy_config(settings, category: str) -> Optional[tuple[str, str, str]]:
    """(url, username, password) when *category* is proxied, else None."""
    if category not in _CATEGORIES:
        raise ValueError(f"unknown proxy category {category!r}")
    if settings is None:
        return None
    # setting_truthy: a hand-edited config.yaml can hold enabled: "false".
    if not setting_truthy(settings.get(f"proxy.{category}.enabled", False)):
        return None
    url = str(settings.get("proxy.url", "") or "").strip()
    if not url:
        return None
    username = str(settings.get("proxy.username", "") or "").strip()
    password = str(settings.get("proxy.password", "") or "").strip()
    return url, username, password


def effective_proxy_url(settings, category: str) -> Optional[str]:
    """Proxy URL for *category* with percent-encoded credentials embedded,
    or None when the category is not proxied (flag off or proxy.url empty).
    """
    cfg = _proxy_config(settings, category)
    if cfg is None:
        return None
    url, username, password = cfg
    if not username and not password:
        return url
    parts = urllib.parse.urlsplit(url)
    creds = urllib.parse.quote(username, safe="")
    if password:
        creds += ":" + urllib.parse.quote(password, safe="")
    host = parts.hostname or ""
    if ":" in host:
        host = f"[{host}]"   # urlsplit strips IPv6 brackets — restore them
    netloc = f"{creds}@{host}"
    if parts.port:
        netloc += f":{parts.port}"
    return urllib.parse.urlunsplit(
        (parts.scheme, netloc, parts.path, parts.query, parts.fragment)
    )


def build_opener(
    settings, category: str, ssl_context: Optional[ssl.SSLContext] = None,
) -> urllib.request.OpenerDirector:
    """Opener for *category* traffic — always returns an OpenerDirector so
    call sites are uniform (``opener.open(req, timeout=…)``).

    ``OpenerDirector.open`` takes no ``context=`` argument, so the SSL
    context is baked into the HTTPS handler here. The socks path uses the
    stdlib default TLS context (certificate verification on), which is
    equivalent to ``ssl.create_default_context()``.
    """
    cfg = _proxy_config(settings, category)
    if ssl_context is None:
        ssl_context = ssl.create_default_context()
    if cfg is None:
        return urllib.request.build_opener(
            # Empty ProxyHandler: a disabled category must connect directly
            # even while proxy_environment() has env proxies exported for a
            # concurrent job in the same worker process.
            urllib.request.ProxyHandler({}),
            urllib.request.HTTPSHandler(context=ssl_context),
        )
    url, username, password = cfg
    scheme = urllib.parse.urlsplit(url).scheme
    if scheme in _SOCKS_SCHEMES:
        return urllib.request.build_opener(
            # Empty ProxyHandler: keep env-var proxies from stacking on top
            # of the socks tunnel.
            urllib.request.ProxyHandler({}),
            _socks_handler(url, username, password),
        )
    proxied = effective_proxy_url(settings, category)
    return urllib.request.build_opener(
        urllib.request.ProxyHandler({"http": proxied, "https": proxied}),
        urllib.request.HTTPSHandler(context=ssl_context),
    )


def _socks_handler(url: str, username: str, password: str):
    try:
        import socks
        from sockshandler import SocksiPyHandler
    except ImportError as exc:
        raise RuntimeError(
            "proxy.url uses a socks:// scheme but PySocks is not installed — "
            "run `pip install -r requirements.txt` (or `pip install PySocks`)"
        ) from exc
    parts = urllib.parse.urlsplit(url)
    proxy_types = {
        "socks4": socks.SOCKS4,
        "socks5": socks.SOCKS5,
        "socks5h": socks.SOCKS5,
    }
    return SocksiPyHandler(
        proxy_types[parts.scheme],
        parts.hostname,
        parts.port or 1080,
        rdns=(parts.scheme == "socks5h"),
        username=username or None,
        password=password or None,
    )


def _internal_no_proxy_hosts(settings) -> list[str]:
    """Hosts that must bypass the proxy while env vars are exported.

    os.environ is process-global and worker jobs run in a shared thread
    pool, so a concurrent job's requests-based call (MaxPatrol export, AI
    runner) would otherwise get routed through the feed proxy.
    """
    hosts = ["localhost", "127.0.0.1", "::1"]
    if settings is None:
        return hosts
    for key in ("ai.base_url", "database.host", "scanner.maxpatrol.api.host"):
        raw = str(settings.get(key, "") or "").strip()
        if not raw:
            continue
        host = urllib.parse.urlsplit(raw).hostname if "://" in raw else raw
        if host and host not in hosts:
            hosts.append(host)
    return hosts


@contextmanager
def proxy_environment(settings, category: str):
    """Temporarily export HTTP_PROXY / HTTPS_PROXY / ALL_PROXY for libraries
    that read proxies from the environment (the HuggingFace datasets/requests
    stack in the FSTEC feed). No-op when *category* is not proxied; previous
    values are restored on exit.

    NO_PROXY is set alongside (merged with any existing value) so concurrent
    jobs talking to internal services never get routed through the proxy.
    """
    url = effective_proxy_url(settings, category)
    if url is None:
        yield
        return
    proxy_names = (
        "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY",
        "http_proxy", "https_proxy", "all_proxy",
    )
    no_proxy_names = ("NO_PROXY", "no_proxy")
    existing_no_proxy = [
        part.strip()
        for n in no_proxy_names
        for part in (os.environ.get(n) or "").split(",")
        if part.strip()
    ]
    merged = list(dict.fromkeys(existing_no_proxy + _internal_no_proxy_hosts(settings)))
    saved = {n: os.environ.get(n) for n in proxy_names + no_proxy_names}
    for n in proxy_names:
        os.environ[n] = url
    for n in no_proxy_names:
        os.environ[n] = ",".join(merged)
    try:
        yield
    finally:
        for n, v in saved.items():
            if v is None:
                os.environ.pop(n, None)
            else:
                os.environ[n] = v
