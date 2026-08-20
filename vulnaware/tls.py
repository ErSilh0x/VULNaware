"""Shared TLS trust-context builder — ``ssl.SSLContext`` from three settings.

Lifted out of ``notification/email/notifier.py``'s ``SmtpNotifier``, which was
the only place in the repo that turned an operator's CA/verify/hostname-check
settings into a real ``ssl.SSLContext``. ITSM clients are stdlib ``urllib``
(see ``itsm_integrations/*/client.py``) and ``net_proxy.build_opener`` already
accepts an ``ssl_context=`` — it was simply never given one, so every ITSM
call today gets ``ssl.create_default_context()`` with no way to trust a
self-hosted platform's private CA. This module is that missing piece, shared
rather than re-implemented per platform.

The scanner exporters (MaxPatrol, Nessus) have a *different* shape —
``_verify_setting()`` returns a ``requests`` ``verify=`` bool/str — which has
no consumer on the urllib path and is left alone.

Three settings, in increasing order of compromise, matching
``notifications.email.tls_*``:

``ca_path``
    A PEM file, or a directory of PEMs, added to the default trust store.
    Point it at the target's CA — or, for a self-signed server with no CA
    behind it, at the server's own certificate, which OpenSSL accepts as its
    own trust anchor.

``check_hostname``
    ``False`` keeps chain verification but tolerates a certificate whose
    CN/SAN does not match the host being dialled.

``verify``
    ``False`` accepts any certificate at all. The connection is still
    encrypted but no longer authenticated, so it warns on every call — there
    is deliberately no way to silence it. Loading the CA is what makes the
    warning go away.
"""
from __future__ import annotations

import logging
import os
import ssl
from typing import Optional

_log = logging.getLogger("vulnaware.tls")

# Extensions treated as PEM trust material when ca_path is a directory.
_CA_SUFFIXES = (".pem", ".crt", ".cer")


def ca_files(
    ca_path: str, *, log_prefix: str, logger: Optional[logging.Logger] = None,
) -> list:
    """PEM files to trust, or [] when *ca_path* is unusable.

    A directory is scanned non-recursively for *.pem / *.crt / *.cer.
    OpenSSL's own ``capath`` is deliberately not used: it requires
    c_rehash-style hashed symlinks and silently trusts nothing without them,
    which fails in exactly the way an operator cannot diagnose.

    ``logger`` defaults to this module's own logger; callers that already
    have a named logger (e.g. ``vulnaware.notification.email``) pass it
    through so their log lines stay attributed to them, not to ``tls``.
    """
    log = logger or _log
    path = (ca_path or "").strip()
    if not path:
        return []
    if os.path.isfile(path):
        return [path]
    if os.path.isdir(path):
        found = sorted(
            os.path.join(path, name)
            for name in os.listdir(path)
            if name.lower().endswith(_CA_SUFFIXES)
            and os.path.isfile(os.path.join(path, name))
        )
        if not found:
            log.error(
                "%s: no %s files in ca_path %r — "
                "falling back to the system trust store",
                log_prefix, "/".join(_CA_SUFFIXES), path,
            )
        return found
    log.error(
        "%s: ca_path %r does not exist — "
        "falling back to the system trust store", log_prefix, path,
    )
    return []


def build_ssl_context(
    ca_path: str = "",
    verify: bool = True,
    check_hostname: bool = True,
    *,
    log_prefix: str,
    target: str = "",
    logger: Optional[logging.Logger] = None,
) -> ssl.SSLContext:
    """TLS context honouring the three trust settings.

    ``log_prefix`` names the caller in log lines (e.g. ``"itsm.znuny.tls"``,
    ``"email.tls"``). ``target`` is an optional host:port/URL echoed into the
    warning/info lines so a multi-target caller's logs stay attributable.
    ``logger`` — see :func:`ca_files`.
    """
    log = logger or _log
    # create_default_context() with no cafile keeps the system roots, and
    # load_verify_locations() then ADDS the operator's CA on top. Passing
    # cafile= to the constructor instead would replace the system store,
    # breaking a public target the moment an internal CA is configured.
    ctx = ssl.create_default_context()

    loaded = 0
    for ca_file in ca_files(ca_path, log_prefix=log_prefix, logger=log):
        try:
            ctx.load_verify_locations(cafile=ca_file)
            loaded += 1
        except (ssl.SSLError, OSError) as exc:
            log.error("%s: could not load %r: %s", log_prefix, ca_file, exc)
    if loaded:
        log.debug(
            "%s: loaded %d certificate file(s) from %r",
            log_prefix, loaded, ca_path,
        )

    if not verify:
        # check_hostname must go first: setting verify_mode to CERT_NONE
        # while it is still enabled raises ValueError.
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        log.warning(
            "%s: certificate verification DISABLED for %s — "
            "the connection is encrypted but unauthenticated",
            log_prefix, target or "target",
        )
    elif not check_hostname:
        # Chain still verified; only the name match is waived.
        ctx.check_hostname = False
        log.info(
            "%s: hostname check disabled for %s "
            "(certificate chain is still verified)",
            log_prefix, target or "target",
        )
    return ctx
