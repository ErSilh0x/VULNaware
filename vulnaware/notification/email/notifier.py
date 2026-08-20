"""Email notification sender.

Uses stdlib smtplib only.  All SMTP credentials come from settings secrets
(.env).

Transport
---------
``notifications.email.tls_mode`` decides how the connection is secured, and it
is the *only* thing that decides:

``ssl``
    Implicit TLS — ``SMTP_SSL``, encrypted from the first byte.
``starttls``
    Plain connect, then upgrade.  A server that does not advertise STARTTLS is
    an error, not something to work around: asking for STARTTLS and silently
    sending cleartext instead is exactly what a downgrade attack looks like.
``none``
    Plain, unencrypted.  For dev catchers (MailHog, Mailpit, smtp4dev) that
    speak no TLS at all.  Credentials are still refused on this path.

**The port number never influences any of this.**  A port is where the server
listens, not what it speaks: implicit TLS on 13465 and STARTTLS on 2525 are
both perfectly ordinary, and inferring the protocol from the number makes
those setups unreachable.

TLS trust
---------
Internal relays commonly present a self-signed certificate, or one issued by
a corporate CA that is not in the system trust store.  Three settings under
``notifications.email`` cover that, in increasing order of compromise:

``tls_ca_path``
    A PEM file, or a directory of PEMs, added to the default trust store.
    Point it at your internal CA — or, for a self-signed relay with no CA
    behind it, at the server's own certificate, which OpenSSL accepts as its
    own trust anchor.  Verification then genuinely passes.

``tls_check_hostname``
    ``False`` keeps chain verification but tolerates a certificate whose
    CN/SAN does not match the host being dialled.  Common on internal relays
    and a far smaller compromise than the next one.

``tls_verify``
    ``False`` accepts any certificate at all.  The connection is still
    encrypted but no longer authenticated, so it warns on every connection —
    there is deliberately no way to silence it.  Loading the CA is what makes
    the warning go away.

None of the three weakens *encryption* itself, only how the peer's certificate
is judged.  Credentials are never sent over an unencrypted channel whatever
the mode — see :class:`SmtpInsecureAuthError`.  Anonymous sends are unaffected.
"""
from __future__ import annotations

import logging
import smtplib
import ssl
from email.headerregistry import Address
from email.message import EmailMessage
from typing import Optional

log = logging.getLogger("vulnaware.notification.email")

_TIMEOUT = 30  # seconds

# How the connection is secured.  Never derived from the port.
TLS_MODES = ("starttls", "ssl", "none")
_DEFAULT_TLS_MODE = "starttls"


class SmtpInsecureAuthError(smtplib.SMTPException):
    """Raised rather than authenticating over an unencrypted connection.

    Subclasses SMTPException so existing callers' error handling covers it;
    ``send()`` logs it distinctly because it is a configuration fault the
    operator must fix, not a transient delivery failure to be retried.
    """


class SmtpTlsUnsupportedError(smtplib.SMTPException):
    """Raised when tls_mode is ``starttls`` but the server does not offer it.

    Sending anyway would put the mail on the wire in clear after the operator
    asked for encryption — and a stripped EHLO reply is indistinguishable from
    a relay that genuinely has no TLS.  ``none`` is how you say you meant it.
    """


class EmailNotifier:
    """Sends HTML emails via SMTP.

    Parameters
    ----------
    smtp_host, smtp_port, smtp_user, smtp_password, from_address:
        SMTP connection details.  smtp_password from .env.
    """

    def __init__(
        self,
        smtp_host: str,
        smtp_port: int,
        smtp_user: str,
        smtp_password: str,
        from_address: str,
        tls_mode: str = _DEFAULT_TLS_MODE,
        tls_ca_path: str = "",
        tls_verify: bool = True,
        tls_check_hostname: bool = True,
    ) -> None:
        self._host = smtp_host
        self._port = smtp_port
        self._user = smtp_user
        self._password = smtp_password
        self._from = from_address
        self._mode = self._normalise_mode(tls_mode)
        self._ca_path = (tls_ca_path or "").strip()
        self._verify = tls_verify
        self._check_hostname = tls_check_hostname

    @staticmethod
    def _normalise_mode(value) -> str:
        """Validate tls_mode, falling back to STARTTLS on anything unknown.

        config.yaml is hand-editable, so a typo is a real scenario.  It falls
        back *up* — to the encrypted default, never to ``none`` — because a
        misspelling must not be a silent way to disable TLS.  It does not
        raise: a bad value should not take the worker down.
        """
        mode = str(value or "").strip().lower()
        if mode in TLS_MODES:
            return mode
        log.error(
            "email.tls: unknown tls_mode %r — using %r. Valid values: %s",
            value, _DEFAULT_TLS_MODE, ", ".join(TLS_MODES),
        )
        return _DEFAULT_TLS_MODE

    # -- TLS ---------------------------------------------------------------- #
    # Both delegate to vulnaware.tls, the shared builder also used by the
    # ITSM clients (vulnaware.itsm_integrations.znuny.client). Kept as thin
    # wrappers, rather than inlined at call sites, so existing tests that
    # call n._ca_files() / n._build_ssl_context() directly still work, and so
    # log records stay attributed to "vulnaware.notification.email" (the
    # logger tests attach their collector to) instead of "vulnaware.tls".

    def _ca_files(self) -> list:
        """PEM files to trust, or [] when tls_ca_path is unusable."""
        from vulnaware.tls import ca_files
        return ca_files(self._ca_path, log_prefix="email.tls", logger=log)

    def _build_ssl_context(self) -> ssl.SSLContext:
        """TLS context honouring the three trust settings."""
        from vulnaware.tls import build_ssl_context
        return build_ssl_context(
            self._ca_path, self._verify, self._check_hostname,
            log_prefix="email.tls",
            target=f"{self._host}:{self._port}",
            logger=log,
        )

    def _connect(self) -> smtplib.SMTP:
        """Open a connection secured according to tls_mode.

        self._port is passed to the dialler and read nowhere else — the port
        says where the server is, never what it speaks.
        """
        ctx = self._build_ssl_context()

        if self._mode == "ssl":
            conn = smtplib.SMTP_SSL(self._host, self._port, context=ctx, timeout=_TIMEOUT)
            encrypted = True
        else:
            conn = smtplib.SMTP(self._host, self._port, timeout=_TIMEOUT)
            conn.ehlo()
            if self._mode == "starttls":
                if not conn.has_extn("starttls"):
                    conn.close()
                    raise SmtpTlsUnsupportedError(
                        f"{self._host}:{self._port} does not advertise STARTTLS "
                        f"but notifications.email.tls_mode is 'starttls' — set "
                        f"tls_mode to 'ssl' if the relay uses implicit TLS, or "
                        f"to 'none' if it genuinely has no TLS"
                    )
                conn.starttls(context=ctx)
                conn.ehlo()
                encrypted = True
            else:   # "none" — the operator has said so explicitly
                encrypted = False
                log.warning(
                    "email.tls: tls_mode is 'none' — mail to %s:%s is sent "
                    "unencrypted", self._host, self._port,
                )

        if self._user and self._password:
            # smtplib.login() has NO TLS guard of its own — it checks only that
            # the server advertises AUTH, then sends the password base64-encoded
            # over whatever socket exists.  Refuse rather than hand credentials
            # to a cleartext channel.
            #
            # Only tls_mode 'none' can reach this, and anonymous sends on that
            # mode are deliberately still allowed — a dev catcher needs no
            # credentials, which is the case 'none' exists for.
            if not encrypted:
                conn.close()
                raise SmtpInsecureAuthError(
                    f"refusing to send SMTP credentials to {self._host}:"
                    f"{self._port} over an unencrypted connection — set "
                    f"notifications.email.tls_mode to 'ssl' or 'starttls', or "
                    f"clear notifications.email.smtp_user to send anonymously"
                )
            conn.login(self._user, self._password)
        return conn

    def send(
        self,
        recipients: list,
        subject: str,
        html_body: str,
        text_body: Optional[str] = None,
    ) -> bool:
        """Send an HTML email to *recipients*.

        Returns True on success, False on failure.
        """
        if not recipients:
            return True  # nothing to do
        if not self._host:
            log.error("email.send: smtp_host is empty — email disabled")
            return False

        msg = EmailMessage()
        msg["Subject"] = subject
        msg["From"] = self._from
        msg["To"] = ", ".join(str(r) for r in recipients)

        if text_body:
            msg.set_content(text_body)
        else:
            msg.set_content(
                "Please view this message in an HTML-capable email client."
            )
        msg.add_alternative(html_body, subtype="html")

        try:
            with self._connect() as conn:
                conn.send_message(msg)
            log.info(
                "email.send ok subject=%r recipients=%d",
                subject,
                len(recipients),
            )
            return True
        except (SmtpInsecureAuthError, SmtpTlsUnsupportedError) as exc:
            # Before the generic SMTPException arm: these are misconfigurations
            # to fix, not delivery failures, and the messages name the fix.
            log.error("email.send refused: %s", exc)
            return False
        except smtplib.SMTPException as exc:
            log.error("email.send SMTPException: %s", exc)
            return False
        except Exception as exc:
            log.error("email.send error: %s", exc)
            return False
