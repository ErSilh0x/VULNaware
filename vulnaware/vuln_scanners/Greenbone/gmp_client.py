"""Thin GMP (Greenbone Management Protocol) client for the Greenbone exporter.

Grounded in the vendored ``python-gvm`` library at
``3rdResources/Greenbone/python-gvm`` and its docs
(https://greenbone.github.io/python-gvm/). Unlike Nessus's stateless
REST-with-API-key model, GMP is a session protocol: connect, authenticate,
issue commands, disconnect — modelled here as a context manager so
``exporter.py`` can open one session per export run and issue every call
(tagged hosts, tasks, one report per task) through it.

``python-gvm`` is imported lazily inside methods, like every other
network-touching module in this project (see ``Nessus/api.py``), so
importing this package never requires the dependency unless the exporter
actually runs.

Transport: SSH, not TLS
------------------------
The Greenbone Community Edition containers run ``gvmd`` bound **only** to a
Unix socket (``/run/gvmd/gvmd.sock``) — there is no GMP TCP/TLS listener to
connect to at all, on this or any similarly-deployed appliance. The socket is
reached through a locked-down SSH endpoint whose ``sshd_config`` forces every
login (regardless of the requested command) to run
``socat STDIO UNIX-CONNECT:/run/gvmd/gvmd.sock`` — see
``docs/greenbone_setup/`` for the full reference deployment this is modelled
on. ``socat`` only copies bytes; it neither authenticates to Greenbone nor
interprets GMP. python-gvm's own ``SSHConnection.connect()`` already execs an
*empty* remote command (``exec_command("", get_pty=False)``), which is
exactly what the forced command needs — nothing here has to know socat
exists.

This means there are **two independent credential layers**: the SSH login
(``ssh_username``/``ssh_password``, used to build the connection below) and
the GMP protocol login (``gmp_username``/``gmp_password``, used by
``gmp.authenticate()`` in :meth:`GreenboneClient.__enter__`). Losing either
one fails at a different, distinguishable step.

Host key trust is TOFU (trust-on-first-connect,
``auto_accept_host=True`` — required for a non-interactive worker process;
python-gvm's interactive host-key prompt would otherwise block forever on
``input()``) backed by a **persistent** known-hosts file, so a MITM after
the first successful connection is still caught. This is deliberately
stronger than the old TLS path's ``verify_tls: false`` default, which never
pinned anything.

Response parsing caveat
------------------------
``python-gvm`` builds *requests*; it does not model GMP *response* schemas —
those are defined by the ``gvmd`` GMP protocol docs, which are not vendored
here. The host-asset and report parsing below is written defensively
(several fallback lookups, never raising on a missing field) and is exactly
what ``diagnose.py`` exists to validate against a real appliance — see its
module docstring.
"""
from __future__ import annotations

import base64
import logging
import re
from pathlib import Path
from typing import Optional

log = logging.getLogger("vulnaware.scanners.greenbone_api")

# Per-request timeout for the underlying SSH socket. Deliberately not a
# setting — same reasoning as Nessus's _REQUEST_TIMEOUT_SECONDS: the value an
# operator cares about is the export's wall-clock budget
# (scanner.greenbone.api.export_timeout_seconds), not this one.
_REQUEST_TIMEOUT_SECONDS = 60

# c1645568-627a-11e3-a660-406186ea4fc5 — python-gvm's ReportFormatType.CSV_RESULTS.
# Not imported from the enum directly: ReportFormatType.CSV_HOSTS in the same
# enum has a stray '"' baked into its value (a vendored-library bug), so this
# module pins the UUID literal it actually wants rather than trusting the
# enum wholesale.
CSV_RESULTS_FORMAT_ID = "c1645568-627a-11e3-a660-406186ea4fc5"


def _report_payload_text(report_el) -> str:
    """Reconstruct a ``<report>`` element's trailing text payload.

    ``<report>`` carries metadata as child elements (``<owner>``, ``<name>``,
    ``<report_format>``, ...) followed by the actual report payload as plain
    text — which in XML lands on the *tail* of the last child, not on
    ``report_el.text`` (only text before the first child). Concatenating
    ``.text`` with every child's ``.tail`` is correct regardless of how many
    children carry trailing text, and is a no-op when there are no children
    at all (an appliance that puts the payload directly in ``.text``).
    """
    parts = [report_el.text or ""]
    for child in report_el:
        parts.append(child.tail or "")
    return "".join(parts)


class GreenboneApiError(Exception):
    """An SSH connection, GMP authentication, or GMP command failed."""

    def __init__(self, message: str):
        self.message = message
        super().__init__(message)


def _build_connection(*, hostname: str, ssh_port: int, ssh_username: str,
                       ssh_password: str, known_hosts_file: str, timeout: int):
    """Return an SSH connection to the GMP-over-socat endpoint.

    Creates the known-hosts file (and its parent directory) if missing,
    mirroring the reference client in ``docs/greenbone_setup/gpm_test.py`` —
    python-gvm raises a raw ``GvmError`` on a missing parent directory rather
    than creating it, and a fresh deployment won't have this file yet.

    Failures here are raised as :class:`GreenboneApiError` directly, with a
    message naming the actual local filesystem problem — ``__enter__``'s
    catch-all re-raises a ``GreenboneApiError`` unchanged rather than
    burying it under its own generic "connect/authenticate failed" wrapper,
    so a permission error preparing this file is never misreported as a
    network or credentials problem.

    Imports ``gvm`` lazily, like every other network-touching call in this
    module, so importing this module never requires the dependency unless
    the exporter actually runs.
    """
    from gvm.connections import SSHConnection

    path = Path(known_hosts_file)
    if path.is_dir():
        # Path.touch(exist_ok=True) succeeds silently on a directory (its
        # fast path is just os.utime()), so without this check a
        # ssh_known_hosts_file that's actually a directory would sail
        # through here and only fail much later inside paramiko's
        # load_host_keys(), attributed to a connect failure instead of a
        # config mistake.
        raise GreenboneApiError(
            f"scanner.greenbone.api.ssh_known_hosts_file ({path}) is a "
            "directory, not a file"
        )
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.touch(exist_ok=True)
    except OSError as exc:
        raise GreenboneApiError(f"could not prepare known_hosts file {path}: {exc}") from exc

    return SSHConnection(
        hostname=hostname,
        port=ssh_port,
        username=ssh_username,
        password=ssh_password,
        known_hosts_file=str(path),
        # Required for a non-interactive worker process — python-gvm's
        # alternative (auto_accept_host=False) prompts on input() for an
        # unknown host key, which would hang forever with no stdin. The
        # known_hosts file this writes to is persistent (see
        # scanner.greenbone.api.ssh_known_hosts_file), so this is
        # trust-on-FIRST-connect only — a later MITM still fails the lookup
        # against the pinned key. Strictly more verification than the old
        # TLS path's verify_tls=false default, which pinned nothing at all.
        auto_accept_host=True,
        timeout=timeout,
    )


class GreenboneClient:
    """Minimal GMP client — only the calls the Greenbone exporter needs.

    A context manager: entering opens the SSH session (which the appliance's
    forced command bridges to gvmd's GMP socket via socat — see the module
    docstring) and authenticates over GMP; exiting disconnects. Every method
    must be called while the ``with`` block is open.

    Two independent credential pairs: ``ssh_username``/``ssh_password`` log
    into the SSH endpoint; ``gmp_username``/``gmp_password`` authenticate the
    GMP session once connected. Losing either fails at a different step.
    """

    def __init__(
        self,
        host: str,
        ssh_port: int,
        ssh_username: str,
        ssh_password: str,
        gmp_username: str,
        gmp_password: str,
        *,
        known_hosts_file: str,
        timeout: int = _REQUEST_TIMEOUT_SECONDS,
    ):
        self.host = host
        self.ssh_port = ssh_port
        self._ssh_username = ssh_username
        self._ssh_password = ssh_password
        self._gmp_username = gmp_username
        self._gmp_password = gmp_password
        self.known_hosts_file = known_hosts_file
        self.timeout = timeout
        self._gmp = None
        self._cm = None

    def __enter__(self) -> "GreenboneClient":
        # The two gvm imports live INSIDE the try, not at the top of this
        # method: a missing/broken paramiko (SSHConnection's hard dependency
        # — see gvm/connections/__init__.py) must surface as GreenboneApiError
        # like every other failure here, not as a raw ImportError that
        # diagnose.py's narrower `except GreenboneApiError` wouldn't catch.
        connection = None
        try:
            from gvm.protocols.gmp import GMP
            from gvm.transforms import EtreeCheckCommandTransform

            connection = _build_connection(
                hostname=self.host, ssh_port=self.ssh_port,
                ssh_username=self._ssh_username, ssh_password=self._ssh_password,
                known_hosts_file=self.known_hosts_file, timeout=self.timeout,
            )
            self._cm = GMP(connection=connection, transform=EtreeCheckCommandTransform())
            self._gmp = self._cm.__enter__()
            self._gmp.authenticate(self._gmp_username, self._gmp_password)
        except Exception as exc:
            # GMP.__exit__ only closes ITS OWN inner connection once
            # GMP.__enter__ has set that attribute — which happens only
            # after python-gvm has already connected and negotiated a
            # protocol version. If the SSH handshake itself fails (wrong
            # password, host unreachable, host key mismatch), GMP's inner
            # attribute was never set, so self._cm.__exit__() here is a
            # guaranteed no-op — confirmed by reading gvm/protocols/gmp/
            # _gmp.py: __enter__ assigns that attribute only after
            # determine_supported_gmp() (which itself calls connect()
            # first) returns successfully. Without closing the raw
            # `connection` object too, a failed handshake leaks a live
            # paramiko Transport/socket until the appliance's own timeout
            # closes it — one per failed scheduled tick.
            if self._cm is not None:
                try:
                    self._cm.__exit__(None, None, None)
                except Exception:
                    pass
            if connection is not None:
                try:
                    # SSHConnection.disconnect() can itself raise
                    # AttributeError when called on a connection that never
                    # finished connect() — its _stdin/_stdout/_stderr are
                    # only assigned after exec_command() succeeds. Must not
                    # be allowed to mask the original error.
                    connection.disconnect()
                except Exception:
                    pass
            self._cm = None
            self._gmp = None
            if isinstance(exc, GreenboneApiError):
                # Already a specific, correctly-attributed message (e.g. a
                # known_hosts filesystem problem from _build_connection) —
                # re-raise as-is instead of burying it under the generic
                # wrapper below, which would mislabel a local filesystem
                # error as a network/authentication failure.
                raise
            raise GreenboneApiError(f"GMP connect/authenticate failed: {exc}") from exc
        return self

    def __exit__(self, exc_type, exc, tb) -> bool:
        if self._cm is not None:
            try:
                self._cm.__exit__(exc_type, exc, tb)
            except Exception:
                pass
        self._gmp = None
        self._cm = None
        return False

    # -- host assets ---------------------------------------------------

    def tagged_hosts(self, tag: str) -> dict:
        """Return ``{ip: {"fqdn": .., "hostname": .., "os": ..}}`` for host
        assets carrying *tag*.

        Scoping is done server-side via the GMP ``tag=`` filter — a
        documented, standard gvmd filter keyword — with ``rows=-1`` to
        disable pagination. Enrichment fields are parsed defensively: a host
        asset's GMP identifiers/detail element names are not pinned down by
        anything vendored in this repo, so a missing or renamed field
        degrades that one host to IP-only rather than failing the run. See
        the module docstring.
        """
        if '"' in tag:
            # The filter string below interpolates tag unescaped inside a
            # quoted value. A '"' in the tag breaks the filter's own
            # quoting — gvmd's filter parser tends to degrade to a
            # different, unintended host set rather than erroring, which
            # would silently narrow or widen scope. Reject it here instead.
            raise GreenboneApiError(
                f"scanner.greenbone.api.tag ({tag!r}) contains a double-quote, "
                "which breaks the GMP filter syntax — remove it"
            )

        try:
            resp = self._gmp.get_hosts(
                filter_string=f'tag="{tag}" rows=-1', details=True,
            )
        except Exception as exc:
            # Broad on purpose, not just GvmError: SSHConnection.send/read
            # can raise raw OSError/socket.timeout/paramiko.SSHException
            # that python-gvm never wraps, and an lxml parse error isn't a
            # GvmError either. Catching only GvmError let those escape past
            # every caller's `except GreenboneApiError` and fall through to
            # exporter.py's generic "unexpected error" catch-all, losing the
            # "resolving tag failed" attribution.
            raise GreenboneApiError(f"get_hosts failed: {exc}") from exc

        hosts: dict = {}
        for asset in resp.findall("asset"):
            ip = (asset.findtext("name") or "").strip()
            if not ip:
                continue
            hostname = ""
            os_str = ""
            for ident in asset.findall("identifiers/identifier"):
                name = (ident.findtext("name") or "").strip().lower()
                value = (ident.findtext("value") or "").strip()
                if name == "hostname" and not hostname:
                    hostname = value
                elif name == "os" and not os_str:
                    os_str = value
            # A friendlier OS label than the identifiers' CPE string, when
            # gvmd reports one.
            for detail in asset.findall("host/detail"):
                if (detail.findtext("name") or "").strip().lower() == "best_os_txt":
                    friendly = (detail.findtext("value") or "").strip()
                    if friendly:
                        os_str = friendly
                    break
            hosts[ip] = {"fqdn": hostname, "hostname": hostname, "os": os_str}
        return hosts

    # -- tasks / reports -------------------------------------------------

    def tasks_with_last_report(self) -> list:
        """Return ``[{"id": .., "name": .., "report_id": ..}, ...]`` for
        every task with at least one finished report.

        A task with no ``last_report`` is skipped (empty/never-run task),
        not an error.
        """
        try:
            resp = self._gmp.get_tasks(filter_string="rows=-1")
        except Exception as exc:
            # Broad on purpose — see tagged_hosts() for why GvmError alone
            # isn't enough.
            raise GreenboneApiError(f"get_tasks failed: {exc}") from exc

        tasks = []
        for task in resp.findall("task"):
            task_id = task.get("id")
            if not task_id:
                # A <task> with no id can't be exported (the file name is
                # "<stem>_<task_id>.csv" — a None id would collide every
                # other such task into the same filename) and isn't
                # documented anywhere as possible, but skipping it costs
                # nothing and matches the report_id check right below.
                continue
            name = task.findtext("name") or ""
            report_el = task.find("last_report/report")
            if report_el is None:
                continue
            report_id = report_el.get("id")
            if not report_id:
                continue
            tasks.append({"id": task_id, "name": name, "report_id": report_id})
        return tasks

    def report_csv(self, report_id: str, min_qod: int) -> bytes:
        """Return the CSV Results export of *report_id* as raw bytes.

        ``apply_overrides=1`` is deliberate — operator severity adjustments
        made inside Greenbone should reach Vulnaware, matching the
        "scanner severity is operator-adjusted" rule (see CLAUDE.md).
        Severity is NOT filtered here; ``prioritisation.eligible_severities``
        governs that at import, one setting for both ends of the pipeline.

        gvmd wraps a converted (non-XML) report format's payload as
        base64-encoded text inside the ``<report>`` element — but ``<report>``
        has metadata CHILD elements first (``<owner>``, ``<name>``,
        ``<report_format>``, ...), and the payload comes after all of them.
        In XML terms that payload is not ``report_el.text`` (which is only
        the text *before* the first child, here empty) — it is the *tail* of
        the last child element. ``_report_payload_text`` reconstructs it by
        concatenating ``report_el.text`` with every child's ``.tail``, which
        is correct however many children carry trailing text. Confirmed
        against a real appliance response, not assumed from the schema.

        The reassembled text may be line-wrapped (confirmed some gvmd
        versions/formats do this for embedded payloads) — every whitespace
        character is stripped before decoding, not just leading/trailing,
        since whitespace is never semantically part of a base64 payload. A
        genuine decode failure raises :class:`GreenboneApiError` — it must
        NOT fall back to returning the un-decoded text as if it were the
        payload; a JSON/HTML error page or truncated response must never be
        handed back as if it were the CSV (see ``Nessus/api.py`` for the
        same discipline on that source).
        """
        try:
            resp = self._gmp.get_report(
                report_id,
                report_format_id=CSV_RESULTS_FORMAT_ID,
                filter_string=f"apply_overrides=1 min_qod={int(min_qod)}",
                ignore_pagination=True,
                details=True,
            )
        except Exception as exc:
            # Broad on purpose — see tagged_hosts() for why GvmError alone
            # isn't enough. This also covers int(min_qod) raising TypeError
            # on a bad caller value, which previously escaped unwrapped.
            raise GreenboneApiError(f"get_report failed: {exc}") from exc

        report_el = resp.find("report")
        if report_el is None:
            raise GreenboneApiError(f"get_report response for {report_id} had no <report>")
        text = _report_payload_text(report_el)
        stripped = re.sub(r"\s+", "", text)
        if not stripped:
            return b""
        try:
            return base64.b64decode(stripped, validate=True)
        except Exception as exc:
            raise GreenboneApiError(
                f"get_report response for {report_id} was not valid base64: {exc}"
            ) from exc
