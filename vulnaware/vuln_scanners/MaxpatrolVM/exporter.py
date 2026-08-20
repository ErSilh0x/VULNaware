"""MaxPatrol VM API exporter — pulls a fresh CSV via the PT VM REST API.

This is the API-driven alternative to a hand-copied CSV: instead of an
operator dropping a file into ``MaxpatrolVM/vuln_import/``, this module logs
in to the MaxPatrol VM appliance, runs the vulnerability PDQL query
(:data:`vulnaware.vuln_scanners.MaxpatrolVM.lib.pdql.pdql_request`) via
``exportByPDQLByGroup()``, and writes the resulting CSV into that same
directory — from where :class:`~vulnaware.vuln_scanners.MaxpatrolVM.importer.MaxPatrolImporter`
picks it up on the next step.  See :class:`vulnaware.vuln_scanners.runner.ScannerImportRunner`
for the export-then-import orchestration.

Auth flow (delegated entirely to the vendored SDK,
:class:`vulnaware.vuln_scanners.MaxpatrolVM.lib.ptvm.PTVM`)::

    ptvm = PTVM(host, client_secret, login, password)
    ptvm.connect()                      # POST /connect/token -> access_token
    ptvm.exportByPDQLByGroup(pdql, out_path, sleep_time, group_id)
        # POST assets_grid (PDQL) -> pdqlToken
        # GET  assets_grid/export?pdqlToken=... -> CSV bytes
        # The export is asynchronous server-side: a 404 means "not ready yet".
        # The SDK retries, adding 2 minutes of backoff per attempt, bounded by
        # export_timeout_seconds (default 900s) and a 20-attempt cap.

Config (``config.yaml``, section ``scanner.maxpatrol``)::

    maxpatrol:
      import_dir: "vulnaware/vuln_scanners/MaxpatrolVM/vuln_import"
      export_filename: "maxpatrol_export.csv"
      api:
        enabled: false      # opt-in — when false, only the CSV drop-folder is used
        host: ""            # MP VM appliance hostname/IP
        api_port: 3334      # OAuth token endpoint (connect())
        front_port: 443     # assets_grid / export endpoint
        group_id: ""        # one group ID; sent on the wire as selectedGroupIds: [id]
        sleep_time: 10      # seconds to wait before the first export fetch attempt
        verify_tls: false   # verify the appliance certificate (default off — see below)
        ca_path: ""         # CA bundle for an internal CA; set = verification on
        export_timeout_seconds: 900   # wall-clock budget for one export, retries included

TLS: the appliance traffic carries MP_LOGIN / MP_PWD / MP_CLIENT_SECRET and the
bearer token they mint, so it is worth verifying.  ``verify_tls`` nonetheless
defaults to **false**, because MaxPatrol VM appliances commonly present a
self-signed certificate and flipping the default would break existing
deployments on upgrade.  When it is off the SDK says so once per run at WARNING
— it no longer suppresses urllib3's warning process-wide either.

Secrets (``.env``, never in config.yaml)::

    MP_CLIENT_SECRET   scanner.maxpatrol.api.client_secret
    MP_LOGIN           scanner.maxpatrol.api.login
    MP_PWD             scanner.maxpatrol.api.password
"""
from __future__ import annotations

import logging
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

log = logging.getLogger("vulnaware.scanners.maxpatrol_api")

# vulnaware/vuln_scanners/MaxpatrolVM/exporter.py -> project root
_PROJECT_ROOT = Path(__file__).resolve().parents[3]

_DEFAULT_IMPORT_DIR = "vulnaware/vuln_scanners/MaxpatrolVM/vuln_import"
_DEFAULT_EXPORT_FILENAME = "maxpatrol_export.csv"

# Per-request connect+read timeout.  Deliberately not a setting: nothing about
# this API's shape justifies tuning it, and the value that matters to an
# operator — how long a whole export may take — is export_timeout_seconds.
_REQUEST_TIMEOUT_SECONDS = 60
_DEFAULT_EXPORT_TIMEOUT = 900


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


@dataclass
class ExportResult:
    """Outcome of one API export attempt."""

    ok: bool = False
    skipped: bool = False           # api.enabled=false — not an error
    file_path: Optional[str] = None
    error: Optional[str] = None
    started_at: datetime = field(default_factory=_utcnow)
    finished_at: Optional[datetime] = None

    def finish(self) -> "ExportResult":
        self.finished_at = _utcnow()
        return self

    def summary(self) -> str:
        if self.skipped:
            return "maxpatrol_api_export status=skipped (api.enabled=false)"
        status = "ok" if self.ok else "error"
        detail = self.file_path if self.ok else self.error
        return f"maxpatrol_api_export status={status} detail={detail!r}"


def _resolve_path(raw: str) -> Path:
    """Resolve a config path; relative paths are anchored to the project root."""
    p = Path(raw)
    return p if p.is_absolute() else _PROJECT_ROOT / p


def _group_ids(raw) -> list:
    """Config's ``group_id`` as the Array the appliance's model binds.

    PT MaxPatrol VM 2.10 developer guide, §3.3 "Получение токена PDQL-запросов",
    Table 14: ``selectedGroupIds`` on ``POST .../v1/assets_grid`` is an Array.
    Handing it a bare string is a 400 (Bad Request) whose JSON body has no
    ``token`` — which is what previously surfaced three frames away, inside the
    vendored SDK, as ``KeyError: 'token'``.  The conversion belongs at this
    edge, not in ``lib/ptvm.py``: that SDK already serialises whatever it is
    given correctly, so the bug was in what Vulnaware handed it, not in it.
    """
    if isinstance(raw, (list, tuple)):
        return [str(v).strip() for v in raw if str(v).strip()]
    s = str(raw or "").strip()
    return [s] if s else []


def _get_ptvm_class():
    """Lazily import the vendored PTVM SDK.

    Kept lazy (like every other network-touching module in this codebase) so
    that importing this module — and therefore the scanner runner — never
    requires ``requests`` to be installed unless the API exporter is actually
    used.
    """
    from vulnaware.vuln_scanners.MaxpatrolVM.lib.ptvm import PTVM
    return PTVM


def _get_pdql_request() -> str:
    from vulnaware.vuln_scanners.MaxpatrolVM.lib.pdql import pdql_request
    return pdql_request


class MaxPatrolApiExporter:
    """Exports a vulnerability CSV from MaxPatrol VM via its REST API."""

    def __init__(self, settings):
        self.settings = settings

    def _cfg(self, key: str, default=None):
        return self.settings.get(key, default) if self.settings else default

    def _verify_setting(self):
        """What to pass to ``requests`` as ``verify``.

        A CA path wins over the boolean: supplying a bundle has no meaning
        other than "verify against this", so requiring the operator to also
        flip ``verify_tls`` would be a trap that fails open.  Returns a str
        (bundle path), or a bool.
        """
        from vulnaware.config import setting_truthy

        ca_path = str(self._cfg("scanner.maxpatrol.api.ca_path", "") or "").strip()
        if ca_path:
            return ca_path
        # setting_truthy, not bool(): a hand-edited config.yaml holding the
        # string "false" must not read as True — the same rule every other
        # enabled-style flag in the project follows.
        return setting_truthy(self._cfg("scanner.maxpatrol.api.verify_tls", False))

    def run(self) -> ExportResult:
        """Run the export.  Never raises — failures are reported on the result."""
        result = ExportResult()

        from vulnaware.config import setting_truthy
        if not setting_truthy(self._cfg("scanner.maxpatrol.api.enabled", False)):
            result.skipped = True
            log.debug("MaxPatrol API export disabled (scanner.maxpatrol.api.enabled=false)")
            return result.finish()

        host = (self._cfg("scanner.maxpatrol.api.host", "") or "").strip()
        if not host:
            result.error = "scanner.maxpatrol.api.host is not configured"
            log.error(result.error)
            return result.finish()

        group_ids = _group_ids(self._cfg("scanner.maxpatrol.api.group_id", ""))
        api_port = int(self._cfg("scanner.maxpatrol.api.api_port", 3334) or 3334)
        front_port = int(self._cfg("scanner.maxpatrol.api.front_port", 443) or 443)
        sleep_time = int(self._cfg("scanner.maxpatrol.api.sleep_time", 10) or 10)

        client_secret = self.settings.get_secret("scanner.maxpatrol.api.client_secret") if self.settings else None
        login = self.settings.get_secret("scanner.maxpatrol.api.login") if self.settings else None
        password = self.settings.get_secret("scanner.maxpatrol.api.password") if self.settings else None
        missing = [
            name for name, val in
            (("client_secret", client_secret), ("login", login), ("password", password))
            if not val
        ]
        if missing:
            result.error = (
                "missing MaxPatrol API secret(s) in .env: " + ", ".join(missing)
                + " (MP_CLIENT_SECRET / MP_LOGIN / MP_PWD)"
            )
            log.error(result.error)
            return result.finish()

        import_dir = _resolve_path(
            self._cfg("scanner.maxpatrol.import_dir", _DEFAULT_IMPORT_DIR)
        )
        import_dir.mkdir(parents=True, exist_ok=True)
        filename = self._cfg("scanner.maxpatrol.export_filename", _DEFAULT_EXPORT_FILENAME)
        out_path = import_dir / filename

        log.info(
            "Starting MaxPatrol API export",
            extra={"host": host, "group_ids": group_ids, "out_path": str(out_path)},
        )

        try:
            PTVM = _get_ptvm_class()
        except ImportError as exc:
            result.error = f"MaxPatrol SDK unavailable ({exc}); is 'requests' installed?"
            log.error(result.error)
            return result.finish()

        ptvm = PTVM(host, client_secret, login, password)
        ptvm.ptvm_api_port = api_port
        ptvm.ptvm_front_port = front_port
        ptvm.sleepBetweenQueryPDQLAndGettingDATA = sleep_time
        ptvm.verify = self._verify_setting()
        ptvm.request_timeout = _REQUEST_TIMEOUT_SECONDS
        ptvm.export_timeout_seconds = int(
            self._cfg("scanner.maxpatrol.api.export_timeout_seconds",
                      _DEFAULT_EXPORT_TIMEOUT) or _DEFAULT_EXPORT_TIMEOUT
        )

        try:
            ptvm.connect()
        except Exception as exc:  # pragma: no cover - SDK already logs internally
            result.error = f"connect() raised: {exc}"
            log.exception("MaxPatrol connect() failed")
            return result.finish()

        if not getattr(ptvm, "access_token", ""):
            result.error = (
                "authentication failed — no access token returned "
                "(check host/MP_LOGIN/MP_PWD/MP_CLIENT_SECRET)"
            )
            log.error(result.error)
            return result.finish()

        pdql_request = _get_pdql_request()
        try:
            # exportByPDQLByGroup() retries on HTTP 404 internally (export is
            # generated asynchronously server-side) — bounded by
            # export_timeout_seconds (default 900s) and a 20-attempt cap,
            # growing the wait between attempts by 2 minutes each round.
            ptvm.exportByPDQLByGroup(pdql_request, str(out_path), sleep_time, group_ids)
        except Exception as exc:  # pragma: no cover - SDK already logs internally
            result.error = f"exportByPDQLByGroup() raised: {exc}"
            log.exception("MaxPatrol export failed")
            return result.finish()

        if not out_path.exists() or out_path.stat().st_size == 0:
            result.error = (
                f"export did not produce a non-empty file at {out_path} "
                "(export likely still not ready after all retries, or an API error)"
            )
            log.error(result.error)
            return result.finish()

        result.ok = True
        result.file_path = str(out_path)
        log.info("MaxPatrol API export complete", extra={"file": result.file_path})
        return result.finish()
