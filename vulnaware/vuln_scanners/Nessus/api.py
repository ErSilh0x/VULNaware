"""Thin REST client for the Nessus API.

Grounded in the vendored docs at ``3rdResources/Nessus/nessus_api_docs/``
(Nessus 10.12.3) — this is a REST + API-key appliance, nothing like
MaxPatrol VM's PDQL + OAuth model, so it is not built on that pattern.

Auth is a single header, no session/token round-trip::

    X-ApiKeys: accessKey={accessKey}; secretKey={secretKey};

Every request goes through :meth:`NessusClient._request`, the single choke
point that applies ``verify`` and ``timeout`` uniformly and never lets a
non-2xx response's body pass as if it were the payload — the same discipline
``lib/ptvm.py::_request`` follows for MaxPatrol, proven per-call by
``tests/test_maxpatrol_api_hardening.py``.
"""
from __future__ import annotations

import logging
from typing import Optional

log = logging.getLogger("vulnaware.scanners.nessus_api")

# Per-request connect+read timeout. Deliberately not a setting — the value an
# operator actually cares about is the export's wall-clock budget
# (scanner.nessus.api.export_timeout_seconds), not this one.
_REQUEST_TIMEOUT_SECONDS = 60


class NessusApiError(Exception):
    """A non-2xx response, or a transport failure, from the Nessus API."""

    def __init__(self, status: Optional[int], body: str):
        self.status = status
        self.body = body
        super().__init__(f"Nessus API error status={status}: {body}")


class NessusClient:
    """Minimal Nessus REST client — only the calls the exporter needs."""

    def __init__(
        self,
        host: str,
        port: int,
        access_key: str,
        secret_key: str,
        *,
        verify=False,
        timeout: int = _REQUEST_TIMEOUT_SECONDS,
    ):
        self.host = host
        self.port = port
        self._access_key = access_key
        self._secret_key = secret_key
        self.verify = verify
        self.timeout = timeout
        self._base_url = f"https://{host}:{port}"

    def _headers(self) -> dict:
        return {
            "X-ApiKeys": f"accessKey={self._access_key}; secretKey={self._secret_key};",
            "Accept": "application/json",
        }

    def _request(
        self,
        method: str,
        path: str,
        *,
        params: Optional[dict] = None,
        json_body: Optional[dict] = None,
        raw: bool = False,
    ):
        """Issue one request. Every call applies ``verify``/``timeout``.

        Returns the parsed JSON body, or raw bytes when ``raw=True`` (used
        for the CSV download). Raises :class:`NessusApiError` on a non-2xx
        response or a transport failure — a JSON error page must never be
        handed back as if it were the payload.
        """
        # Imported lazily, like every other network-touching module here, so
        # importing this package never requires 'requests' unless the API
        # exporter actually runs.
        import requests

        url = f"{self._base_url}{path}"
        try:
            resp = requests.request(
                method,
                url,
                headers=self._headers(),
                params=params,
                json=json_body,
                verify=self.verify,
                timeout=self.timeout,
            )
        except requests.RequestException as exc:
            raise NessusApiError(None, str(exc)) from exc

        if resp.status_code >= 400:
            raise NessusApiError(resp.status_code, resp.text[:500])

        if raw:
            return resp.content
        if not resp.content:
            return {}
        try:
            return resp.json()
        except ValueError:
            return {}

    # -- endpoints --------------------------------------------------------

    def list_scans(self, folder_id: Optional[int] = None) -> dict:
        """``GET /scans`` — returns ``{"folders": [...], "scans": [...]}``.

        Folders and scans come back together in one call, which is what lets
        the exporter resolve a folder *name* to its id without a second
        request.
        """
        params = {"folder_id": folder_id} if folder_id is not None else None
        return self._request("GET", "/scans", params=params)

    def scan_details(self, scan_id: int) -> dict:
        """``GET /scans/{scan_id}`` — includes ``hosts[]`` (host_id, hostname)."""
        return self._request("GET", f"/scans/{scan_id}")

    def host_details(self, scan_id: int, host_id: int) -> dict:
        """``GET /scans/{scan_id}/hosts/{host_id}`` — ``info.host-ip`` / ``host-fqdn`` / ``operating-system``."""
        return self._request("GET", f"/scans/{scan_id}/hosts/{host_id}")

    def export_request(self, scan_id: int, csv_columns: list) -> tuple:
        """``POST /scans/{scan_id}/export`` — returns ``(file_id, token)``.

        ``csv_columns`` is a list of csvColumns keys (see
        ``GET /scans/{id}/export/formats``); each is sent as ``true`` so the
        response CSV carries exactly the columns the importer expects.
        ``template_id`` is documented as required, but the Nessus UI itself
        omits it for a CSV export — diagnose.py surfaces the raw 400 body if
        a given appliance disagrees.
        """
        body = {
            "format": "csv",
            "reportContents": {
                "csvColumns": {col: True for col in csv_columns},
            },
        }
        resp = self._request("POST", f"/scans/{scan_id}/export", json_body=body)
        return resp.get("file"), resp.get("token")

    def export_status(self, scan_id: int, file_id: int) -> str:
        """``GET /scans/{scan_id}/export/{file_id}/status`` — ``"ready"`` when downloadable."""
        resp = self._request("GET", f"/scans/{scan_id}/export/{file_id}/status")
        return resp.get("status", "")

    def export_download(self, scan_id: int, file_id: int) -> bytes:
        """``GET /scans/{scan_id}/export/{file_id}/download`` — raw CSV bytes."""
        return self._request(
            "GET", f"/scans/{scan_id}/export/{file_id}/download", raw=True
        )
