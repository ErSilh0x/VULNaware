"""MaxPatrol VM API exporter — one-shot wire-level diagnostic.

    python -m vulnaware.vuln_scanners.MaxpatrolVM.diagnose

Runs the same three HTTP calls as :class:`~vulnaware.vuln_scanners.MaxpatrolVM.exporter.MaxPatrolApiExporter`
— token, PDQL query, CSV export — through the same vendored SDK
(:class:`vulnaware.vuln_scanners.MaxpatrolVM.lib.ptvm.PTVM`), the same config,
and the same TLS/timeout settings the scheduled export uses.  The difference
is what it prints: the SDK's export-path methods swallow every exception and
log only "unable to query PDQL ..." / "no PDQL token", which is why a 400
with a validation error in its body reads identically to a dead network link.
This script calls :meth:`PTVM._request` directly so the raw HTTP status and
response body are visible for each step, instead of only the parsed
``token``/``access_token`` fields the SDK methods extract on success.

Never sends Telegram/email/Jira, never touches the database, and writes no
file — the CSV bytes from the export step are counted and previewed, not
saved to ``maxpatrol_export.csv``, so a diagnostic run cannot race the
scheduled importer over that file.

Exit code is 0 when all three steps return usable data, 1 otherwise — usable
as a healthcheck the same way :mod:`vulnaware.ai.smoke` is.
"""
from __future__ import annotations

import json


def _fail(msg: str) -> int:
    print("FAIL: {}".format(msg))
    return 1


def _print_body(prefix: str, resp) -> None:
    body = resp.content
    if isinstance(body, bytes):
        body = body.decode("utf-8", errors="replace")
    body = body if len(body) <= 800 else body[:800] + "…(truncated)"
    print("{}{}".format(prefix, body))


def main(argv=None) -> int:
    from vulnaware.config import load_settings, setting_truthy
    from vulnaware.vuln_scanners.MaxpatrolVM.exporter import (
        MaxPatrolApiExporter,
        _get_pdql_request,
        _get_ptvm_class,
        _group_ids,
        _REQUEST_TIMEOUT_SECONDS,
    )

    settings = load_settings()
    exporter = MaxPatrolApiExporter(settings)

    if not setting_truthy(exporter._cfg("scanner.maxpatrol.api.enabled", False)):
        print(
            "scanner.maxpatrol.api.enabled is false — nothing to diagnose.\n"
            "Turn it on with: python run_config.py → "
            "set scanner.maxpatrol.api.enabled true → save"
        )
        return 1

    host = (exporter._cfg("scanner.maxpatrol.api.host", "") or "").strip()
    if not host:
        return _fail("scanner.maxpatrol.api.host is not configured")

    group_ids = _group_ids(exporter._cfg("scanner.maxpatrol.api.group_id", ""))
    api_port = int(exporter._cfg("scanner.maxpatrol.api.api_port", 3334) or 3334)
    front_port = int(exporter._cfg("scanner.maxpatrol.api.front_port", 443) or 443)

    client_secret = settings.get_secret("scanner.maxpatrol.api.client_secret") if settings else None
    login = settings.get_secret("scanner.maxpatrol.api.login") if settings else None
    password = settings.get_secret("scanner.maxpatrol.api.password") if settings else None
    missing = [
        name for name, val in
        (("client_secret", client_secret), ("login", login), ("password", password))
        if not val
    ]
    if missing:
        return _fail(
            "missing MaxPatrol API secret(s) in .env: " + ", ".join(missing)
            + " (MP_CLIENT_SECRET / MP_LOGIN / MP_PWD)"
        )

    try:
        PTVM = _get_ptvm_class()
    except ImportError as exc:
        return _fail(f"MaxPatrol SDK unavailable ({exc}); is 'requests' installed?")

    ptvm = PTVM(host, client_secret, login, password)
    ptvm.ptvm_api_port = api_port
    ptvm.ptvm_front_port = front_port
    ptvm.verify = exporter._verify_setting()
    ptvm.request_timeout = _REQUEST_TIMEOUT_SECONDS

    print("host          : {}".format(host))
    print("api_port      : {}".format(api_port))
    print("front_port    : {}".format(front_port))
    print("group_ids     : {!r}".format(group_ids))
    print("verify_tls    : {!r}".format(ptvm.verify))
    print("-" * 68)

    # -- Step 1/3: token endpoint -------------------------------------------
    token_url = "https://" + host + ":" + str(api_port) + "/connect/token"
    print("[1/3] POST {}".format(token_url))
    headers = {"Content-Type": "application/x-www-form-urlencoded"}
    data = {
        "grant_type": "password", "client_id": "mpx", "client_secret": client_secret,
        "scope": "mpx.api", "response_type": "code id_token token",
        "username": login, "password": password,
    }
    try:
        r = ptvm._request("POST", token_url, data=data, headers=headers)
    except Exception as exc:
        return _fail("connect/token request failed: {}".format(exc))

    print("      HTTP {}".format(r.status_code))
    try:
        payload = r.json()
    except Exception:
        payload = None
    access_token = (payload or {}).get("access_token") if isinstance(payload, dict) else None
    if not access_token:
        _print_body("      body: ", r)
        return _fail("no access_token in response — check MP_LOGIN/MP_PWD/MP_CLIENT_SECRET")
    print("      access_token acquired (len {})".format(len(access_token)))
    ptvm.access_token = access_token
    ptvm.authHeader = {"Authorization": "Bearer " + access_token}

    # -- Step 2/3: PDQL query (assets_grid) ---------------------------------
    grid_url = (
        "https://" + host + ":" + str(front_port)
        + "/api/assets_temporal_readmodel/v1/assets_grid"
    )
    print("[2/3] POST {}".format(grid_url))
    print("      selectedGroupIds = {!r}  ({})".format(group_ids, type(group_ids).__name__))
    pdql_request = _get_pdql_request()
    grid_headers = {"Content-Type": "application/json", "Authorization": "Bearer " + access_token}
    grid_body = {
        "pdql": pdql_request, "selectedGroupIds": group_ids,
        "includeNestedGroups": "true", "utcOffset": "+03:00",
    }
    try:
        r = ptvm._request("POST", grid_url, data=json.dumps(grid_body), headers=grid_headers)
    except Exception as exc:
        return _fail("assets_grid request failed: {}".format(exc))

    print("      HTTP {}".format(r.status_code))
    try:
        payload = r.json()
    except Exception:
        payload = None
    pdql_token = (payload or {}).get("token") if isinstance(payload, dict) else None
    if not pdql_token:
        _print_body("      body: ", r)
        return _fail(
            "no \"token\" in response — this is the error the export-path SDK "
            "methods swallow and report only as \"no PDQL token\""
        )
    print("      token={}  isPotentiallySlow={}".format(
        pdql_token, (payload or {}).get("isPotentiallySlow"),
    ))

    # -- Step 3/3: export (not written to disk) -----------------------------
    export_url = grid_url + "/export?pdqlToken=" + pdql_token
    print("[3/3] GET  {}".format(export_url))
    try:
        r = ptvm._request("GET", export_url, headers=ptvm.authHeader)
    except Exception as exc:
        return _fail("export request failed: {}".format(exc))

    print("      HTTP {}".format(r.status_code))
    if r.status_code != 200:
        _print_body("      body: ", r)
        return _fail("export did not return 200 (404 = not ready yet — rerun)")

    content = r.content if isinstance(r.content, bytes) else r.content.encode("utf-8")
    first_line = content.split(b"\n", 1)[0].decode("utf-8", errors="replace")
    print("      {} bytes, starts {!r}".format(len(content), first_line))
    print("-" * 68)
    print("All three steps succeeded — the scheduled export should as well.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
