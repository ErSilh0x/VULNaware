"""Nessus API — one-shot wire-level diagnostic.

    python -m vulnaware.vuln_scanners.Nessus.diagnose

Runs the same calls :class:`~vulnaware.vuln_scanners.Nessus.exporter.NessusApiExporter`
makes on a scheduled tick — folder resolution, scan listing, one scan export,
host enrichment — through the same :class:`vulnaware.vuln_scanners.Nessus.api.NessusClient`,
the same config, and the same TLS/timeout settings. Unlike the scheduled
export, every step here prints the raw HTTP status and a truncated response
body, so an appliance-specific quirk (a required ``template_id``, an
unexpected folder layout, TLS refused) is visible immediately instead of
surfacing as a generic "export failed" days later in the worker log.

Never sends Telegram/email/Jira, never touches the database, and writes no
file into the drop folder — the exported scan is downloaded into memory only,
so a diagnostic run cannot race the scheduled importer over a file.

Exit code is 0 when every step returns usable data, 1 otherwise.
"""
from __future__ import annotations


def _fail(msg: str) -> int:
    print(f"FAIL: {msg}")
    return 1


def main(argv=None) -> int:
    from vulnaware.config import load_settings, setting_truthy
    from vulnaware.vuln_scanners.Nessus.api import NessusApiError, NessusClient
    from vulnaware.vuln_scanners.Nessus.exporter import (
        _CSV_COLUMNS,
        _EXPORTABLE_STATUSES,
        NessusApiExporter,
    )

    settings = load_settings()
    exporter = NessusApiExporter(settings)

    if not setting_truthy(exporter._cfg("scanner.nessus.api.enabled", False)):
        print(
            "scanner.nessus.api.enabled is false — nothing to diagnose.\n"
            "Turn it on with: python run_config.py → "
            "set scanner.nessus.api.enabled true → save"
        )
        return 1

    host = (exporter._cfg("scanner.nessus.api.host", "") or "").strip()
    if not host:
        return _fail("scanner.nessus.api.host is not configured")

    scans_folder = str(exporter._cfg("scanner.nessus.scans_folder", "") or "").strip()
    if not scans_folder:
        return _fail("scanner.nessus.scans_folder is not configured")

    port = int(exporter._cfg("scanner.nessus.api.port", 8834) or 8834)
    sleep_time = int(exporter._cfg("scanner.nessus.api.sleep_time", 10) or 10)

    access_key = settings.get_secret("scanner.nessus.api.access_key") if settings else None
    secret_key = settings.get_secret("scanner.nessus.api.secret_key") if settings else None
    missing = [n for n, v in (("access_key", access_key), ("secret_key", secret_key)) if not v]
    if missing:
        return _fail(
            "missing Nessus API secret(s) in .env: " + ", ".join(missing)
            + " (NESSUS_ACCESS_KEY / NESSUS_SECRET_KEY)"
        )

    verify = exporter._verify_setting()
    client = NessusClient(host, port, access_key, secret_key, verify=verify)

    print(f"host          : {host}")
    print(f"port          : {port}")
    print(f"scans_folder  : {scans_folder!r}")
    print(f"verify_tls    : {verify!r}")
    print("-" * 68)

    # -- Step 1/4: GET /scans — auth + folder resolution --------------------
    print("[1/4] GET /scans")
    try:
        listing = client.list_scans()
    except NessusApiError as exc:
        return _fail(f"GET /scans failed: status={exc.status} body={exc.body}")

    folders = listing.get("folders") or []
    scans = listing.get("scans") or []
    print(f"      folders: {[(f.get('id'), f.get('name')) for f in folders]}")
    print(f"      scans total: {len(scans)}")

    class _Result:
        error = None
    r = _Result()
    folder_id = exporter._resolve_folder(scans_folder, folders, r)
    if folder_id is None:
        return _fail(r.error)
    print(f"      resolved scans_folder -> folder_id={folder_id}")
    print("-" * 68)

    # -- Step 2/4: eligible scans in that folder -----------------------------
    print("[2/4] scans in folder")
    in_folder = [s for s in scans if s.get("folder_id") == folder_id]
    if not in_folder:
        return _fail(f"no scans at all in folder_id={folder_id}")
    for s in in_folder:
        ready = "exportable" if s.get("status") in _EXPORTABLE_STATUSES else "SKIPPED (not ready)"
        print(f"      id={s.get('id')} name={s.get('name')!r} status={s.get('status')} — {ready}")
    exportable = [s for s in in_folder if s.get("status") in _EXPORTABLE_STATUSES]
    if not exportable:
        return _fail("no exportable scans (status must be completed/imported)")
    scan = exportable[0]
    scan_id = scan.get("id")
    print(f"      using scan_id={scan_id} for steps 3-4")
    print("-" * 68)

    # -- Step 3/4: export-request -> poll -> download ------------------------
    print(f"[3/4] POST /scans/{scan_id}/export  (format=csv)")
    try:
        file_id, token = client.export_request(scan_id, _CSV_COLUMNS)
    except NessusApiError as exc:
        return _fail(
            f"export-request failed: status={exc.status} body={exc.body}\n"
            "      (a 400 here is where an appliance-specific required "
            "field, e.g. template_id, would show up)"
        )
    if file_id is None:
        return _fail("export-request returned no file id")
    print(f"      file={file_id} token={token}")

    print(f"      polling GET /scans/{scan_id}/export/{file_id}/status every {sleep_time}s ...")
    import time
    deadline = time.monotonic() + 120
    # Check once immediately (matches exporter.py's poll shape) — an export
    # that's already ready shouldn't cost an unconditional sleep_time wait.
    try:
        status = client.export_status(scan_id, file_id)
    except NessusApiError as exc:
        return _fail(f"export-status failed: status={exc.status} body={exc.body}")
    print(f"      status={status!r}")
    while status != "ready":
        if time.monotonic() >= deadline:
            return _fail("export not ready after 120s — rerun, or raise export_timeout_seconds")
        time.sleep(sleep_time)
        try:
            status = client.export_status(scan_id, file_id)
        except NessusApiError as exc:
            return _fail(f"export-status failed: status={exc.status} body={exc.body}")
        print(f"      status={status!r}")

    try:
        content = client.export_download(scan_id, file_id)
    except NessusApiError as exc:
        return _fail(f"export-download failed: status={exc.status} body={exc.body}")
    first_line = content.split(b"\n", 1)[0].decode("utf-8", errors="replace")
    print(f"      {len(content)} bytes, header: {first_line!r}")
    print("-" * 68)

    # -- Step 4/4: host enrichment --------------------------------------------
    print(f"[4/4] GET /scans/{scan_id} -> hosts[]")
    try:
        details = client.scan_details(scan_id)
    except NessusApiError as exc:
        return _fail(f"scan details failed: status={exc.status} body={exc.body}")
    hosts = details.get("hosts") or []
    print(f"      {len(hosts)} host(s) in this scan")
    if hosts:
        h = hosts[0]
        host_id, hostname = h.get("host_id"), h.get("hostname")
        print(f"      GET /scans/{scan_id}/hosts/{host_id}  (hostname={hostname!r})")
        try:
            hd = client.host_details(scan_id, host_id)
        except NessusApiError as exc:
            return _fail(f"host-details failed: status={exc.status} body={exc.body}")
        info = hd.get("info") or {}
        print(f"      host-ip={info.get('host-ip')!r} host-fqdn={info.get('host-fqdn')!r} "
              f"operating-system={info.get('operating-system')!r}")
    else:
        print("      (no hosts to enrich yet — scan may have no results)")

    print("-" * 68)
    print("All steps succeeded — the scheduled export should as well.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
