"""Greenbone GMP — one-shot wire-level diagnostic.

    python -m vulnaware.vuln_scanners.Greenbone.diagnose

Runs the same calls
:class:`~vulnaware.vuln_scanners.Greenbone.exporter.GreenboneApiExporter`
makes on a scheduled tick — SSH connect + authenticate, GMP authenticate,
tag resolution, task enumeration, one report export — through the same
:class:`vulnaware.vuln_scanners.Greenbone.gmp_client.GreenboneClient` and
the same config. Every step prints what it found, so a real-appliance quirk
(an unexpected GMP response shape, a wrong SSH port, a tag that resolves to
nothing) is visible immediately instead of surfacing as a generic "export
failed" on the worker log.

Deliberately narrower than the scheduled export in one way: this pulls only
the FIRST task's report, not every task, so
``scanner.greenbone.api.export_timeout_seconds`` (the whole-run wall-clock
budget across every task) never applies here — a clean diagnose run does
not guarantee the scheduled export won't hit its deadline on an appliance
with many tasks.

This is also the tool that validates the GMP host-asset response parsing in
``gmp_client.py`` — that code is deliberately defensive because the exact
XML shape of ``get_assets``/``get_tasks``/``get_report`` responses is not
pinned down by anything vendored in this repo (``python-gvm`` only builds
requests, it does not model responses). A mismatch shows up here as an
empty/wrong field, not a crash.

Never sends Telegram/email/Jira, never touches the database, and writes no
file into the drop folder — the exported report is downloaded into memory
only, so a diagnostic run cannot race the scheduled importer over a file.

Exit code is 0 when every step returns usable data, 1 otherwise.
"""
from __future__ import annotations


def _fail(msg: str) -> int:
    print(f"FAIL: {msg}")
    return 1


def main(argv=None) -> int:
    from vulnaware.config import load_settings, setting_truthy
    from vulnaware.vuln_scanners.Greenbone.exporter import (
        _DEFAULT_MIN_QOD,
        _DEFAULT_SSH_PORT,
        GreenboneApiExporter,
    )
    from vulnaware.vuln_scanners.Greenbone.gmp_client import (
        GreenboneApiError,
        GreenboneClient,
    )

    settings = load_settings()
    exporter = GreenboneApiExporter(settings)

    if not setting_truthy(exporter._cfg("scanner.greenbone.api.enabled", False)):
        print(
            "scanner.greenbone.api.enabled is false — nothing to diagnose.\n"
            "Turn it on with: python run_config.py → "
            "set scanner.greenbone.api.enabled true → save"
        )
        return 1

    host = (exporter._cfg("scanner.greenbone.api.host", "") or "").strip()
    if not host:
        return _fail("scanner.greenbone.api.host is not configured")

    tag = str(exporter._cfg("scanner.greenbone.api.tag", "") or "").strip()
    if not tag:
        return _fail("scanner.greenbone.api.tag is not configured")

    ssh_port = int(
        exporter._cfg("scanner.greenbone.api.ssh_port", _DEFAULT_SSH_PORT) or _DEFAULT_SSH_PORT
    )
    min_qod = int(exporter._cfg("scanner.greenbone.min_qod", _DEFAULT_MIN_QOD) or 0)
    known_hosts_file = exporter._known_hosts_file()

    ssh_username = settings.get_secret("scanner.greenbone.api.ssh_username") if settings else None
    ssh_password = settings.get_secret("scanner.greenbone.api.ssh_password") if settings else None
    gmp_username = settings.get_secret("scanner.greenbone.api.username") if settings else None
    gmp_password = settings.get_secret("scanner.greenbone.api.password") if settings else None
    missing = [
        f"{name} ({env})" for name, val, env in (
            ("ssh_username", ssh_username, "GVM_SSH_USERNAME"),
            ("ssh_password", ssh_password, "GVM_SSH_PASSWORD"),
            ("username", gmp_username, "GVM_USERNAME"),
            ("password", gmp_password, "GVM_PASSWORD"),
        )
        if not val
    ]
    if missing:
        return _fail("missing Greenbone secret(s) in .env: " + ", ".join(missing))

    print(f"host          : {host}")
    print(f"ssh_port      : {ssh_port}")
    # ssh_username/gmp_username are deliberately NOT printed: both are
    # registered secrets (masked by Settings.show()), and this output is
    # exactly what an operator might paste into a ticket — matching Nessus's
    # and MaxPatrol's diagnostics, which print no credential-derived value.
    print(f"tag           : {tag!r}")
    print(f"min_qod       : {min_qod}")
    print(f"known_hosts   : {known_hosts_file}")
    print("-" * 68)

    # -- Step 1/4: SSH connect + GMP authenticate ------------------------
    print("[1/4] SSH connect + GMP authenticate")
    try:
        client_cm = GreenboneClient(
            host, ssh_port, ssh_username, ssh_password, gmp_username, gmp_password,
            known_hosts_file=str(known_hosts_file),
        )
        client = client_cm.__enter__()
    except GreenboneApiError as exc:
        return _fail(f"connect/authenticate failed: {exc}")
    print("      authenticated")
    print("-" * 68)

    try:
        # -- Step 2/4: resolve tag -> host set ---------------------------
        print(f"[2/4] get_assets type=host filter=tag=\"{tag}\"")
        try:
            host_map = client.tagged_hosts(tag)
        except GreenboneApiError as exc:
            return _fail(f"tag resolution failed: {exc}")
        print(f"      {len(host_map)} host(s) tagged {tag!r}")
        for ip, info in list(host_map.items())[:5]:
            print(f"      {ip}  fqdn={info.get('fqdn')!r} os={info.get('os')!r}")
        if not host_map:
            return _fail(f"tag {tag!r} matched no host assets")
        print("-" * 68)

        # -- Step 3/4: tasks with a finished report ----------------------
        print("[3/4] get_tasks -> tasks with a finished report")
        try:
            tasks = client.tasks_with_last_report()
        except GreenboneApiError as exc:
            return _fail(f"listing tasks failed: {exc}")
        print(f"      {len(tasks)} task(s) with a report")
        for t in tasks[:5]:
            print(f"      id={t.get('id')} name={t.get('name')!r} report_id={t.get('report_id')}")
        if not tasks:
            return _fail("no tasks with a finished report were found")
        task = tasks[0]
        print(f"      using task_id={task.get('id')} for step 4")
        print("-" * 68)

        # -- Step 4/4: pull one report as CSV Results ---------------------
        print(f"[4/4] get_report report_id={task.get('report_id')} format=CSV_RESULTS")
        try:
            content = client.report_csv(task.get("report_id"), min_qod)
        except GreenboneApiError as exc:
            return _fail(f"report export failed: {exc}")
        if not content:
            return _fail("report export was empty")
        # Real CSV parsing, not splitlines()/split(","): exporter.py's own
        # _filter_and_enrich_csv docstring documents that Summary/Specific
        # Result/Solution routinely contain embedded newlines inside quoted
        # cells (confirmed true of the shipped example_csv.csv) — naive line
        # counting previously over-counted rows by a large factor on a
        # perfectly healthy export, making a fine export look broken.
        import csv
        import io
        rows = list(csv.reader(io.StringIO(content.decode("utf-8-sig", errors="replace"))))
        header, data_rows = (rows[0], rows[1:]) if rows else ([], [])
        print(f"      {len(content)} bytes, {len(data_rows)} row(s)")
        if header:
            print(f"      header: {header!r}")
        ip_col = header.index("IP") if "IP" in header else 0
        in_scope = sum(
            1 for r in data_rows if len(r) > ip_col and r[ip_col] in host_map
        )
        print(f"      {in_scope} row(s) belong to a tagged host (post-filter estimate)")
    finally:
        client_cm.__exit__(None, None, None)

    print("-" * 68)
    print("All steps succeeded — the scheduled export should as well.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
