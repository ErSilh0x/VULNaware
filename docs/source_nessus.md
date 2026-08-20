# Nessus as a Vulnerability Source

This doc covers the Nessus side: organising the scans you want monitored into a folder, creating
an API key pair, and wiring it into Vulnaware.

## 1. Put the scans you want monitored in one folder

The folder is what scopes the export — Vulnaware exports every scan **in that one folder**, and
nothing outside it. 
In the Nessus UI, **My Scans** (or a custom folder you create) holds the scan 
tasks you run regularly — leave anything you don't want ingested in a
different folder.


## 2. Get the folder name or id

Either works — Vulnaware resolves it via `GET /scans`, which returns every folder **and** every
scan in one call:

- **From the UI** — the folder's display name, exactly as shown in the left-hand scan list
  (e.g. `My Scans`, or a custom folder you created).
- **From the API** — with an access key pair (see step 3):

```bash
curl -sk -H "X-ApiKeys: accessKey=<ACCESS_KEY>; secretKey=<SECRET_KEY>;" \
  "https://<NESSUS_HOST>:8834/folders"
```

The response lists every folder with its `id` and `name`. If the name you configure doesn't
match any folder, Vulnaware's error names every folder it actually found — that's the fastest way
to spot a typo.

## 3. The API account

Vulnaware authenticates with an API key pair.

```
X-ApiKeys: accessKey={accessKey}; secretKey={secretKey};
```

Generate one under **My Account → API Keys** in the Nessus UI (the `session: keys` /
`users: keys` endpoints, if you're scripting it). The account needs *can view* permission on the
scans in the folder you configured.

| Secret | What it is |
|---|---|
| `NESSUS_ACCESS_KEY` | The API key pair's access key |
| `NESSUS_SECRET_KEY` | The API key pair's secret key |

Both saved in `.env` file.


## 4. Configure Vulnaware

Run the console on the **host** — `set` / `set_secret` / `save`:

```bash
python run_config.py
#   (config)> set scanner.nessus.api.enabled true
#   (config)> set scanner.nessus.api.host nessus.example.local
#   (config)> set scanner.nessus.scans_folder "My Scans"
#
#   -- only if your installation differs from the defaults --
#   (config)> set scanner.nessus.api.port 8834
#   (config)> set scanner.nessus.api.sleep_time 10
#
#   -- credentials --
#   (config)> set_secret scanner.nessus.api.access_key
#     Enter value for scanner.nessus.api.access_key: <access key>
#   (config)> set_secret scanner.nessus.api.secret_key
#     Enter value for scanner.nessus.api.secret_key: <hidden, typed twice>
#
#   (config)> save
```

`sleep_time` is how long the exporter waits between polls of the export-status endpoint — the
appliance generates the CSV asynchronously. Raise it on a large scan if the first few polls
always come back "not ready".

## 5. What gets exported

### Nessus CSV

Vulnaware requests a CSV with a fixed set of columns via `POST /scans/{scan_id}/export`. 
It then enriches that CSV with three more columns — `Host IP`, `Host FQDN`, `Host OS` — 
resolved from `GET /scans/{id}` (host list) and `GET /scans/{id}/hosts/{host_id}` 
(per-host detail), because the
raw export's single `Host` column cannot on its own build the `name|ip` asset key Vulnaware needs.
A host with no reverse DNS (no FQDN) degrades gracefully to an IP-only asset rather than 
failing.

Each scan is written as its own file — `<export_filename stem>_<scan_id>.csv`, e.g.
`nessus_export_12.csv` — so a folder with several scan tasks produces several files in one tick.
The importer treats all of them together as one snapshot of the source. A reference file ships at
`vulnaware/vuln_scanners/Nessus/example_csv.csv`.

**Two ports, two findings.** When a plugin reports on a specific port (routine for TLS/service
checks — e.g. the same CVE on `tcp/443` and `tcp/8443`), the port and protocol are appended to the
component Vulnaware stores: `OpenSSL 3.0.x < 3.0.14 Multiple Vulnerabilities (tcp/8443)`.

**Two plugins, two findings — even for the same CVE.** Vulnaware's identity fingerprint includes
the plugin name, so if two different Nessus plugins (a network check and a local/credentialed
check, say) both report the same CVE on the same host, that produces **two** stored findings and,
if both are actionable, two tickets — not one. This is a known limitation of keying identity on
the plugin name rather than a shared version string: there's no clean fix for it within the current architecture without treating
CVE alone as the identity, which would lose the ability to distinguish genuinely different
findings on the same host.

| Column | Example value | Notes |
|---|---|---|
| `Host` | `10.0.0.5` | Classified as an IP or a name if the enrichment columns below are absent |
| `Host IP` | `10.0.0.5` | Written by the API exporter's host enrichment; absent from a hand-copied export |
| `Host FQDN` | `web01.corp.local` | Same — may legitimately be empty (no reverse DNS) |
| `Host OS` | `Ubuntu 22.04` | Same |
| `CVE` | `CVE-2024-4741` (or `CVE-2023-4863, CVE-2023-5217`) | Vulnaware's `vuln_id` for this source. **Empty → dropped**, same as any other CVE-less row |
| `Risk` | `Critical` | Falls back to `Risk Factor` if empty |
| `Name` | `OpenSSL 3.0.x < 3.0.14 Multiple Vulnerabilities` | The plugin name — fills `vulnerable_component`, with `Protocol`/`Port` appended when a real port is present (see below) |
| `Protocol` / `Port` | `tcp` / `443` | Appended to `vulnerable_component` as `" (tcp/443)"` when `Port` is non-empty and not `0` — see below |
| `CVSS v3.0 Base Score` | `9.1` | |
| `CVSS v2.0 Base Score` | `7.5` | |
| `Solution` | `Upgrade to OpenSSL 3.0.14 or later.` | Maps to `how_to_fix` |
| `Description` | `The remote host has …` | Falls back to `Synopsis` if empty |

```csv
Plugin ID,CVE,CVSS v2.0 Base Score,CVSS v3.0 Base Score,Risk,Risk Factor,Host,Protocol,Port,Name,Synopsis,Description,Solution,Host IP,Host FQDN,Host OS
51192,CVE-2024-4741,7.5,9.1,Critical,Critical,10.0.0.5,tcp,443,OpenSSL 3.0.x < 3.0.14 Multiple Vulnerabilities,…,…,Upgrade to OpenSSL 3.0.14 or later.,10.0.0.5,web01.corp.local,Ubuntu 22.04
```

A reference file ships at `vulnaware/vuln_scanners/Nessus/example_csv.csv`.


## 6. Manual CSV instead of the API

If the appliance isn't reachable from the Vulnaware host, leave `scanner.nessus.api.enabled` at
`false` and drop an export into the folder yourself — from the Nessus UI, **Export → CSV** on a
scan:

```bash
cp nessus_scan_export.csv vulnaware/vuln_scanners/Nessus/vuln_import/
```

The folder is watched on every scanner-import tick and any `*.csv` in it is imported. Only
`Host`, `CVE`, `Risk` and `Name` are required — everything else (CVSS columns, `Solution`,
`Description`/`Synopsis`, the host-enrichment columns) is optional. Without the `Host IP` /
`Host FQDN` columns the importer classifies the bare `Host` value itself as an IP or a name.
Successfully imported files are deleted unless `scanner.delete_after_import` is `false`.

## 7. Verify

The export runs on every scanner-import tick — every `scheduling.scanner_import_interval_minutes`
(3 by default), immediately followed by the import of whatever landed in the drop folder. Restart
the worker to trigger a pass now instead of waiting:

```bash
docker compose --profile full restart worker
docker compose logs -f worker | grep -i nessus
```

Success looks like:
```
nessus_api_export status=ok files=2
source=nessus_csv file=nessus_export_12.csv read=… imported=… severity_skip=… cve_less_drop=…
source=nessus_csv file=nessus_export_21.csv read=… imported=… severity_skip=… cve_less_drop=…
```

`status=partial` means the drop folder does not hold a complete snapshot of the folder this tick —
either a scan failed to export, or a scan was skipped because it wasn't `completed`/`imported`
yet (still running, paused, pending, …). Either way the stale-finding reconcile is skipped for
Nessus on that run (nothing is deleted as "fixed" based on an incomplete picture); it retries on
the next tick. A scan left permanently stuck in a terminal non-complete state (`aborted`,
`cancelled`, `stopped`) will keep the reconcile paused indefinitely until it's removed from the
folder or relaunched — keep the folder scoped to scans you actually run regularly (step 1).

With the API path off, you'll see `nessus_api_export status=skipped (api.enabled=false)` — that
is not an error, it just means only the drop folder is in use.

To check the connection without waiting for a scheduled tick — and to see the appliance's raw
HTTP status and response body at each step, which the scheduled export's log line does not — run
the diagnostic directly:

```bash
docker compose --profile full exec app python -m vulnaware.vuln_scanners.Nessus.diagnose
```

It resolves the folder, lists the scans in it with their statuses, exports and downloads the
first eligible one, and enriches its first host — printing the raw status and body at each step —
then stops. It never writes into `vuln_import/`, so running it can't race the scheduled importer
over a file.

## Troubleshooting

| Log line | Cause |
|---|---|
| `scanner.nessus.api.host is not configured` | `api.enabled` is `true` but `api.host` is empty |
| `scanner.nessus.scans_folder is not configured` | `api.enabled` is `true` but `scans_folder` is empty — it is required, never defaults to "everything" |
| `missing Nessus API secret(s) in .env: …` | `NESSUS_ACCESS_KEY` and/or `NESSUS_SECRET_KEY` never set |
| `folder {name/id} not found — available folders: …` | Typo in `scans_folder`, or the API key's account can't see that folder — the error lists every folder it actually found |
| `folder name '…' matches more than one folder (ids: …)` | Two folders share that display name — use the numeric id from the error instead |
| `no exportable scans in folder … (status must be completed/imported)` | Every scan in the folder is still running, paused, or otherwise not holding a finished result |
| `export-request for scan N returned no file id` | The `POST /scans/{id}/export` response had no `file` field — run `diagnose.py`, step 3 surfaces the raw response body (this is where an appliance-specific required field would show up) |
| `scan N export not ready within export_timeout_seconds` | The export never reached `"ready"` within the wall-clock budget for the whole run; raise `export_timeout_seconds` or narrow the folder |
| `Nessus client unavailable (…); is 'requests' installed?` | Running outside the Docker image without `requests` |
| Export succeeds but nothing is imported | Check the import log lines next to it — `severity_skip` (with a large `none` bucket) is normally the largest number, not `cve_less_drop` — see step 5 |

## Scope: the folder decides which scans, Vulnaware decides which findings

Which scans matter is settled here, at the source — the folder is what makes a scan in-scope, and
Vulnaware has no second criticality filter of its own. Everything it imports is already
considered worth watching.

What Vulnaware still filters is the *findings* on those hosts:

- `prioritisation.eligible_severities` (default `critical, high`) — what is stored and scored
- CVE presence — a plugin with no CVE is dropped outright (see step 5)
- an exploitation signal (KEV, Exploit) — what is notified and ticketed.

So widening the folder widens Vulnaware's coverage directly. Keep it to the scans you actually
want tickets and alerts for.

### One hostname, several IPs

An asset is identified as `name|ip`, so the same hostname on two addresses is **two assets** —
both sets of findings are imported, both appear on the dashboard, and each gets its own ticket.

## Reference

- Full settings list: [options.md](options.md) → `scanner` section, or run
  `settings scanner` in the console.
