# Greenbone / OpenVAS as a Vulnerability Source

Vulnaware pulls its findings from Greenbone either by API (Vulnaware exports the latest report of
every scan task over GMP in .csv format file) or from a .csv file you export by hand from the Greenbone Security
Assistant (GSA). Both paths end in the same drop folder,
`vulnaware/vuln_scanners/Greenbone/vuln_import/`.

This is a **session protocol** — GMP (Greenbone Management Protocol) — nothing like Nessus's
stateless REST-with-API-key model. Vulnaware connects, authenticates, issues commands, 
and disconnects — one session per export tick.

**The transport is SSH, not TLS.** The Greenbone Community Edition containers bind `gvmd` to a
Unix socket only (`/run/gvmd/gvmd.sock`) — there is no GMP TCP port to connect to directly. Reaching it means going through an SSH endpoint whose
`sshd_config` forces every login, regardless of the requested command, to run
`socat STDIO UNIX-CONNECT:/run/gvmd/gvmd.sock` — `socat` just copies bytes between the SSH session
and the socket; it neither authenticates to Greenbone nor interprets GMP:

```text
python-gvm -> SSH -> socat -> /run/gvmd/gvmd.sock -> gvmd
```

This doc covers the Greenbone side: tagging the hosts you want monitored, setting up the SSH
bridge and a GMP account, and wiring it into Vulnaware.


## 1. Tag the hosts you want monitored

Scope is a **tag on host assets**. In the GSA UI,
go to **Assets → Hosts**, select the hosts you want Vulnaware to watch, and assign a tag (e.g.
`vulnaware`). Only findings on tagged hosts are imported; everything else on the appliance is
ignored, however it is scanned.

`scanner.greenbone.api.tag` is **required** whenever `scanner.greenbone.api.enabled` is `true` —
an empty value is a configuration error, never "export every host on the appliance". The tag name
is matched exactly as you typed it when creating the tag.


## 2. Two independent credential layers

There is no single "Greenbone password" — SSH and GMP are authenticated separately, and losing
either one fails at a different, distinguishable step:

- **SSH login** (`ssh_username`/`ssh_password`) — a password-only account on the SSH bridge that
  exists purely to run the forced `socat` command. It has no shell access to anything else and no
  knowledge of Greenbone itself.
- **GMP session** (`username`/`password`) — the actual Greenbone account, authenticated once the
  SSH session is up:

```python
gmp.authenticate(username, password)
```

Create a dedicated GMP account under **Administration → Users** with permission to read host
assets, tasks and reports — it does not need any write permission. The SSH account is set up
alongside the SSH bridge itself (see `docs/greenbone_setup/` for a complete reference deployment:
`setup_greenbone.md`, the `gmp-ssh` sidecar's `Dockerfile`/`sshd_config`/`entrypoint.sh`, and a
working `python-gvm` test script).

| Secret | What it is |
|---|---|
| `GVM_SSH_USERNAME` | Username for the SSH bridge |
| `GVM_SSH_PASSWORD` | Password for the SSH bridge |
| `GVM_USERNAME` | The GMP account's username |
| `GVM_PASSWORD` | The GMP account's password |

All four are saved in `.env`.

**Host key trust.** The first successful connection pins the SSH bridge's host key into a
persistent file (`scanner.greenbone.api.ssh_known_hosts_file`, default
`vulnaware/vuln_scanners/Greenbone/ssh/known_hosts`) — trust-on-first-connect, required because
Vulnaware runs unattended and cannot answer an interactive "is this the right host key?" prompt.
If the SSH bridge's host key legitimately changes (e.g. its container was rebuilt
without a persistent host-key volume), delete the known_hosts file and let the next connection
re-pin.


## 3. Configure Vulnaware

Run the console on the **host** — `set` / `set_secret` / `save`:

```bash
python run_config.py
#   (config)> set scanner.greenbone.api.enabled true
#   (config)> set scanner.greenbone.api.host greenbone.example.local
#   (config)> set scanner.greenbone.api.tag vulnaware
#
#   -- only if your installation differs from the defaults --
#   (config)> set scanner.greenbone.api.ssh_port 2222
#   (config)> set scanner.greenbone.min_qod 70
#
#   -- credentials (four secrets, two layers — see step 2) --
#   (config)> set_secret scanner.greenbone.api.ssh_username
#     Enter value for scanner.greenbone.api.ssh_username: <ssh username>
#   (config)> set_secret scanner.greenbone.api.ssh_password
#     Enter value for scanner.greenbone.api.ssh_password: <hidden, typed twice>
#   (config)> set_secret scanner.greenbone.api.username
#     Enter value for scanner.greenbone.api.username: <gmp username>
#   (config)> set_secret scanner.greenbone.api.password
#     Enter value for scanner.greenbone.api.password: <hidden, typed twice>
#
#   (config)> save
```

`min_qod` is the Quality-of-Detection floor applied to the report export — Greenbone's own web UI
hides results below 70% by default; the raw GMP export does not, unless you tell it to. Lower it
toward 0 to see everything, including low-confidence detections.


## 4. What gets exported

For every scan **task** with at least one finished report, Vulnaware requests that report as CSV
results. It keeps only the rows whose IP belongs to a tagged host,
and enriches them with two more columns — `Host FQDN`, `Host OS`.

Each task is written as its own file — `<export_filename stem>_<task_id>.csv`, e.g.
`greenbone_export_3296cdc8-2764-42a6-be3e-d0c23e5d4009.csv` — so an appliance with several
monitored tasks produces several files in one tick. The importer treats all of them together as
one snapshot of the source. A reference file ships at
`vulnaware/vuln_scanners/Greenbone/example_csv.csv`.

**One row can carry several CVEs — that's the core of this source.** Greenbone's `CVEs` column is
comma-separated (a single Ubuntu Security Advisory result routinely might list 5-10 CVEs). 
Vulnaware expands each row into one finding per CVE, all sharing the same `vulnerable_component` 
(the NVT name) — never split further by affected package, since the package/version detail in
`Specific Result` cannot be attributed to any single CVE in a multi-CVE advisory.

**Two ports, two findings.** When an NVT(network vulnerability test) reports on a specific port (routine for network/service
checks), the port and protocol are appended to the component Vulnaware stores:
`Weak MAC Algorithm(s) Supported (SSH) (tcp/22)`. Without this, the same NVT+CVE on two ports of
one host would hash to the identical identity fingerprint and the second would be silently
discarded as a duplicate.

**Severity is taken from Greenbone's own `Severity` column**, mapped straight through
(`Critical`/`High`/`Medium`/`Low`) — the scanner's severity is the authoritative judgement and is
never second-guessed by the numeric `CVSS` column. The CVSS column is only consulted as a fallback
band (≥9.0 critical, ≥7.0 high, ≥4.0 medium, >0 low) when the `Severity` cell itself is empty.
`Log`/`Debug`/`False Positive` results have no canonical severity mapping and are filtered out by
`prioritisation.eligible_severities`, same as any other out-of-scope severity.

**`findings.description` is substituted from NVD(National Vulnerability Database) at import time**, when available — a deliberate
exception to the rule that importers don't read feed tables. Greenbone's own `Summary` column is
per-advisory, not per-CVE (all CVEs in one USN would otherwise show the identical generic
sentence).

| Column | Example value | Notes |
|---|---|---|
| `IP` | `10.0.0.5` | The asset's address |
| `Hostname` | *(usually empty)* | Greenbone's own column — empty on most credentialed results; falls back to `Host FQDN` when present |
| `Host FQDN` | `web01.corp.local` | Written by the API exporter's host enrichment (resolved from the tagged host list); may be empty (no reverse DNS) |
| `Host OS` | `Ubuntu 22.04` | Same |
| `CVEs` | `CVE-2026-59995,CVE-2026-59996,…` | Comma-separated, often several. Vulnaware's `vuln_id` for this source. **Empty → dropped**, same as any other CVE-less row |
| `Severity` | `Critical` | Mapped straight through — never overridden by the CVSS column when present |
| `CVSS` | `9.4` | Fallback severity band ONLY when `Severity` is empty; stored as `cvss3` |
| `QoD` | `97` | Quality-of-Detection %; results below `scanner.greenbone.min_qod` (default 70) are filtered server-side by the API exporter |
| `NVT Name` | `Ubuntu: Security Advisory (USN-8533-1)` | Fills `vulnerable_component`, with `Port Protocol`/`Port` appended when a real port is present (see below) |
| `Port` / `Port Protocol` | `22` / `tcp` | Appended to `vulnerable_component` as `" (tcp/22)"` when `Port` is non-empty and not `0` — see below |
| `Summary` | `The remote host is missing an update…` | Maps to `description` — may be replaced by the per-CVE NVD description at import time, see below |
| `Solution` | `Please install the updated package(s).` | Maps to `how_to_fix` |

```csv
IP,Port,Port Protocol,CVSS,Severity,QoD,NVT Name,Summary,Solution,CVEs,Host FQDN,Host OS
10.0.0.5,,,9.4,Critical,97,Ubuntu: Security Advisory (USN-8533-1),…,Please install the updated package(s).,"CVE-2026-59995,CVE-2026-59996",web01.corp.local,Ubuntu 22.04
```

A reference file ships at `vulnaware/vuln_scanners/Greenbone/example_csv.csv`.


## 5. Manual CSV instead of the API

If the appliance isn't reachable from the Vulnaware host, leave `scanner.greenbone.api.enabled` at
`false` and drop a CSV Results export into the folder yourself — from the GSA UI, **Reports →
(select a report) → Export → CSV**:

```bash
cp greenbone_report_export.csv vulnaware/vuln_scanners/Greenbone/vuln_import/
```

Successfully imported files are deleted unless `scanner.delete_after_import` is `false`.


## 6. Verify

The export runs on every scanner-import tick — every `scheduling.scanner_import_interval_minutes`
(3 by default), immediately followed by the import of whatever landed in the drop folder. Restart
the worker to trigger a pass now instead of waiting:

```bash
docker compose --profile full restart worker
docker compose logs -f worker | grep -i greenbone
```

Success looks like:

```
greenbone_api_export status=ok files=2
source=greenbone_csv file=greenbone_export_t1.csv read=… imported=… severity_skip=… cve_less_drop=…
source=greenbone_csv file=greenbone_export_t2.csv read=… imported=… severity_skip=… cve_less_drop=…
```

`status=partial` means the drop folder does not hold a complete snapshot this tick — a report
failed to export, or the run hit its wall-clock deadline mid-task. Either way the stale-finding
reconcile is skipped for Greenbone on that run (nothing is deleted as "fixed" based on an
incomplete picture); it retries on the next tick.

With the API path off, you'll see `greenbone_api_export status=skipped (api.enabled=false)` — that
is not an error, it just means only the drop folder is in use.

To check the connection without waiting for a scheduled tick — and to see the raw response at
each step, which the scheduled export's log line does not — run the diagnostic directly:

```bash
docker compose --profile full exec app python -m vulnaware.vuln_scanners.Greenbone.diagnose
```

It connects, authenticates, resolves the tag to a host list, enumerates tasks with a finished
report, and pulls one of them as CSV — printing what it found at each step — then stops. It never
writes into `vuln_import/`, so running it can't race the scheduled importer over a file. This is
also the tool to run first if a real appliance's GMP responses don't match what Vulnaware expects
— the host-asset/task/report XML parsing is written defensively (it degrades rather than crashes
on an unfamiliar field), and `diagnose.py` is where a mismatch becomes visible.


## Troubleshooting

| Log line | Cause |
|---|---|
| `scanner.greenbone.api.host is not configured` | `api.enabled` is `true` but `api.host` is empty |
| `scanner.greenbone.api.tag is not configured` | `api.enabled` is `true` but `api.tag` is empty — it is required, never defaults to "everything" |
| `missing Greenbone secret(s) in .env: …` | Names exactly which of the four are unset — `GVM_SSH_USERNAME` / `GVM_SSH_PASSWORD` / `GVM_USERNAME` / `GVM_PASSWORD` |
| `tag '…' matched no host assets` | No host has that tag assigned — check step 1, or a typo in `api.tag` |
| `no tasks with a finished report were found` | Every task on the appliance has never completed a scan |
| `GMP connect/authenticate failed: …` (SSH auth failure) | Wrong `api.host`/`ssh_port`, or `ssh_username`/`ssh_password` are wrong — check the SSH bridge is up and reachable first (`nc -vz <host> <ssh_port>`) |
| `GMP connect/authenticate failed: …` (after SSH succeeds) | The GMP `username`/`password` are wrong, or that account lacks permission — the SSH layer connected fine, this is the second credential pair |
| `Greenbone client unavailable (…); is 'python-gvm' installed?` | Running outside the Docker image without `python-gvm` |
| Export succeeds but nothing is imported | Check the import log lines next to it — `severity_skip` and `cve_less_drop` explain most of the gap; see step 4 |

## Scope: the tag decides which hosts, Vulnaware decides which findings

Which hosts matter is settled here, at the source — the tag is what makes a host in-scope, and
Vulnaware has no second criticality filter of its own. Everything it imports is already
considered worth watching.

What Vulnaware still filters is the *findings* on those hosts:

- `prioritisation.eligible_severities` (default `critical, high`) — what is stored and scored
- CVE presence — an NVT result with no CVE is dropped outright (see step 4)
- an exploitation signal (KEV, Exploit) — what is notified and ticketed. Greenbone carries no
  Positive Technologies trending signal, so `is_trending` never applies to Greenbone findings.

So widening the tagged host set widens Vulnaware's coverage directly.


### One hostname, several IPs

An asset is identified as `name|ip`, so the same hostname on two addresses is **two assets** —
both sets of findings are imported, both appear on the dashboard, and each gets its own ticket.


## Reference

- Full settings list: [options.md](options.md) → `scanner` section, or run
  `settings scanner` in the console.
- A full reference deployment of the SSH bridge (docker-compose, the `gmp-ssh` sidecar's
  Dockerfile/sshd_config, and a working `python-gvm` test script) lives at
  `docs/greenbone_setup/`.
- Greenbone GMP protocol docs: https://greenbone.github.io/docs/latest/22.4/container/index.html
