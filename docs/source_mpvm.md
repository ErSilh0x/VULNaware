# MaxPatrol VM as a Vulnerability Source

Vulnaware pulls its findings from MaxPatrol VM either by API (the appliance runs a PDQL query
and Vulnaware downloads the CSV) or from a CSV you export by hand. Both paths end in the same
drop folder, `vulnaware/vuln_scanners/MaxpatrolVM/vuln_import/`.

This doc covers the MaxPatrol side: creating an asset group for the hosts you actually want
monitored, finding that group's ID, and wiring it into Vulnaware.

## 1. Create an asset group for the critical assets

The group is what scopes the export. Without one, the export covers the whole estate — every
host MaxPatrol knows about — and Vulnaware ingests noise it will only filter out later. Put the
assets you genuinely want watched into one group and export only that.

In the **Активы** (Assets) section, create a group:

![Creating the critical-asset group in MaxPatrol VM](img/ptvm_group.png)

| Field | Value |
|---|---|
| **Название** (Name) | Something recognisable — e.g. `Tier 1` |
| **Описание** (Description) | What the group is for, e.g. "Высший уровень приоритизации активов" |
| **Расположение** (Location) | `Root`, unless you're nesting it under an existing group |

Save the group, then add the critical hosts to it.

## 2. Get the group ID

Vulnaware needs the group's **ID**, not its name — it goes into
`scanner.maxpatrol.api.group_id` and is passed to the appliance as `selectedGroupIds` — an
Array on the wire (PT MaxPatrol VM 2.10 developer guide, §3.3, Table 14) holding your one
configured ID, even though `group_id` itself is a single string.

Two ways to get group ID:
- **From the UI** — open the group; its ID is in the browser address bar.
- **From the API** — with an access token (see step 3):

```bash
curl -sk -H "Authorization: Bearer <ACCESS_TOKEN>" \
  "https://<MP_HOST>:443/api/assets_temporal_readmodel/v2/groups/hierarchy"
```

The response is the full group tree; find your group by its `Название` and take its id.

Two behaviours worth knowing:

- Nested groups **are** included.
- Leaving `group_id` empty means **no group filter at all** — the export covers every asset.

## 3. The API account

Vulnaware authenticates as an ordinary MaxPatrol VM account that has read access to the group 
and vulnerability data.
The OAuth flow is fixed in the vendored PTVM SDK
(`vulnaware/vuln_scanners/MaxpatrolVM/lib/ptvm.py`) — you don't configure any of it:

```
POST https://<MP_HOST>:3334/connect/token
  grant_type=password  client_id=mpx  scope=mpx.api
  username=<MP_LOGIN>  password=<MP_PWD>  client_secret=<MP_CLIENT_SECRET>
```

So you need three secrets:

| Secret | What it is |
|---|---|
| `MP_LOGIN` | The account username |
| `MP_PWD` | That account's password |
| `MP_CLIENT_SECRET` | The OAuth client secret for `client_id=mpx`, from your MaxPatrol VM installation |

By default, two ports are involved and they are different: **3334** for the token endpoint, **443** for the
query/export endpoints.

## 4. Configure Vulnaware

Run the console on the host:

```bash
python run_config.py
#   (config)> set scanner.maxpatrol.api.enabled true
#   (config)> set scanner.maxpatrol.api.host mpvm.example.local
#   (config)> set scanner.maxpatrol.api.group_id <group id from step 2>
#
#   -- only if your installation differs from the defaults --
#   (config)> set scanner.maxpatrol.api.api_port 3334
#   (config)> set scanner.maxpatrol.api.front_port 443
#   (config)> set scanner.maxpatrol.api.sleep_time 10
#
#   -- credentials --
#   (config)> set_secret scanner.maxpatrol.api.client_secret
#     Enter value for scanner.maxpatrol.api.client_secret: <client secret>
#   (config)> set_secret scanner.maxpatrol.api.login
#     Enter value for scanner.maxpatrol.api.login: <account username>
#   (config)> set_secret scanner.maxpatrol.api.password
#     Enter value for scanner.maxpatrol.api.password: <hidden, typed twice>
#
#   (config)> save
```

`sleep_time` is how long the exporter waits before its first attempt to fetch the finished
export — the appliance generates it asynchronously. Raise it on a large group if the first
attempt always misses.

## 5. What gets exported

The PDQL query lives in `vulnaware/vuln_scanners/MaxpatrolVM/lib/pdql.py` and is not
configurable. CSV file droped into `vulnaware/vuln_scanners/MaxpatrolVM/vuln_import/`.
It selects the 15 columns Vulnaware's importer requires, and filters to:

- **Status** — `new`, `inProgress`, `awaitingFix`, `stale`, `overdue` (closed/fixed
  vulnerabilities are not exported)
- **Severity** — `critical`, `high`, `medium`, `low`
- **No row limit** — `limit(0)`

### MaxPatrol VM CSV

**All 15 columns must be present**, with exactly these header names — the importer raises an
error listing anything missing rather than guessing:

| Column | Example value | Notes |
|---|---|---|
| `ip` | `192.11.224.19` | |
| `hostname` | `Hostname1` | |
| `fqdn` | `Hostname1.example.com` | |
| `os` | `Windows 2019 10.0.17763` | Excluded from the identity fingerprint (too noisy) |
| `vulnerable_component` | `7-Zip 26.01 C:\Program files\…` | Part of the identity fingerprint |
| `severity` | `high` | |
| `patch` | `nginx-1.26.2` | Often empty |
| `how_to_fix` | `Для устранения уязвимости обновите 7-Zip.` | Multi-line, quoted |
| `description` | `Уязвимость 7-Zip` | Multi-line, quoted |
| `vuln_id` | `CVE-2026-58052`⏎`PT-2026-53084` | **Newline-joined** list; mixes CVE/BDU/CWE/GHSA/PT/PYSEC |
| `CVSS3` | `3,3` | **Comma decimal separator** |
| `CVSS2` | `8,8` | Comma decimal; often empty |
| `DiscovertTime` | `2026-07-01T01:53:25Z` | ISO-8601 UTC. Spelling is MaxPatrol's — keep it verbatim |
| `trend` | `true` | `true`/`false`. The **only** source of the PT trending scoring bonus |
| `status` | `new` | |

```csv
"ip";"hostname";"fqdn";"os";"vulnerable_component";"severity";"patch";"how_to_fix";"description";"vuln_id";"CVSS3";"CVSS2";"DiscovertTime";"trend";"status"
"192.11.224.19";"Hostname1";"Hostname1.example.com";"Windows 2019 10.0.17763";"7-Zip 26.01 C:\Program files (x86)\Bin\";"low";"";"Обновите 7-Zip до версии 26.02 или новее.";"Уязвимость 7-Zip";"CVE-2026-58052
PT-2026-53084";"3,3";"";"2026-07-01T01:53:25Z";"true";"new"
```
A reference file ships at `vulnaware/vuln_scanners/MaxpatrolVM/example_csv.csv`.


## 6. Manual CSV instead of the API

If the appliance isn't reachable from the Vulnaware host, leave
`scanner.maxpatrol.api.enabled` at `false` and drop an export into the folder 
yourself:

```bash
cp maxpatrol_export.csv vulnaware/vuln_scanners/MaxpatrolVM/vuln_import/
```

The folder is watched on every scanner-import tick and any `*.csv` in it is imported. 
All 15 columns must be present with exactly the expected header names — 
the importer raises an error listing what's missing rather 
than guessing. Successfully imported files are deleted unless
`scanner.delete_after_import` is `false`.

## 7. Verify

The export runs on every scanner-import tick — every
`scheduling.scanner_import_interval_minutes` (5 by default), immediately followed by the import
of whatever landed in the drop folder. Restart the worker to trigger a pass now instead of
waiting:

```bash
docker compose --profile full restart worker
docker compose logs -f worker | grep -i maxpatrol
```

Success looks like:

```
maxpatrol_api_export status=ok detail='/app/vulnaware/vuln_scanners/MaxpatrolVM/vuln_import/maxpatrol_export.csv'
```

With the API path off, you'll see `maxpatrol_api_export status=skipped (api.enabled=false)` —
that is not an error, it just means only the drop folder is in use.

To check the connection without waiting for a scheduled tick — and to see the appliance's raw
HTTP status and response body at each step, which the scheduled export's log line does not —
run the diagnostic directly:

```bash
docker compose --profile full exec app python -m vulnaware.vuln_scanners.MaxpatrolVM.diagnose
```

It makes the same three calls the export does (`connect/token` → `assets_grid` →
`assets_grid/export`) and prints each one's status and body, then stops — it never writes
`maxpatrol_export.csv`, so running it can't race the scheduled importer over that file.

## Troubleshooting

| Log line | Cause |
|---|---|
| `scanner.maxpatrol.api.host is not configured` | `api.enabled` is `true` but `api.host` is empty |
| `missing MaxPatrol API secret(s) in .env: …` | One or more of `MP_CLIENT_SECRET` / `MP_LOGIN` / `MP_PWD` never set |
| `authentication failed — no access token returned` | Wrong host, wrong credentials, or wrong client secret — the token request came back without a token |
| `MaxPatrol SDK unavailable (…); is 'requests' installed?` | Running outside the Docker image without `requests` |
| `export did not produce a non-empty file at …` | The appliance never finished the export. The SDK retries, adding 2 minutes of wait per attempt, bounded by `export_timeout_seconds` (default 900s) and a 20-attempt cap; a very large group can outlast that — narrow the group or raise `sleep_time` |
| `exportByPDQLByGroup() raised: …` | Network or API error mid-export; the SDK logs the detail |
| `unable to query PDQL …` followed by `exportByPDQL: no PDQL token (attempt N)` | The `assets_grid` POST didn't return a `token` — an API error (400/401/403/500), not a network fault. The SDK's exception handling swallows the HTTP status and response body, so this log line alone won't say which. Run `python -m vulnaware.vuln_scanners.MaxpatrolVM.diagnose` to see them: it makes the same three calls (`connect/token` → `assets_grid` → `assets_grid/export`) and prints the raw status and body for each, instead of only the parsed field the SDK method extracts on success |
| Export succeeds but nothing is imported | Check the import log lines next to it — a column-contract failure is reported separately from the export |

## Scope: the group decides which assets, Vulnaware decides which findings

Which hosts matter is settled here, at the source — the group is what makes an asset in-scope,
and Vulnaware has no second criticality filter of its own. Everything it imports is already
considered worth watching.

What Vulnaware still filters is the *findings* on those hosts:

- `prioritisation.eligible_severities` (default `critical, high`) — what is stored and scored
- an exploitation signal (KEV, Trending, Exploit) — what is notified and ticketed

So widening the group widens Vulnaware's coverage directly. Keep the group to the assets you
actually want tickets and alerts for.

Three consequences of that filtering worth knowing:

- **Only eligible severities are stored.** A row whose severity is outside
  `prioritisation.eligible_severities` is skipped at import, not merely left unscored. Widen
  the list and the findings come back on the next export; they are not recovered retroactively.
- **Each export is treated as the current picture.** Findings this source no longer reports are
  deleted, so a fixed vulnerability stops occupying the dashboard instead of lingering
  indefinitely. Anything already notified or ticketed is kept. If an export is truncated —
  a failed file, parse errors, or zero findings — the cleanup is skipped for that run rather
  than deleting assets the export simply didn't reach.

### One hostname, several IPs

An asset is identified as `name|ip`, so the same hostname on two addresses is **two assets** —
both sets of findings are imported, both appear on the dashboard, and each gets its own ticket.
That is deliberate: with a name-only identity the second address's findings were discarded as
duplicates and silently lost.

The trade-off is that identity follows the address. A **DHCP host that changes IP becomes a new
asset**: its findings are re-imported under the new identity, re-notified and re-ticketed, while
the findings under its old address stay in the database — nothing retires them today. Prefer
stable addressing for the assets you put in the group.

## Reference

- Full settings list: [options.md](options.md) → `scanner` section, or run
  `settings scanner` in the console.
