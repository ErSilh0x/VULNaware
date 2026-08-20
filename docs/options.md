# Vulnaware — full options reference

`vulnaware/config.yaml` is gitignored (it holds live operator values). On a fresh clone,
copy the tracked template before first run: `cp vulnaware/config.example.yaml vulnaware/config.yaml`.

Every configurable key, grouped by section. `.env NAME (set_secret)` means the value is a
secret — set it with `set_secret <key>`, never `set`. Everything else is a `config.yaml`
value, set with `set <key> <value>`.

**How `set_secret` prompts.** Seven keys are true passwords and are entered hidden (no echo),
typed twice to confirm: `database.password`, `scanner.maxpatrol.api.password`,
`scanner.nessus.api.secret_key`, `scanner.greenbone.api.ssh_password`,
`scanner.greenbone.api.password`, `proxy.password` and `notifications.email.smtp_password`. Every
other secret — usernames, logins, chat IDs and API tokens alike — is entered visibly in a single
prompt, so a long opaque value can be verified before staging.

### top-level

| Key | Default | Stored in | Description |
|---|---|---|---|
| `mode` | `auto` | `config.yaml` | `auto` (worker sends on schedule) or `manual` (analyst sends by hand) |
| `timezone` | `UTC` | `config.yaml` | IANA timezone for cron, logs and all displayed timestamps |

`mode` decides whether Vulnaware dispatches on its own. Under `manual` the scheduled
notification and ITSM runs do nothing at all — the analyst works the ranked queue and sends
from the vulnerability card's buttons, which stay fully functional. Scanner import, feed
updates, prioritisation scoring, the dashboard and ops health alerts are identical in both
modes; only outbound finding traffic changes.

It is **not** the same as turning a channel off. `notifications.telegram.enabled: false` and
`itsm.<platform>.enabled: false` (e.g. `itsm.jira.enabled`) mean "this channel is not
configured", and the card's buttons then refuse too. `mode: manual` keeps every channel
configured and usable by hand.

```
(config)> set mode semi-auto
  invalid: must be 'auto' or 'manual'
```

A value that reaches the worker without passing that check — from a hand-edited `config.yaml`,
which bypasses validation — resolves to `manual`, with a warning in the log. Sending when the
operator meant not to cannot be taken back; staying quiet is stated at startup, shown as a
`MANUAL` badge in the dashboard navbar, and fixed by correcting the value. A *missing* `mode`
key still means `auto`, so an existing deployment behaves exactly as it did before.

The worker and the dashboard both read the mode at startup, so **changing it requires
restarting the `worker` and `app` containers.**

One setting covers the whole deployment: APScheduler cron triggers, log timestamps, and every
rendered timestamp (dashboard, audit trail, email digest). Timestamps are always **stored** in
UTC — the columns are `TIMESTAMPTZ`, i.e. absolute instants — so changing this re-renders
existing history rather than rewriting it.

The value is validated against the tz database when you `set` it, so a typo is rejected with a
suggestion instead of crashing the worker at startup:

```
(config)> set timezone UT
  invalid: unknown timezone 'UT' — did you mean: UTC, …?
```

`save` also writes `TZ` into `.env`, which docker-compose loads, so Postgres and any
third-party log lines land in the same zone. Log timestamps carry an explicit offset
(`2026-07-29T17:03:22.123+03:00`) so they stay unambiguous and machine-parseable.

### `database`

| Key | Default | Stored in | Description |
|---|---|---|---|
| `database.host` | `127.0.0.1` | `config.yaml` | PostgreSQL server host |
| `database.port` | `5432` | `config.yaml` | PostgreSQL server port |
| `database.name` | `vulnaware` | `config.yaml` | Database name |
| `database.user` | — | `.env` `DB_USER` (set_secret) | Database username |
| `database.password` | — | `.env` `DB_PASSWORD` (set_secret) | Database password |

### `logging`

| Key | Default | Stored in | Description |
|---|---|---|---|
| `logging.format` | `json` | `config.yaml` | 'json' (structured lines) or 'human' (key=value) |
| `logging.level` | `INFO` | `config.yaml` | DEBUG \| INFO \| WARNING \| ERROR \| CRITICAL |

### `scanner`

| Key | Default | Stored in | Description |
|---|---|---|---|
| `scanner.delete_after_import` | `True` | `config.yaml` | Delete source CSV after successful import |
| `scanner.maxpatrol.import_dir` | `vulnaware/vuln_scanners/MaxpatrolVM/vuln_import` | `config.yaml` | MaxPatrol CSV drop folder (watched every tick) |
| `scanner.maxpatrol.export_filename` | `maxpatrol_export.csv` | `config.yaml` | Filename the API exporter writes into import_dir |
| `scanner.maxpatrol.api.enabled` | `False` | `config.yaml` | Pull exports from the MaxPatrol VM API (opt-in) |
| `scanner.maxpatrol.api.host` | `""` | `config.yaml` | MaxPatrol VM appliance host/IP |
| `scanner.maxpatrol.api.api_port` | `3334` | `config.yaml` | OAuth token endpoint port |
| `scanner.maxpatrol.api.front_port` | `443` | `config.yaml` | assets_grid / export endpoint port |
| `scanner.maxpatrol.api.group_id` | `""` | `config.yaml` | Asset group ID for the export; empty = no filter |
| `scanner.maxpatrol.api.sleep_time` | `10` | `config.yaml` | Seconds before the first export-fetch attempt |
| `scanner.maxpatrol.api.verify_tls` | `False` | `config.yaml` | Verify the appliance's TLS certificate |
| `scanner.maxpatrol.api.ca_path` | `""` | `config.yaml` | CA bundle for an internal CA; set = verification on |
| `scanner.maxpatrol.api.export_timeout_seconds` | `900` | `config.yaml` | Wall-clock budget for one export, retries included |
| `scanner.maxpatrol.api.client_secret` | — | `.env` `MP_CLIENT_SECRET` (set_secret) | MaxPatrol API OAuth client secret |
| `scanner.maxpatrol.api.login` | — | `.env` `MP_LOGIN` (set_secret) | MaxPatrol API login |
| `scanner.maxpatrol.api.password` | — | `.env` `MP_PWD` (set_secret) | MaxPatrol API password |
| `scanner.custom_csv.import_dir` | `vulnaware/vuln_scanners/custom_csv/vuln_import` | `config.yaml` | Generic CSV drop folder |
| `scanner.nessus.import_dir` | `vulnaware/vuln_scanners/Nessus/vuln_import` | `config.yaml` | Nessus CSV drop folder (watched every tick) |
| `scanner.nessus.export_filename` | `nessus_export.csv` | `config.yaml` | Filename stem the API exporter writes into import_dir (per scan_id) |
| `scanner.nessus.scans_folder` | `""` | `config.yaml` | Nessus scan folder to export — name or numeric id (required for the API export) |
| `scanner.nessus.api.enabled` | `False` | `config.yaml` | Pull exports from the Nessus API (opt-in) |
| `scanner.nessus.api.host` | `""` | `config.yaml` | Nessus appliance host/IP |
| `scanner.nessus.api.port` | `8834` | `config.yaml` | Nessus API port |
| `scanner.nessus.api.sleep_time` | `10` | `config.yaml` | Seconds between export-status polls |
| `scanner.nessus.api.verify_tls` | `False` | `config.yaml` | Verify the appliance's TLS certificate |
| `scanner.nessus.api.ca_path` | `""` | `config.yaml` | CA bundle for an internal CA; set = verification on |
| `scanner.nessus.api.export_timeout_seconds` | `900` | `config.yaml` | Wall-clock budget for the whole export run, retries included |
| `scanner.nessus.api.access_key` | — | `.env` `NESSUS_ACCESS_KEY` (set_secret) | Nessus API access key |
| `scanner.nessus.api.secret_key` | — | `.env` `NESSUS_SECRET_KEY` (set_secret) | Nessus API secret key |
| `scanner.greenbone.import_dir` | `vulnaware/vuln_scanners/Greenbone/vuln_import` | `config.yaml` | Greenbone CSV drop folder (watched every tick) |
| `scanner.greenbone.export_filename` | `greenbone_export.csv` | `config.yaml` | Filename stem the API exporter writes into import_dir (per task_id) |
| `scanner.greenbone.min_qod` | `70` | `config.yaml` | Quality-of-Detection floor (0-100), matches the GSA UI default |
| `scanner.greenbone.api.enabled` | `False` | `config.yaml` | Pull exports from Greenbone over GMP (opt-in) |
| `scanner.greenbone.api.host` | `""` | `config.yaml` | Greenbone appliance host/IP |
| `scanner.greenbone.api.ssh_port` | `22` | `config.yaml` | SSH port bridging to gvmd's GMP Unix socket (no direct GMP TCP port exists) |
| `scanner.greenbone.api.tag` | `""` | `config.yaml` | Greenbone tag naming the host assets in scope (required for the API export) |
| `scanner.greenbone.api.ssh_known_hosts_file` | `""` | `config.yaml` | Where the SSH host key is pinned after trust-on-first-connect; empty = `vuln_scanners/Greenbone/ssh/known_hosts` |
| `scanner.greenbone.api.export_timeout_seconds` | `900` | `config.yaml` | Wall-clock budget for the whole export run, retries included |
| `scanner.greenbone.api.ssh_username` | — | `.env` `GVM_SSH_USERNAME` (set_secret) | Username for the SSH endpoint bridging to gvmd |
| `scanner.greenbone.api.ssh_password` | — | `.env` `GVM_SSH_PASSWORD` (set_secret) | Password for the SSH endpoint bridging to gvmd |
| `scanner.greenbone.api.username` | — | `.env` `GVM_USERNAME` (set_secret) | Greenbone GMP username (separate from the SSH login) |
| `scanner.greenbone.api.password` | — | `.env` `GVM_PASSWORD` (set_secret) | Greenbone GMP password |

**TLS to the appliance.** This traffic carries `MP_LOGIN`, `MP_PWD`, `MP_CLIENT_SECRET` and the
bearer token they mint — the credential with the most reach in the deployment, since it can
drive scans. `verify_tls` nonetheless defaults to **false**, because MaxPatrol VM appliances
commonly present a self-signed certificate and turning verification on by default would break
existing installs on upgrade. When it is off, the exporter says so once per run:

```
WARNING MaxPatrol API: TLS certificate verification is OFF for mp.corp.local —
        credentials are exposed to anyone on the path.
```

To turn it on, either set `verify_tls true` (appliance certificate signed by a public CA), or
point `ca_path` at your internal CA bundle — which enables verification on its own, since
supplying a CA has no other meaning:

```
(config)> set scanner.maxpatrol.api.ca_path /run/ca/corp-root.pem
```

**Export budget.** The export is generated asynchronously server-side, and the SDK retries while
it answers 404, backing off two minutes each round. `export_timeout_seconds` caps the whole
thing. It matters because the scanner-import job runs every
`scheduling.scanner_import_interval_minutes` (default 3) with `max_instances=1` behind an
advisory lock — so an export that never becomes ready blocks *ingestion*, not just itself. Keep
this comfortably under the interval you are willing to lose. A per-request connect+read timeout
of 60 s applies as well and is not configurable.

**Nessus** is a REST + API-key appliance, not MaxPatrol's PDQL/OAuth model — see
[`source_nessus.md`](source_nessus.md). `scans_folder` is **required** whenever
`scanner.nessus.api.enabled` is true: an empty value never means "export the whole appliance",
it is a configuration error. It accepts either the folder's display name or its numeric id,
resolved via `GET /scans` (which returns every folder and scan in one call). A folder can hold
several scan tasks; each is exported separately as `<export_filename stem>_<scan_id>.csv`, so the
drop folder can hold multiple files from one tick — the import treats them as one snapshot of the
source. `export_timeout_seconds` is the wall-clock budget for **the whole run** (every scan in the
folder), not one scan. TLS defaults to unverified for the same appliance-with-a-self-signed-cert
reason as MaxPatrol; `ca_path` wins over `verify_tls` the same way.

**Greenbone/OpenVAS** speaks GMP — a session protocol (connect, authenticate, issue commands,
disconnect), nothing like Nessus's REST+API-key model or MaxPatrol's PDQL/OAuth — see
[`source_greenbone.md`](source_greenbone.md). Unlike either of those, the transport is **SSH, not
TLS**: the Greenbone Community Edition containers bind `gvmd` to a Unix socket only, reached over
an SSH endpoint whose forced command bridges to it via `socat`. `api.tag` is **required** whenever
`scanner.greenbone.api.enabled` is true: an empty value never means "export every host on the
appliance". It names a Greenbone tag assigned to host assets in the GSA UI — the tag is the only
scope selector, since Greenbone has neither MaxPatrol's asset group nor Nessus's scan folder.
Every task with a finished report is exported separately as `<export_filename stem>_<task_id>.csv`
and then filtered down to rows on tagged hosts, so the drop folder can hold multiple files from
one tick — the import treats them as one snapshot of the source. `min_qod` (default `70`, matching
the GSA UI) drops low-confidence detections server-side. `export_timeout_seconds` is the
wall-clock budget for **the whole run** (every task), not one report.

There are **two independent credential pairs** — `ssh_username`/`ssh_password` log into the SSH
endpoint, `username`/`password` authenticate the GMP session once connected — because losing
either one fails at a different step and the two accounts typically have nothing to do with each
other on the appliance side. The SSH endpoint's host key is trusted on first connect and pinned
into `ssh_known_hosts_file` (a persistent file, not re-verified interactively — Vulnaware runs
unattended), so a later MITM still fails the check even though nothing was verified out-of-band on
that first connection.

### `feeds`

| Key | Default | Stored in | Description |
|---|---|---|---|
| `feeds.cache_dir` | `vulnaware/vuln_feeds` | `config.yaml` | Local cache dir (CISA KEV, FSTEC URL fallback) |
| `feeds.download_dir` | `vulnaware/vuln_feeds` | `config.yaml` | Root dir for per-feed download subfolders |
| `feeds.retry_minutes` | `30` | `config.yaml` | Retry cadence for a FAILED feed (minutes) — independent of cadence_hours below |
| `feeds.vulncheck.api_base` | `https://api.vulncheck.com/v3` | `config.yaml` | VulnCheck v3 API base URL |
| `feeds.vulncheck.api_token` | — | `.env` `VULNCHECK_API_TOKEN` (set_secret) | VulnCheck v3 API token (NVD2 + KEV backups) |
| `feeds.cisa_kev.enabled` | `True` | `config.yaml` | Enable the CISA KEV feed |
| `feeds.cisa_kev.cadence_hours` | `6` | `config.yaml` | CISA KEV refresh cadence (hours) |
| `feeds.cisa_kev.url` | `https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json` | `config.yaml` | CISA KEV JSON endpoint |
| `feeds.vulncheck_kev.enabled` | `True` | `config.yaml` | Enable the VulnCheck KEV feed |
| `feeds.vulncheck_kev.cadence_hours` | `12` | `config.yaml` | VulnCheck KEV refresh cadence (hours) |
| `feeds.vulncheck_kev.download` | `True` | `config.yaml` | Download the backup archive via the API |
| `feeds.vulncheck_kev.index` | `vulncheck-kev` | `config.yaml` | VulnCheck backup index name (KEV dataset) |
| `feeds.vulncheck_kev.file` | `""` | `config.yaml` | Fallback: explicit bulk JSON path (download=false) |
| `feeds.vulncheck_nvd.enabled` | `True` | `config.yaml` | Enable the VulnCheck NVD++ feed |
| `feeds.vulncheck_nvd.cadence_hours` | `12` | `config.yaml` | NVD++ refresh cadence (hours) |
| `feeds.vulncheck_nvd.download` | `True` | `config.yaml` | Download the backup archive via the API |
| `feeds.vulncheck_nvd.index` | `nist-nvd2` | `config.yaml` | VulnCheck backup index name (NVD 2.0 mirror) |
| `feeds.vulncheck_nvd.dir` | `""` | `config.yaml` | Fallback: dir of .json.gz files (download=false) |
| `feeds.fstec_bdu.enabled` | `True` | `config.yaml` | Enable the FSTEC BDU feed |
| `feeds.fstec_bdu.cadence_hours` | `12` | `config.yaml` | FSTEC BDU refresh cadence (hours) |
| `feeds.fstec_bdu.hf_dataset` | `CIRCL/Vulnerability-FSTEC` | `config.yaml` | HuggingFace dataset id (CIRCL FSTEC export) |
| `feeds.fstec_bdu.hf_split` | `train` | `config.yaml` | HuggingFace dataset split |
| `feeds.fstec_bdu.hf_token` | — | `.env` `HF_TOKEN` (set_secret) | HuggingFace token (optional — dataset is public) |
| `feeds.fstec_bdu.url` | `""` | `config.yaml` | Fallback: direct CSV/JSON/JSONL URL (hf_dataset empty) |

#### `prioritisation`

| Key | Default | Stored in | Description |
|---|---|---|---|
| `prioritisation.eligible_severities` | `critical, high` | `config.yaml` | Severities to import and prioritise (comma-sep) |
| `prioritisation.score_weights.kev_bonus` | `3.0` | `config.yaml` | Bonus: CVE in CISA/VulnCheck KEV |
| `prioritisation.score_weights.trending_bonus` | `2.0` | `config.yaml` | Bonus: PT trending flag from the MaxPatrol CSV `trend` column (skipped for other scanners) |
| `prioritisation.score_weights.ransomware_bonus` | `1.0` | `config.yaml` | Bonus: ransomware association |
| `prioritisation.score_weights.exploit_bonus` | `1.0` | `config.yaml` | Bonus: public exploit in VulnCheck XDB |

Three things about these that the one-line descriptions can't carry:

- **`eligible_severities` gates the import too.** A row whose severity is not in this list is
  never stored, not merely left unscored — including `unknown`, the value an unparseable or
  empty severity cell normalizes to. Widening the list later does not retroactively bring back
  what was skipped; those findings return on the next scanner import.
- **Severity is the only floor — there is no CVSS floor.** The scanner's severity is the
  authoritative judgement and may have been levelled up in the scanner environment for reasons
  Vulnaware cannot see, so it legitimately diverges from the CVSS base score. CVSS is used to
  *rank* findings, not to admit them; a finding with no CVSS from any source is unscorable and
  therefore stays out of scope.
- **The score weights decide rank, not whether anyone is told.** Notification and ticketing
  require at least one exploitation signal (KEV, Trending, Exploit) — see below. A severe
  finding carrying none of them is stored, scored and shown on the dashboard, but never sent.

### `notifications`

| Key | Default | Stored in | Description |
|---|---|---|---|
| `notifications.batch_size` | `200` | `config.yaml` | Max findings sent per notify run (rest go next tick) |
| `notifications.telegram.enabled` | `False` | `config.yaml` | Enable Telegram notifications |
| `notifications.telegram.bot_token` | — | `.env` `TG_BOT_TOKEN` (set_secret) | Telegram bot token (see docs/telegram.md) |
| `notifications.telegram.chat_id` | — | `.env` `TG_CHAT_ID` (set_secret) | Telegram chat/channel for vuln cards |
| `notifications.telegram.group_chat_id` | — | `.env` `TG_GROUP_CHAT_ID` (set_secret) | Second chat/group for vuln cards (optional) |
| `notifications.telegram.ops_chat_id` | — | `.env` `TG_OPS_CHAT_ID` (set_secret) | Telegram chat for ops/health alerts (optional) |
| `notifications.telegram.rate_limit_per_minute` | `20` | `config.yaml` | Outbound messages per minute cap |
| `notifications.telegram.hide_assets` | `False` | `config.yaml` | Redact hostname/FQDN from cards |
| `notifications.email.enabled` | `False` | `config.yaml` | Enable email notifications |
| `notifications.email.hide_assets` | — | `config.yaml` | Redact assets in email (falls back to telegram toggle) |
| `notifications.email.smtp_host` | `""` | `config.yaml` | SMTP server host |
| `notifications.email.smtp_port` | `587` | `config.yaml` | SMTP server port (any port; does not imply a TLS mode) |
| `notifications.email.tls_mode` | `starttls` | `config.yaml` | How to secure the SMTP connection: `starttls` \| `ssl` \| `none` |
| `notifications.email.smtp_user` | — | `.env` `SMTP_USER` (set_secret) | SMTP username |
| `notifications.email.smtp_password` | — | `.env` `SMTP_PASSWORD` (set_secret) | SMTP password |
| `notifications.email.from_address` | `""` | `config.yaml` | From: address for outbound mail |
| `notifications.email.tls_ca_path` | `""` | `config.yaml` | SMTP CA: PEM file or dir of PEMs (adds to system store) |
| `notifications.email.tls_verify` | `True` | `config.yaml` | Verify the SMTP server certificate (false = accept any) |
| `notifications.email.tls_check_hostname` | `True` | `config.yaml` | Check the SMTP cert matches the hostname |
| `notifications.email.to_addresses` | `[]` | `config.yaml` | Vuln digest recipients (comma-sep) |
| `notifications.email.ops_to_addresses` | `[]` | `config.yaml` | Ops/health alert recipients (comma-sep) |

On the four SMTP TLS settings — see [email_notify.md](email_notify.md) § TLS trust for the
full walkthrough:

- **`tls_mode` alone decides the transport; the port number has no say.** A port is where the
  relay listens, not what it speaks — implicit TLS on `13465` and STARTTLS on `2525` are both
  ordinary. `starttls` against a relay that does not advertise it **fails the send** rather than
  falling back to cleartext, and an unrecognised value falls back to `starttls`, never `none`.
- **`tls_ca_path` adds to the system trust store, it does not replace it.** Configuring an
  internal CA therefore never breaks sending to a public relay. It takes a single PEM file or a
  directory, which is scanned non-recursively for `*.pem` / `*.crt` / `*.cer`. It is a path
  *inside the container* — `/run/ca` is where `./certs/ca` is mounted on the worker.
- **A self-signed certificate can be its own trust anchor.** With no CA behind the relay, point
  `tls_ca_path` at the server's own certificate and verification passes normally.
- **`tls_check_hostname: false` still verifies the chain** — it waives only the CN/SAN match, so
  it is a much smaller compromise than `tls_verify: false`, which accepts any certificate at all
  and logs an unsuppressible warning on every connection.

### `itsm`

There is no single `itsm.enabled` / `itsm.platform` pair — each supported platform has its own
sub-block, each with its own `enabled`. Exactly one may be `true` at a time; that is the platform
tickets go to. Zero enabled means "no ITSM configured" (the ticketing job is never registered).
More than one enabled is refused, with a health alert, rather than picked arbitrarily.

| Key | Default | Stored in | Description |
|---|---|---|---|
| `itsm.jira.enabled` | `False` | `config.yaml` | Enable ticketing into Jira Service Management |
| `itsm.jira.base_url` | `""` | `config.yaml` | Jira base URL, e.g. https://org.atlassian.net |
| `itsm.jira.project_key` | `""` | `config.yaml` | Jira project key for new tickets |
| `itsm.jira.user` | — | `.env` `JIRA_USER` (set_secret) | Jira account (email) the API token belongs to |
| `itsm.jira.api_token` | — | `.env` `JIRA_API_TOKEN` (set_secret) | Jira API token |
| `itsm.jira.request_type` | `""` | `config.yaml` | JSM request type NAME for new tickets (as shown in the portal) |
| `itsm.jira.api_version` | `3` | `config.yaml` | 3 = Jira Cloud (ADF), 2 = Server/Data Center (update path only) |
| `itsm.osTicket.enabled` | `False` | `config.yaml` | Enable ticketing into osTicket |
| `itsm.osTicket.base_url` | `""` | `config.yaml` | osTicket base URL, e.g. http://helpdesk.corp:8081 |
| `itsm.osTicket.api` | — | `.env` `OSTICKET_API_KEY` (set_secret) | osTicket API key; must be bound to this host's source IP |
| `itsm.osTicket.from_name` | `""` | `config.yaml` | Submitter name new tickets are opened as |
| `itsm.osTicket.from_email` | `""` | `config.yaml` | Submitter email new tickets are opened as; stays constant across runs |
| `itsm.osTicket.topic_id` | `""` | `config.yaml` | Help topic id for new tickets; empty = osTicket default |
| `itsm.osTicket.priority_ids` | `""` | `config.yaml` | Optional severity→priorityId map, e.g. `critical=4,high=3,medium=2,low=1,info=1`; empty = osTicket default |
| `itsm.znuny.enabled` | `False` | `config.yaml` | Enable ticketing into Znuny |
| `itsm.znuny.base_url` | `""` | `config.yaml` | Znuny base URL, e.g. https://znuny.corp:8443 |
| `itsm.znuny.webservice` | `""` | `config.yaml` | Name the GenericInterface web service was imported under (Admin → Web Services), e.g. `GenericTicketConnectorREST` |
| `itsm.znuny.user` | — | `.env` `ZNUNY_USER` (set_secret) | Znuny agent login (UserLogin) tickets are created/updated as |
| `itsm.znuny.password` | — | `.env` `ZNUNY_PASSWORD` (set_secret) | Znuny agent password |
| `itsm.znuny.queue` | `""` | `config.yaml` | Queue name new tickets are filed into |
| `itsm.znuny.state` | `""` | `config.yaml` | State name for new tickets, e.g. `new` |
| `itsm.znuny.type` | `""` | `config.yaml` | Optional ticket Type name; empty = Znuny default |
| `itsm.znuny.customer_user` | `""` | `config.yaml` | Required — any syntactically valid email works and doesn't need to be a real Znuny customer, but stock Znuny's default SysConfig rejects `@example.<tld>` addresses specifically; `root@localhost` is on Znuny's own default bypass allowlist |
| `itsm.znuny.priority_names` | `""` | `config.yaml` | Optional severity→PriorityName map, e.g. `critical=4 high,high=4 high,medium=3 normal`. Priority is required by Znuny for every ticket; an uncovered severity or an empty setting falls back to `3 normal` |
| `itsm.znuny.tls_ca_path` | `""` | `config.yaml` | PEM file or dir of PEMs trusted for the Znuny TLS certificate (adds to system store) |
| `itsm.znuny.tls_verify` | `True` | `config.yaml` | Verify the Znuny server certificate (`false` = accept any, still encrypted) |
| `itsm.znuny.tls_check_hostname` | `True` | `config.yaml` | Check the Znuny certificate matches the hostname (chain is still verified either way) |
| `itsm.glpi.enabled` | `False` | `config.yaml` | Enable ticketing into GLPI |
| `itsm.glpi.base_url` | `""` | `config.yaml` | GLPI base URL, e.g. https://glpi.corp:8440 |
| `itsm.glpi.client_id` | — | `.env` `GLPI_CLIENT_ID` (set_secret) | OAuth client id (Setup → OAuth clients), password grant must be allowed on it |
| `itsm.glpi.client_secret` | — | `.env` `GLPI_CLIENT_SECRET` (set_secret) | OAuth client secret |
| `itsm.glpi.user` | — | `.env` `GLPI_USER` (set_secret) | GLPI account tickets are created/updated as (OAuth password-grant username) |
| `itsm.glpi.password` | — | `.env` `GLPI_PASSWORD` (set_secret) | GLPI account password |
| `itsm.glpi.entities_id` | `""` | `config.yaml` | Optional entity id new tickets are filed into, sent as the `GLPI-Entity` header (not a ticket field — GLPI's own schema marks the ticket's entity read-only); empty = the account's own default entity |
| `itsm.glpi.itilcategories_id` | `""` | `config.yaml` | Optional ITIL category id for new tickets; empty = GLPI default (uncategorized) |
| `itsm.glpi.type` | `""` | `config.yaml` | Ticket type: `incident` or `request`; empty/unrecognised falls back to `incident` |
| `itsm.glpi.urgency_names` | `""` | `config.yaml` | Optional severity→urgency map (1-5), e.g. `critical=5,high=4,medium=3,low=2,info=1`; empty or an uncovered severity falls back to `3` (Medium). `priority` is left to GLPI's own urgency × impact computation |
| `itsm.glpi.tls_ca_path` | `""` | `config.yaml` | PEM file or dir of PEMs trusted for the GLPI TLS certificate (adds to system store) |
| `itsm.glpi.tls_verify` | `True` | `config.yaml` | Verify the GLPI server certificate (`false` = accept any, still encrypted) |
| `itsm.glpi.tls_check_hostname` | `True` | `config.yaml` | Check the GLPI certificate matches the hostname (chain is still verified either way) |

Worth knowing about each:

- **Jira must be a Jira Service Management project.** Tickets are created through
  `POST /rest/servicedeskapi/request` so each carries a request type — that is what puts it in
  the portal and the queue and starts the SLA clock. A plain Jira Software project has no
  service desk and will fail at startup with the list of ones that do exist. There is no
  work/issue type setting — the request type determines the work type ("work type" being Jira's
  current name for "issue type"). `jira.request_type` is matched by name, case-insensitively, and
  resolved to an id once per run.
- **osTicket's stock API is create-only** — no update, no lookup. A host's first ticket is the
  only one it ever gets; later findings on that host are recorded against the same ticket number
  without notifying the desk again. See [docs/itsm_osticket.md](itsm_osticket.md).
- **Znuny tickets support real updates**, unlike osTicket's — a later finding on an already-
  ticketed host appends a new article to that ticket rather than only being recorded locally.
  `itsm.znuny.webservice` must match the name the GenericInterface connector YAML was imported
  under; it is not installed by default. See [docs/itsm_znuny.md](itsm_znuny.md).
- **GLPI tickets also support real updates**, via a followup posted to the ticket. Targets
  GLPI's v2 ("high-level") API — OAuth2, not the legacy App-Token/session API — so it needs an
  OAuth client (Setup → OAuth clients, password grant allowed) in addition to a regular GLPI
  account. No Ticket field is server-side mandatory, unlike every other platform here — the risk
  is a silently under-specified ticket, not a rejection, which is why `entities_id`/
  `itilcategories_id`/`type`/`urgency_names` all exist as explicit settings rather than being
  left to GLPI's own defaults. See [docs/itsm_glpi.md](itsm_glpi.md).

### `dashboard`

| Key | Default | Stored in | Description |
|---|---|---|---|
| `dashboard.tls_cert` | `/run/secrets/vulnaware.crt` | `config.yaml` | TLS certificate path (PEM) |
| `dashboard.tls_key` | `/run/secrets/vulnaware.key` | `config.yaml` | TLS private key path (PEM) |
| `dashboard.bind_host` | `127.0.0.1` | `config.yaml` | Bind address (loopback by default) |
| `dashboard.bind_port` | `443` | `config.yaml` | Bind port (TLS) |
| `dashboard.session_lifetime` | `28800` | `config.yaml` | Session lifetime in seconds |

### `ai` (beta)

| Key | Default | Stored in | Description |
|---|---|---|---|
| `ai.enabled` | `False` | `config.yaml` | Optional local LLM layer (off = no AI prose) |
| `ai.model` | `ai/qwen3:4B-UD-Q4_K_XL` | `config.yaml` | Model served by Docker Model Runner |
| `ai.base_url` | `http://model-runner.docker.internal/engines/v1` | `config.yaml` | OpenAI-compatible base URL of the model runner |
| `ai.language` | `en` | `config.yaml` | LLM output language: en \| ru (governs the prompt only) |
| `ai.max_tokens` | `512` | `config.yaml` | LLM generation token limit |
| `ai.temperature` | `0.3` | `config.yaml` | LLM sampling temperature |
| `ai.timeout_seconds` | `30` | `config.yaml` | HTTP timeout per LLM request (seconds) |
| `ai.max_calls_per_run` | `50` | `config.yaml` | Max LLM calls per enrichment pass (rest picked up next pass) |

Under `docker compose`, `ai.model` and `ai.base_url` are supplied by the Model Runner
itself — the `models:` block injects `VULNAWARE_AI_MODEL` and `VULNAWARE_AI_BASE_URL`,
which override the values above.

### `scheduling`

| Key | Default | Stored in | Description |
|---|---|---|---|
| `scheduling.scanner_import_interval_minutes` | `5` | `config.yaml` | Scanner drop-folder poll interval (min) |
| `scheduling.prioritise_interval_minutes` | `60` | `config.yaml` | Prioritisation re-run cadence (minutes) — also generates the AI analysis, which has no cadence of its own |
| `scheduling.notify_interval_hours` | `1` | `config.yaml` | Notification dispatch cadence (hours) |
| `scheduling.itsm_interval_hours` | `4` | `config.yaml` | Ticket create/update cadence (hours) |

### `proxy`

| Key | Default | Stored in | Description |
|---|---|---|---|
| `proxy.url` | `""` | `config.yaml` | Outbound proxy: http:// \| socks4:// \| socks5:// \| socks5h:// host:port |
| `proxy.username` | — | `.env` `PROXY_USER` (set_secret) | Proxy auth username (empty = no auth) |
| `proxy.password` | — | `.env` `PROXY_PASSWORD` (set_secret) | Proxy auth password (empty = no auth) |
| `proxy.feeds.enabled` | `False` | `config.yaml` | Route feed downloads through the proxy |
| `proxy.telegram.enabled` | `False` | `config.yaml` | Route Telegram Bot API calls through the proxy |
| `proxy.itsm.enabled` | `False` | `config.yaml` | Route ITSM API calls through the proxy, whichever platform is active |

This table mirrors the console's `settings` command exactly (both are generated from the
same `setting_registry()` in `vulnaware/config.py`) — run `settings` for the live,
always-current version.

If a hostname you put in one of these settings (or any other `*.base_url` / API host) doesn't
resolve from inside the `app`/`worker` containers even though it resolves fine on the Docker
host, that's not a `config.yaml` setting — see [docker_dns.md](docker_dns.md) for adding a
static hostname → IP mapping via `docker-compose.yml`'s `extra_hosts:`.
