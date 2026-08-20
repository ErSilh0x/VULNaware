# Jira Service Management Setup

Vulnaware creates and maintains **JSM customer requests** for prioritised findings. This doc
covers the Jira side — service desk, account, permissions — and then wiring it into Vulnaware.

Written for **Jira Cloud** first; a [Server / Data Center](#jira-server--data-center) section
at the end covers the differences.

> **This requires a Jira Service Management project.** Vulnaware creates tickets through
> `POST /rest/servicedeskapi/request` so that each one carries a **request type** — that is what
> puts it in the portal and the agent queue and starts its SLA clock. A plain Jira Software
> project has no service desk and no request types, so it will not work.

## What Vulnaware creates

**One request per asset, not per CVE.** All actionable findings for an asset are grouped into
a single ticket, and new CVEs on it are added to that ticket rather than opening new ones.

The asset is identified as `name|ip`, so a **multi-homed host gets one ticket per address** —
the same hostname on two IPs is two assets, and its findings are tracked separately.

| Part of the request | What Vulnaware sets |
|---|---|
| Summary | `[Vulnaware] 7 vulnerabilities on web01.corp.local\|10.0.0.4 [CRITICAL]` |
| Description | Overview table + a detail block per finding — see below |
| Request type | `itsm.jira.request_type`, matched by **name** |
| Work type | Not sent — the request type determines it |
| Priority | Mapped from the host's **highest** severity (applied after create, best-effort) |
| Labels | `vulnaware` and `vulnerability` (same best-effort step) |

Priority mapping: `critical → Highest`, `high → High`, `medium → Medium`, `low → Low`,
`info → Lowest`.

The description has two parts:

1. **An overview table** — CVE, Score, Severity, Component, Flags. The CVE cell also carries
   every alternate identifier for that vulnerability on a second line (BDU, CWE, GHSA, PT,
   PySec, vendor and other ids). **Flags are exploitation signals only** — `CISA KEV`, `KEV`,
   `Exploit`, `Trending`, `Ransomware`. Identifiers used to be listed there too, which made a
   BDU number read as a threat signal; they now sit under the CVE, where they belong.
2. **A detail block per finding** — identifiers, component, and whatever the scanner supplied
   of `description`, `patch` and `how_to_fix`. Fields the scanner left empty are omitted
   entirely rather than rendered blank.

The prose fields are truncated (description and how-to-fix at 1200 characters, patch at 600),
and the detail blocks as a whole are capped. Jira text fields stop at 32,767 characters, and
overflowing that fails the create outright — so on a host with many verbose findings the
overview table is still complete, the detail blocks cover the highest-priority findings, and a
closing line states how many were left out. A shortened description is the design, not data
loss.

> **Only findings with an exploitation signal are ticketed** — CISA KEV, VulnCheck KEV, PT
> Trending, or a known public exploit. A host whose findings are all untagged raises no request,
> however severe they are. See [options.md](options.md).

**Visibility:** the description is part of the request, so it is visible in the customer portal
to the reporter and any participants. Comments Vulnaware adds (new CVEs) are posted as
**internal notes** — agents see them, the portal does not.

On later runs, an existing ticket is **updated**: the description is regenerated from the host's
full current finding set, and a comment is added listing the newly-added CVEs.

> The description is regenerated on every update — anything you type into it will be
> overwritten. Put your own notes in comments.

## 1. Pick or create the service desk project

It must be a **Jira Service Management** project. Note its **key** (the prefix on issue ids —
e.g. `VULN` in `VULN-123`); that is `itsm.jira.project_key`. Vulnaware looks the numeric service
desk id up from the key, so you never have to find it yourself.

Nothing about the project needs to be Vulnaware-specific, but a dedicated project makes the
`vulnaware` label redundant and the queue easier to work.

## 2. Create the API token

1. Open your Atlassian account security settings and create an **API token**.
2. Copy it immediately — it is shown once.
3. The **account email** that owns the token is `itsm.jira.user`.

Vulnaware authenticates with HTTP Basic `email:api_token` over TLS. Use a dedicated service
account rather than a person's account if you can — tickets will be created as whoever owns the
token.

## 3. Pick the request type

`itsm.jira.request_type` is the request type **name** exactly as it appears in the portal —
"Report a vulnerability", "Get IT help". Vulnaware resolves it to an id at the start of every
ticket run, so a rename in Jira means a config change here.

- **Permissions.** The account needs agent access to the service desk, plus *Browse Projects*,
  *Create Issues*, *Edit Issues* and *Add Comments*.
- **Summary and description must be on the request type's form.** They are the only two fields
  Vulnaware sends at create, because `requestFieldValues` rejects anything not on that form
  (*"Field 'x' cannot be set. It is not on the appropriate screen, or unknown."*). Both are
  present on every stock request type.
- **Priority and Labels are optional.** They are applied in a second, best-effort call after
  the request exists. If they are not on the project's edit screen the ticket is still created
  and correct — you just get a warning in the log and no priority.

  The same applies on **update**. A platform `PUT` fails in its entirety if any one field it
  carries is off the edit screen, so priority never rides along with the summary and
  description — otherwise a project without priority on that screen would silently stop
  receiving description updates altogether. Labels are not re-sent on update: Jira replaces the
  whole array, which would strip anything an agent added by hand.

To list the request types the account can actually see:

```bash
# service desk id for the project key
curl -s -u '<email>:<api_token>' \
  "https://<org>.atlassian.net/rest/servicedeskapi/servicedesk" \
  | jq '.values[] | {id, projectKey}'

# request types on that service desk
curl -s -u '<email>:<api_token>' \
  "https://<org>.atlassian.net/rest/servicedeskapi/servicedesk/<id>/requesttype" \
  | jq '.values[] | {id, name}'
```

You don't need the ids — Vulnaware only wants the name — but this is the quickest way to see
the exact spelling. If you get the name wrong, the error message lists the valid ones.

## 4. Configure Vulnaware

Run the console on the **host** — `set` / `set_secret` / `save`:

```bash
python run_config.py
#   (config)> set itsm.jira.base_url https://myorg.atlassian.net
#   (config)> set itsm.jira.project_key VULN
#   (config)> set itsm.jira.request_type "Report a vulnerability"   # exact portal name
#
#   -- credentials --
#   (config)> set_secret itsm.jira.user
#     Enter value for itsm.jira.user: vulnaware@corp.local
#   (config)> set_secret itsm.jira.api_token
#     Enter value for itsm.jira.api_token: <token from step 2>
#
#   (config)> set itsm.jira.enabled true
#   (config)> save
```

`itsm.jira.base_url` is the instance root only — no `/rest/api/...` path, no trailing slash
needed (one is stripped if present).

Restart the `worker` after enabling.

```bash
docker compose --profile full restart worker
```

Cadence is `scheduling.itsm_interval_hours` (default 4). Every job also runs once shortly after
worker start, so a restart is the way to trigger a pass immediately.

If Jira is reachable only through a corporate proxy, switch on `proxy.itsm.enabled` as well —
see the README's proxy section.

## 5. Verify

Prove the credentials, it is the same auth the dispatcher uses:

```bash
curl -s -u '<email>:<api_token>' \
  "https://<org>.atlassian.net/rest/api/3/myself" | jq '{accountId, emailAddress}'
```

Then watch the `worker` logs:

```bash
docker compose logs -f worker | grep -i jira
```

Success looks like:

```
jira: resolved service_desk=10 request_type=25 (Report a vulnerability)
jira: created VULN-123 for host=web01.corp.local|10.0.0.4 findings=7
jira: updated VULN-123 for host=web01.corp.local|10.0.0.4 new_findings=2
```

`itsm.jira: no unticket'd eligible findings` means it worked and there was nothing to do —
every actionable finding already has a ticket.

**Confirm it really is a service request**, not a plain work item that happens to sit in the
project — this is the whole point of the JSM endpoint:

```bash
curl -s -u '<email>:<api_token>' \
  "https://<org>.atlassian.net/rest/servicedeskapi/request/VULN-123" \
  | jq '{issueKey, requestType: .requestType.name}'
```

A request created correctly returns its request type here.


## How deduplication works

Vulnaware tracks the host→ticket mapping in its own database (`finding_state.ticket_id`). It
**never searches Jira** — no JQL, no label lookup. Consequences worth knowing:

- Renaming, moving or re-labelling the ticket in Jira changes nothing; Vulnaware still finds it
  by id.
- **Deleting the ticket in Jira does not make Vulnaware create a new one.** The stored
  `ticket_id` still points at it, every update returns HTTP 404, and the host's findings are
  skipped on each tick. Clear the mapping to let a fresh ticket be created:

```sql
UPDATE finding_state fs
   SET ticket_id = NULL, itsm_sent = false, ticketed_at = NULL
  FROM findings f
 WHERE fs.identity_fp = f.identity_fp
   AND f.asset_key = 'web01.corp.local|10.0.0.4';   -- name|ip, as stored
```

Two filters decide what gets ticketed at all. A finding must be **scope-eligible** (its severity
is in `prioritisation.eligible_severities` — see [`options.md`](options.md)) *and* carry an
**exploitation signal**: CISA KEV, VulnCheck KEV, PT Trending.

The one exception is the dashboard's **Push to ITSM** button, which needs no signal — an analyst
looking at an untagged finding has made that call. Anything pushed that way stays in the ticket:
the description is re-rendered in full on every update, and that rebuild keeps every finding
already carrying a `ticket_id` whatever its signals. The same rule protects a finding whose KEV
flag is zeroed by the stale-feed HOLD rule while its ticket is open — it does not silently
disappear from a ticket that was raised for it.

## SLAs

By design, SLA(service-level agreement) enforcement configured in ITSM, not inside Vulnaware.

Your engine should decide `risk / priority / recommended` remediation target, then send those fields to ITSM. ITSM should own the actual SLA timers, calendars, pause/stop rules, reports, and breach tracking. ITSM SLAs are built around goals, conditions, and calendars.

Example Jira SLA mapping:

| Engine result               | Example Jira field           | Jira SLA |
| --------------------------- | ---------------------------- | -------- |
| Critical, KEV               | `Vuln SLA Class = Critical`  | 24h     |
| High                        | `Vuln SLA Class = High`      | 14 days  |
| Medium                      | `Vuln SLA Class = Medium`    | 30 days  |
| Low                         | `Vuln SLA Class = Low`       | 90 days  |

## Troubleshooting

| Log line | Cause |
|---|---|
| `scheduled: itsm disabled — no job registered` | No `itsm.<platform>.enabled` was true at worker start — set `itsm.jira.enabled` and restart the worker |
| `scheduled: itsm config is ambiguous — more than one ITSM platform is enabled (…)` | Two or more platforms are enabled at once. The job is still registered and ticks normally, but every run resolves the same ambiguity and raises an `itsm_error` health alert on the ops channel — disable all but one to clear it |
| `itsm.jira: disabled — skipping` | `itsm.jira.enabled` turned false after the job was registered |
| `itsm.jira: client could not be built (missing base_url / credentials)` | One of `itsm.jira.base_url`, `JIRA_USER`, `JIRA_API_TOKEN` is empty |
| `itsm.jira: itsm.jira.project_key not set` | `itsm.jira.project_key` never configured |
| `itsm.jira: no unticket'd eligible findings` | Working correctly — nothing new to ticket. Note that in-scope findings with no exploitation signal never appear here |
| `itsm.jira: itsm.jira.request_type not configured` | The setting is empty — no tickets are attempted at all |
| `itsm.jira: request type 'X' not found … (available: …)` | Name mismatch. Copy one of the listed names exactly, including case and spaces |
| `itsm.jira: project key 'X' is not a service desk (available: …)` | The project is not a JSM project, or the account has no agent access to it |
| `itsm.jira: no service desks returned …` | Account has no agent access anywhere, or the site has no JSM |
| `jira.POST /rest/servicedeskapi/request → HTTP 401: …` | Bad email/token pair, or a revoked token |
| `jira.POST /rest/servicedeskapi/request → HTTP 403: …` | Token is valid but the account cannot raise requests on this service desk |
| `jira.POST /rest/servicedeskapi/request → HTTP 400: … cannot be set …` | A field is missing from the request type's form — summary and description must both be on it |
| `jira: priority/labels not applied to VULN-123 …` | Harmless — those fields aren't on the edit screen. The ticket is created and correct, just without a priority |
| `jira.PUT /rest/api/3/issue/VULN-123 → HTTP 404` | Ticket deleted in Jira — clear `ticket_id` (see above) |

A resolution failure (the first four rows) **aborts the whole run before any ticket is created**,
rather than failing host by host.

A failed host doesn't block the others: each host is committed as soon as its ticket exists, so
a crash mid-run never re-creates a ticket that was already made.

## Jira Server / Data Center

Same flow, three differences:

1. **Set the API version to 2:**

   ```bash
   python run_config.py
   #   (config)> set itsm.jira.api_version 2
   #   (config)> save
   ```

   This affects **updates only**. New tickets always go through the Service Desk API, which
   takes wiki markup at any version. v3 (the default) sends *update* descriptions as ADF, which
   is Cloud-only; v2 sends plain text — same content, laid out as a fixed-width table. Comments
   are plain text either way.

2. **Credentials** — create a **Personal Access Token** in the account's profile settings.
   `itsm.jira.user` is the **username**, not an email address.

3. **Base URL** — your own host, including any context path, e.g.
   `https://jira.corp.local` or `https://intranet.corp.local/jira`.

Verify with the v2 endpoint:

```bash
curl -s -u '<username>:<token>' "https://jira.corp.local/rest/api/2/myself" | jq '{name, emailAddress}'
```

## Reference

- Full settings list: [options.md](options.md) → `itsm` section, or run `settings itsm` in
  the console.