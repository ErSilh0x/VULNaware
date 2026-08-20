# GLPI Setup

Vulnaware creates **GLPI tickets** for prioritised findings. This doc covers the GLPI side —
enabling the API, the OAuth client, TLS trust and then wiring it into Vulnaware.

> **This integration targets GLPI's v2 ("high-level") REST API** (`/api.php/v2/...`,
> OAuth2-authenticated), not the older legacy API (`/apirest.php`, App-Token + session-based).

## What Vulnaware creates

**One ticket per asset, not per CVE** — same host-grouping as every other ITSM integration. All
actionable findings for an asset go into one ticket at creation time.

The asset is identified as `name|ip`, so a **multi-homed host gets one ticket per address** —
the same hostname on two IPs is two assets, tracked separately.

| Part of the ticket | What Vulnaware sets |
|---|---|
| `name` (title) / article subject | `[Vulnaware] 7 vulnerabilities on web01.corp.local 10.0.0.4 [CRITICAL]` |
| `content` (the ticket's own initial article — GLPI's v2 Ticket has no separate create-time Article object) | HTML: overview table + a detail block per finding — see below |
| `type` | `itsm.glpi.type` — `incident` or `request`, default `incident` |
| `urgency` | `itsm.glpi.urgency_names`, if set (falls back to `3`/Medium otherwise) |
| `category` | `itsm.glpi.itilcategories_id`, if set (GLPI's own default otherwise — uncategorized) |
| entity | `itsm.glpi.entities_id`, sent as the `GLPI-Entity` **header**, not a ticket field — GLPI's schema marks the ticket's own `entity.id` read-only; if unset, GLPI uses the API account's own default entity |
| `external_id` | the asset's `name\|ip` key — purely so a admin can trace a ticket back to Vulnaware; Vulnaware itself never reads this back (see "How deduplication works") |
| `priority` | left unset — GLPI computes it from `urgency` × `impact` on its own, and a session lacking the "change priority" right would silently overwrite a supplied value anyway, so this integration doesn't fight that |

The `content` field is rendered as rich text in GLPI's own UI — confirmed by the live schema
(`"format": "html"`) — so it is built as HTML, not plain text (unlike Znuny's article body,
which has no such dialect).

1. **An overview table** — CVE, Score, Severity, Component, Flags. The CVE cell also carries
   every alternate identifier for that vulnerability on a second line (BDU, CWE, GHSA, PT, PySec,
   vendor and other ids). **Flags are exploitation signals only** — `CISA KEV`, `KEV`, `Exploit`,
   `Trending`, `Ransomware`.
2. **A detail block per finding** — identifiers, component, and whatever the scanner supplied
   of `description`, `patch` and `how_to_fix`. Fields the scanner left empty are omitted
   entirely rather than rendered blank.

> **Only findings with an exploitation signal are ticketed** — CISA KEV, VulnCheck KEV, PT
> Trending, or a known public exploit. A host whose findings are all untagged raises no ticket,
> however severe they are. See [options.md](options.md).

**GLPI tickets support real updates**, like Znuny (unlike osTicket). A later finding on an
already-ticketed host is not just recorded locally — Vulnaware posts a new **followup** to the
ticket listing the new CVEs, leaving the ticket's category/type/status untouched in case an
agent has since changed them by hand. The full original picture stays in the ticket's initial
content; each followup covers only what triggered that run.

## 1. Enable the API and create an OAuth client

### Enable the high-level API

**Setup → General → API tab.** Turn on **"Enable API"** (this is `enable_hlapi` — the toggle
labelled just "Enable API" is the v2/high-level one; a separate, lower "Enable Legacy REST API"
toggle exists too, and controls the *other* API this integration deliberately does not use —
leave it as-is).

### Create an OAuth client

**Setup → OAuth clients → Add.** Create a client with:

- The **password grant** allowed (GLPI's OAuth client form lets you pick which grant types a
  client may use — Vulnaware needs the password grant specifically, since it authenticates as a
  real GLPI account rather than through an interactive browser redirect).
- A scope covering `api` (the scope Vulnaware requests).

Saving it gives you a **client ID** and **client secret** — copy both immediately; the secret is
typically only shown once.

> Vulnaware authenticates as an ordinary GLPI account (`glpi` / whatever password you've set) —
> the OAuth client identifies *the application*, not the user. A dedicated service account is
> still worth creating over reusing a human's login, same reasoning as every other platform's
> setup doc: tickets clearly show who/what created them, and rotating credentials later doesn't
> lock a person out of the UI.

## 2. Trust the TLS certificate

If GLPI is reachable over `https://` with a self-signed or internal-CA certificate (the normal
case for an internal ticketing system), Vulnaware needs to be told to trust it — there is no
"accept it once" flow, and by default it verifies against the public system trust store only.

Copy the CA certificate onto the host running Vulnaware:

```bash
cp path/to/glpi-ca.crt certs/glpi_ca/
```

`docker-compose.yml` already bind-mounts `./certs/glpi_ca` into both the `app` and `worker`
containers at `/run/glpi_tls_ca` — that mount, not the CA file itself, is what
`itsm.glpi.tls_ca_path` should point at. Nothing to restart here: the CA directory is read fresh
from disk on every ITSM run, not cached, so the very next tick (or a manual push) picks up a
newly-copied file automatically.

If GLPI only serves plain `http://`, skip this step — `tls_ca_path`/`tls_verify`/
`tls_check_hostname` are simply unused on an `http://` `base_url`.

## 3. Configure Vulnaware

Run the console on the **host** — `set` / `set_secret` / `save`:

```bash
python run_config.py
#   (config)> set itsm.glpi.base_url https://192.168.0.3:8440
#
#   -- optional --
#   (config)> set itsm.glpi.entities_id 0
#   (config)> set itsm.glpi.itilcategories_id 0
#   (config)> set itsm.glpi.type incident
#   (config)> set itsm.glpi.urgency_names "critical=5,high=4,medium=3,low=2,info=1"
#   (config)> set itsm.glpi.tls_ca_path /run/glpi_tls_ca
#   (config)> set itsm.glpi.tls_verify true
#   (config)> set itsm.glpi.tls_check_hostname true
#
#   -- credentials --
#   (config)> set_secret itsm.glpi.client_id
#     Enter value for itsm.glpi.client_id: <from step 1>
#   (config)> set_secret itsm.glpi.client_secret
#     Enter value for itsm.glpi.client_secret: <from step 1>
#   (config)> set_secret itsm.glpi.user
#     Enter value for itsm.glpi.user: glpi
#   (config)> set_secret itsm.glpi.password
#     Enter value for itsm.glpi.password: ********
#
#   (config)> set itsm.glpi.enabled true
#   (config)> save
```

`itsm.glpi.base_url` is the instance root only — no `/api.php/...` path, no trailing slash
needed (one is stripped if present).

**Make sure no other `itsm.<platform>.enabled` is also `true`.** Vulnaware refuses to guess
which desk to ticket into if more than one is enabled at once — the run raises a health alert
instead of picking one.

**Recreate the containers after `save`, not just `restart`.** `itsm.glpi.client_id` /
`client_secret` / `user` / `password` land in `.env` as environment variables, and Docker only
injects `env_file` values when a container is **created**, not on every start — so
`docker-compose restart` silently keeps running with whatever credentials the container started
with, even after `.env` changes.

```bash
docker-compose up -d --force-recreate app worker
```
(`docker-compose`, not the `docker compose` plugin subcommand, if the latter isn't installed —
check with `docker compose version` first.)

Cadence is `scheduling.itsm_interval_hours` (default 4). Every job also runs once shortly after
`worker` start, so this is also how you trigger a pass immediately after a config change.

If GLPI is reachable only through a corporate proxy, switch on `proxy.itsm.enabled`.

> **SOCKS proxy + custom TLS trust is not supported.**

## 4. Verify

Prove the OAuth token exchange and the API toggle:

```bash
curl -sk -X POST https://192.168.0.3:8440/api.php/token \
  -H 'Content-Type: application/x-www-form-urlencoded' \
  --data-urlencode 'grant_type=password' \
  --data-urlencode 'client_id=<client id>' \
  --data-urlencode 'client_secret=<client secret>' \
  --data-urlencode 'username=glpi' \
  --data-urlencode 'password=<password>' \
  --data-urlencode 'scope=api'
```

(`-k` skips certificate verification for this one-off probe.)

Results:
- A JSON body with an `access_token` field → auth is correctly configured.
- HTTP `400`/`401`/`403` with no token → check "Enable API" is really on (step 1), the client
  ID/secret are correct, the password grant is allowed on that client, and the GLPI
  account's own login/password work in the normal web UI. (This is a *fresh token request*
  failing — a different situation from an *existing* token expiring mid-run, below.)

Then watch the worker:

```bash
docker-compose logs -f worker | grep -i glpi
```

Success looks like:

```
itsm.glpi: 2 host(s) to process
glpi: created ticket_id=15 for host=web01.corp.local|10.0.0.4 findings=7
```

`itsm.glpi: no unticket'd eligible findings` means it worked and there was nothing new to do.

A host already carrying a ticket gets a real followup, not a local-only link:

```
glpi: updated ticket_id=15 for host=web01.corp.local|10.0.0.4 new_findings=2
```

## How deduplication works

Vulnaware tracks the host→ticket mapping in its own database (`finding_state.ticket_id`). **It
never queries GLPI to check** — per a standing design decision, Vulnaware only talks to an ITSM
from inside a ticketing run or a user action (the dashboard's Push to ITSM button), never a
background sync. Consequences worth knowing:

- Renaming, closing or reassigning the ticket in GLPI changes nothing on Vulnaware's side; the
  stored id is not re-checked.
- **Deleting the ticket in GLPI does not make Vulnaware create a new one.** The stored
  `ticket_id` still points at the deleted ticket, and every later finding for that host is sent
  as a followup against that same (now-gone) id rather than raising a fresh ticket — GLPI will
  return an error for that call, which surfaces as an ordinary per-host failure in the log. Clear
  the mapping to let a fresh ticket be created:

```sql
UPDATE finding_state fs
   SET ticket_id = NULL, itsm_sent = false, ticketed_at = NULL
  FROM findings f
 WHERE fs.identity_fp = f.identity_fp
   AND f.asset_key = 'web01.corp.local|10.0.0.4';   -- name|ip, as stored
```


## Troubleshooting

| Log line | Cause |
|---|---|
| `scheduled: itsm disabled — no job registered` | No `itsm.<platform>.enabled` was true at worker start — set `itsm.glpi.enabled` and restart the worker |
| `scheduled: itsm config is ambiguous — more than one ITSM platform is enabled (…)` | Two or more platforms are enabled at once — disable all but one |
| `itsm.glpi: disabled — skipping` | `itsm.glpi.enabled` turned false after the job was registered |
| `itsm.glpi: client could not be built (missing base_url / credentials)` | One of `itsm.glpi.base_url`, `GLPI_CLIENT_ID`, `GLPI_CLIENT_SECRET`, `GLPI_USER`, `GLPI_PASSWORD` is empty |
| `itsm.glpi: no unticket'd eligible findings` | Working correctly — nothing new to ticket. In-scope findings with no exploitation signal never appear here |
| `glpi.token → HTTP 400/401/403: …` | "Enable API" is off, the OAuth client doesn't allow the password grant, the client id/secret are wrong, or the GLPI account's own login/password are wrong — see step 4's curl probe |
| `glpi.POST … → HTTP 400/401 (expired/invalid token), refreshing token and retrying once` | Normal — the OAuth token expired mid-run (1 hour TTL) and Vulnaware re-authenticated automatically. GLPI answers an expired token with HTTP 400 `"Invalid OAuth token"`, not 401 — Vulnaware recognises both shapes. Only a problem if it's immediately followed by a second failure |
| `glpi.POST … → HTTP 500: …` | **Not necessarily a crash** — GLPI's v2 API returns HTTP 500, not a 4xx, for business-logic add/update failures (confirmed against the source: only request-*shape* violations get 400). Read the accompanying message; it names the real cause the same way a 400 would elsewhere |
| A ticket is created but landed in the wrong entity | `itsm.glpi.entities_id` is unset or wrong — it's sent as a header (`GLPI-Entity`), not a ticket field, and an unset value means "whatever the API account's own default entity is", which may not be what you expect |
| CA/TLS errors (`CERTIFICATE_VERIFY_FAILED`, hostname mismatch) | See step 2 above |
| `itsm.glpi: AI top-up skipped: …` | Harmless — the optional pre-ticket enrichment failed; tickets are raised without the AI analysis field |


## Reference

- Full settings list: [options.md](options.md) → `itsm` section, or run `settings itsm` in
  the console.
- Scheduling cadence: → **Scheduling** [scheduling.md](scheduling.md)
- This GLPI instance's own live API documentation: `{base_url}/api.php/v2.3.0/doc` (Swagger UI),
  `{base_url}/api.php/v2.3.0/doc.json` (the raw OpenAPI spec) — the source this integration was
  actually built against, not GLPI's general `apirest.md`, which documents a different, older API.
