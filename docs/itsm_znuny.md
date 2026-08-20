# Znuny setup

Vulnaware creates **Znuny tickets** for prioritised findings. This doc covers the Znuny side —
importing the GenericInterface web service, the agent account, TLS trust — and then wiring it
into Vulnaware.

> **Znuny's REST API is a GenericInterface web service, not always-on.** Unlike osTicket's fixed
> `/api/http.php/tickets.json`, Znuny ticketing routes exist only after an operator **imports** a
> web-service definition under a chosen **name** — that name is part of the URL, and
> `itsm.znuny.webservice` must match it exactly. See step 1.

## What Vulnaware creates

**One ticket per asset, not per CVE** — same host-grouping as the Jira and osTicket
integrations. All actionable findings for an asset go into one ticket at creation time.

The asset is identified as `name|ip`, so a **multi-homed host gets one ticket per address** —
the same hostname on two IPs is two assets, tracked separately.

| Part of the ticket | What Vulnaware sets |
|---|---|
| Title / Article subject | `[Vulnaware] 7 vulnerabilities on web01.corp.local 10.0.0.4 [CRITICAL]` |
| Article body | Plain text: overview table + a detail block per finding — see below |
| Queue / State / CustomerUser / Priority | `itsm.znuny.queue` / `itsm.znuny.state` / `itsm.znuny.customer_user` / `itsm.znuny.priority_names` — all four required by Znuny for every ticket, though the last two have safe built-in fallbacks (see below) if you don't configure them |
| Type | `itsm.znuny.type`, if set — Znuny's own default otherwise; only required at all when the target instance has `Ticket::Type` turned on in SysConfig |
| Visibility | `IsVisibleForCustomer: 0` always — Znuny defaults this to customer-visible, which would leak raw vulnerability detail to a portal login |

> **`CustomerUser` and `Priority` are required by Znuny for every ticket** — despite Znuny's own
> API documentation (POD comments) marking both as optional; `TicketCreate`'s actual server-side
> check (`_CheckTicket`) rejects a create without either one, unconditionally.

The article body has two parts, rendered as plain text (Znuny's article body has no wiki-markup
or ADF dialect of its own — unlike Jira's, which does):

1. **An overview table** — CVE, Score, Severity, Component, Flags. The CVE cell also carries
   every alternate identifier for that vulnerability in parentheses (BDU, CWE, GHSA, PT, PySec,
   vendor and other ids). **Flags are exploitation signals only** — `CISA KEV`, `KEV`, `Exploit`,
   `Trending`, `Ransomware`.
2. **A detail block per finding** — identifiers, component, and whatever the scanner supplied
   of `description`, `patch` and `how_to_fix`. Fields the scanner left empty are omitted
   entirely rather than rendered blank.


> **Only findings with an exploitation signal are ticketed** — CISA KEV, VulnCheck KEV, PT
> Trending. A host whose findings are all untagged raises no ticket,
> however severe they are. See [options.md](options.md).


## 1. Import the GenericInterface web service

Znuny's ticketing REST routes do not exist until this is done — a `404` from every call is the
normal symptom of skipping this step.

On the Znuny host, import the stock connector definition:

```bash
bin/znuny.Console.pl Admin::WebService::Add \
    --name GenericTicketConnectorREST \
    --source-path var/webservices/examples/GenericTicketConnectorREST.yml
```

> **Use `var/webservices/examples/GenericTicketConnectorREST.yml`, not
> `development/webservices/GenericTicketConnectorREST.yml`.** The two ship different route/verb
> mappings for the same operations (the `development/` copy uses `PUT` where the current one
> uses `PATCH`, and `GET /Ticket` where the current one uses `POST /Ticket/Search`) — importing
> the wrong file makes every update call 404 or 405 with no obvious cause.

Or import it through **Admin → Web Services → Add Web Service → Import Web Service**, uploading
that same YAML file, if console access is not convenient.

Whatever name you choose at import time is what `itsm.znuny.webservice` must be set to — it is
the URL segment, not a display label:

```
{base_url}/znuny/nph-genericinterface.pl/Webservice/{webservice}/Ticket
```

(`/znuny/` is Znuny's rename of OTRS's `/otrs/` script alias — this is fixed, not configurable
per install.)

## 2. Create the API agent

Create an ordinary Znuny **agent** account for Vulnaware to authenticate as — there is no
separate API-key/service-account concept, GenericInterface accepts the same `UserLogin` +
`Password` an agent logs into the web UI with.

- Give it write access to whatever **queue** you'll set `itsm.znuny.queue` to (Znuny's normal
  group/queue permission model — Admin → Agents → *user* → set the queue's group with at least
  `move_into` and `note`/`owner` rights, or however your instance's permission scheme is set up).
- A dedicated account is worth the extra setup over reusing a human agent's login: tickets
  clearly show "opened by Vulnaware" rather than by a person, and rotating the password later
  doesn't lock anyone out of the UI.

Note the queue **name**, the **state** name new tickets should open in (commonly `new`), and —
if you use them — the ticket **type** name and a **priority** name mapping. All four travel as
names, not ids; Znuny resolves them server-side.

## 3. Trust the TLS certificate

If Znuny is reachable over `https://` with a self-signed or internal-CA certificate (the normal
case for an internal ticketing system), Vulnaware needs to be told to trust it — there is no
"accept it once" flow, and by default it verifies against the public system trust store only.

Copy the CA certificate onto the host running Vulnaware, e.g.:

```bash
cp path/to/znuny-ca.crt certs/znuny_ca/
```

`docker-compose.yml` already bind-mounts `./certs/znuny_ca` into both the `app` and `worker`
containers at `/run/znuny_tls_ca` — that mount, not the CA file itself, is what
`itsm.znuny.tls_ca_path` should point at. Nothing to restart here: the CA directory is read
fresh from disk on every ITSM run, not cached, so the very next tick (or a manual push) picks
up a newly-copied file automatically.

If Znuny only serves plain `http://`, skip this step — `tls_ca_path` / `tls_verify` /
`tls_check_hostname` are simply unused on an `http://` `base_url`.

## 4. Configure Vulnaware

Run the console on the **host** — `set` / `set_secret` / `save` never happen inside the
container (see the README's "Getting started" rule):

```bash
python run_config.py
#   (config)> set itsm.znuny.base_url https://192.168.0.3:8443
#   (config)> set itsm.znuny.webservice GenericTicketConnectorREST
#   (config)> set itsm.znuny.queue Raw
#   (config)> set itsm.znuny.state new
#   (config)> set itsm.znuny.customer_user root@localhost
#
#   -- optional --
#   (config)> set itsm.znuny.type Incident
#   (config)> set itsm.znuny.priority_names "critical=4 high,high=4 high,medium=3 normal"
#   (config)> set itsm.znuny.tls_ca_path /run/znuny_tls_ca
#   (config)> set itsm.znuny.tls_verify true
#   (config)> set itsm.znuny.tls_check_hostname true
#
#   -- credentials --
#   (config)> set_secret itsm.znuny.user
#     Enter value for itsm.znuny.user: user@localhost
#   (config)> set_secret itsm.znuny.password
#     Enter value for itsm.znuny.password: ********
#
#   (config)> set itsm.znuny.enabled true
#   (config)> save
```

`itsm.znuny.base_url` is the instance root only — no `/znuny/nph-genericinterface.pl/...` path,
no trailing slash needed (one is stripped if present).

**Make sure no other `itsm.<platform>.enabled` is also `true`.** Vulnaware refuses to guess
which desk to ticket into if more than one is enabled at once — the run raises a health alert
instead of picking one.

**Recreate the containers after `save`, every time — not just `restart`.** Until some
`itsm.<platform>.enabled` is `true`, the ticketing job is not merely skipped, it is *never
registered* — the log says `scheduled: itsm disabled — no job registered`, and that only
clears once the process restarts. 
```bash
docker-compose up -d --force-recreate app worker
```

(`docker-compose`, not the `docker compose` plugin subcommand, if the latter isn't installed —
check with `docker compose version` first.)

Cadence is `scheduling.itsm_interval_hours` (default 4). Every job also runs once shortly after
worker start, so this is also how you trigger a pass immediately after a config change.

> **SOCKS proxy + custom TLS trust is not supported.**

## 5. Verify

Prove the web service and credentials:

```bash
curl -sk -X POST \
  -H 'Content-Type: application/json' \
  --data '{"UserLogin":"root@localhost","Password":"<password>","Ticket":{},"Article":{}}' \
  https://192.168.0.3:8443/znuny/nph-genericinterface.pl/Webservice/GenericTicketConnectorREST/Ticket
```

- HTTP `200` with `{"Error":{"ErrorCode":"TicketCreate.MissingParameter",...}}` in the body →
  the route, credentials and web-service name are all correct; the empty `Ticket`/`Article`
  blocks are simply invalid, which is what this probe wants to confirm. **This response is
  itself a failure signal from Znuny's point of view** — the dispatcher treats any `Error` body
  as a failed call regardless of the `200` status.
- `404` → either the base URL is wrong, or the web service was never imported, or
  `itsm.znuny.webservice` doesn't match the name it was imported under.
- `{"Error":{"ErrorCode":"TicketCreate.AuthFail",...}}` → wrong `UserLogin`/`Password`.

Then watch the worker:

```bash
docker-compose logs -f worker | grep -i znuny
```

Success looks like:

```
itsm.znuny: 2 host(s) to process
znuny: created ticket_id=98 number=2026081510000018 for host=web01.corp.local|10.0.0.4 findings=7
```

`itsm.znuny: no unticket'd eligible findings` means it worked and there was nothing new to do.

A host already carrying a ticket gets a real update, not a local-only link:

```
znuny: updated ticket_id=98 for host=web01.corp.local|10.0.0.4 new_findings=2
```

## How deduplication works

Vulnaware tracks the host→ticket mapping in its own database
(`finding_state.ticket_id`/`ticket_ref`).

- Renaming, closing or reassigning the ticket in Znuny changes nothing on Vulnaware's side; the
  stored id is not re-checked.
- **Deleting the ticket in Znuny does not make Vulnaware create a new one.** The stored
  `ticket_id` still points at the deleted ticket, and every later finding for that host is sent
  as an update against that same (now-gone) id rather than raising a fresh ticket — Znuny will
  return an error for that `PATCH`, which surfaces as an ordinary per-host failure in the log.
  Clear the mapping to let a fresh ticket be created:

```sql
UPDATE finding_state fs
   SET ticket_id = NULL, ticket_ref = NULL, itsm_sent = false, ticketed_at = NULL
  FROM findings f
 WHERE fs.identity_fp = f.identity_fp
   AND f.asset_key = 'web01.corp.local|10.0.0.4';   -- name|ip, as stored
```

Two filters decide what gets ticketed at all. A finding must be **scope-eligible** (its severity
is in `prioritisation.eligible_severities` — see [options.md](options.md)) *and* carry an
**exploitation signal**: CISA KEV, VulnCheck KEV, PT Trending.


## Troubleshooting

| Log line | Cause |
|---|---|
| `scheduled: itsm disabled — no job registered` | No `itsm.<platform>.enabled` was true at worker start — set `itsm.znuny.enabled` and restart the worker |
| `scheduled: itsm config is ambiguous — more than one ITSM platform is enabled (…)` | Two or more platforms are enabled at once. The job is still registered and ticks normally, but every run resolves the same ambiguity and raises an `itsm_error` health alert on the ops channel — disable all but one to clear it |
| `itsm.znuny: disabled — skipping` | `itsm.znuny.enabled` turned false after the job was registered |
| `itsm.znuny: client could not be built (missing base_url / credentials)` | One of `itsm.znuny.base_url`, `itsm.znuny.webservice`, `ZNUNY_USER`, `ZNUNY_PASSWORD` is empty |
| `itsm.znuny: itsm.znuny.queue / itsm.znuny.state / itsm.znuny.customer_user not set` | One of the three required ticket fields never configured — `customer_user` in particular is easy to miss since Znuny's own POD documents it as optional; Vulnaware requires it because Znuny's `_CheckTicket` rejects a create without it regardless. Any syntactically valid email works, it does not need to be a real Znuny customer |
| `itsm.znuny: no unticket'd eligible findings` | Working correctly — nothing new to ticket. In-scope findings with no exploitation signal never appear here |
| `znuny.POST /Ticket → HTTP 404: …` | The web service was never imported, or `itsm.znuny.webservice` doesn't match the name it was imported under — see step 1 |
| `znuny.POST /Ticket → TicketCreate.AuthFail: …` | Wrong `ZNUNY_USER` / `ZNUNY_PASSWORD` |
| `znuny.POST /Ticket → TicketCreate.MissingParameter: …` or `TicketCreate.InvalidParameter: …` | A configured Queue/State/Type/Priority **name** does not exist on the target Znuny, the agent lacks permission on that queue, or `itsm.znuny.customer_user` fails Znuny's own email validation (see the callout above — stock Znuny rejects `@example.<tld>` addresses specifically; `root@localhost` is the safe default, but a customized instance may reject that too). **This aborts the whole run**, not just one host — every host would fail identically, so the first such failure sets a single actionable error rather than logging the same cause once per host. Fix the name/value and the next scheduled tick (or `docker-compose up -d --force-recreate app worker`) picks up where it left off |
| `znuny.PATCH /Ticket/<id> → TicketUpdate.TicketNotFound` (or similar) | The ticket was deleted or its number reused on the Znuny side — see "How deduplication works" above for the SQL to clear the stale mapping |
| CA/TLS errors (`CERTIFICATE_VERIFY_FAILED`, hostname mismatch) | See step 3 above — `itsm.znuny.tls_ca_path` isn't pointed at a trusted CA, or `tls_check_hostname` needs to be `false` for an IP-address `base_url` against a certificate issued for a name |
| `itsm.znuny: AI top-up skipped: …` | Harmless — the optional pre-ticket enrichment failed; tickets are raised without the AI analysis field |


## Reference

- Full settings list: [options.md](options.md) → `itsm` section, or run `settings itsm` in
  the console.
- Znuny's own documentation: <https://doc.znuny.org/>.
