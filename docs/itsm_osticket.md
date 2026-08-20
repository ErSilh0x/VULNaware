# osTicket setup

Vulnaware creates **osTicket tickets** for prioritised findings. This doc covers the osTicket
side — API key, permissions, submitter identity — and then wiring it into Vulnaware.

> **osTicket's stock REST API is create-only.** It supports exactly one operation — creating a
> ticket — with no update, no comment, and no lookup by number.


## What Vulnaware creates

The asset is identified as `name|ip`, so a **multi-homed host gets one ticket per address** —
the same hostname on two IPs is two assets, tracked separately.

| Part of the ticket | What Vulnaware sets |
|---|---|
| Subject | `[Vulnaware] 7 vulnerabilities on web01.corp.local 10.0.0.4 [CRITICAL]` |
| Message | HTML: overview table + a detail block per finding — see below |
| Name / Email | `itsm.osTicket.from_name` / `itsm.osTicket.from_email` |
| Help topic | `itsm.osTicket.topic_id`, if set (osTicket's own default otherwise) |
| Priority | `itsm.osTicket.priority_ids`, if set (osTicket's own default otherwise) |

The message body has two parts:

1. **An overview table** — CVE, Score, Severity, Component, Flags. The CVE cell also carries
   every alternate identifier for that vulnerability on a second line (BDU, CWE, GHSA, PT,
   PySec, vendor and other ids). **Flags are exploitation signals only** — `CISA KEV`, `KEV`,
   `Exploit`, `Trending`, `Ransomware`.
2. **A detail block per finding** — identifiers, component, and whatever the scanner supplied
   of `description`, `patch` and `how_to_fix`. Fields the scanner left empty are omitted
   entirely rather than rendered blank.

> **Only findings with an exploitation signal are ticketed** — CISA KEV, VulnCheck KEV, PT
> Trending. A host whose findings are all untagged raises no ticket,
> however severe they are. See [options.md](options.md).

**On later runs, an already-ticketed host is never re-sent anything.** New findings for that
host are recorded against the *same* ticket number in Vulnaware's own database
(`finding_state.ticket_id`) and marked ticketed — but osTicket itself sees nothing further, since
there is no update endpoint to send it to. This is announced, not silent: the worker log gets an
INFO line, `audit_log` gets a `ticket_linked` row (distinct from `ticket_created`), and the
dashboard's **Push to ITSM** button shows a distinct banner ("this host already has a ticket …
this platform does not update existing tickets") rather than the ordinary success message. A new
exploited finding on an already-ticketed host is visible in Vulnaware and marked ticketed, but
will not itself reach the service desk — check the dashboard, not just your inbox of tickets, for
a host that has been ticketed before.


## 1. Create the API key

In osTicket: **Admin → Manage → API Keys → Add New API Key**.

- **IP Address** must be the address osTicket will actually see the request come from — often a
  Docker gateway or reverse-proxy address, *not* the Vulnaware host's LAN IP. osTicket checks
  this exactly, with no CIDR or wildcard support: a mismatch is a `401` with `API key not
  found/active or source IP not authorized`, which reads exactly like a wrong key. If you're
  unsure, watch the worker's failed attempt and match the source IP osTicket's own access log
  shows for it.
- **Can Create Tickets** must be checked — this is the only capability Vulnaware needs.
- Copy the generated key.

## 2. Decide the submitter identity

Every ticket needs a `name` and `email` — osTicket requires them, and there is no service-account
concept in its ticket-creation API. Pick something that reads sensibly as a ticket reporter, e.g.
`Vulnaware` / `vulnaware@yourcorp.com`. It does not need to be a real mailbox.

Optionally, pick a **help topic** (Admin → Manage → Help Topics) to route new tickets into the
right queue, and note its numeric id — `itsm.osTicket.topic_id`. Leave it empty to use osTicket's
default topic.

Optionally, map severity to osTicket's numeric priority ids (Admin → Manage → Ticket Priorities)
as `itsm.osTicket.priority_ids`, e.g. `critical=4,high=3,medium=2,low=1,info=1`. **It must be
`severity=id` pairs** — a bare number on its own (`priority_ids: 3`) has no `=` for any severity
to match, so it is silently dropped as malformed and no `priorityId` is ever sent (osTicket then
applies its own default priority, with no error and nothing in the logs to say why). To use the
same priority for every eligible severity, repeat it: `critical=3,high=3` (only severities in
`prioritisation.eligible_severities` ever reach a ticket, so those are the only ones worth
listing). Leave it empty to use osTicket's default priority — severity is in the subject line
regardless.

## 3. Configure Vulnaware

Run the console on the **host** — `set` / `set_secret` / `save`:

```bash
python run_config.py
#   (config)> set itsm.osTicket.base_url http://<IP>:<PORT>
#   (config)> set itsm.osTicket.from_name Vulnaware
#   (config)> set itsm.osTicket.from_email vulnaware@yourcorp.com
#
#   -- optional --
#   (config)> set itsm.osTicket.topic_id 3
#   (config)> set itsm.osTicket.priority_ids critical=4,high=3,medium=2,low=1,info=1
#
#   -- credentials --
#   (config)> set_secret itsm.osTicket.api
#     Enter value for itsm.osTicket.api: <key from step 1>
#
#   (config)> set itsm.osTicket.enabled true
#   (config)> save
```

`itsm.osTicket.base_url` is the instance root only — no `/api/...` path, no trailing slash
needed (one is stripped if present).

**Make sure no other `itsm.<platform>.enabled` is also `true`.** Vulnaware refuses to guess which
desk to ticket into if more than one is enabled at once — the run raises a health alert instead
of picking one.

**Restart the worker after enabling.** Until some `itsm.<platform>.enabled` is `true`, the
ticketing job is not merely skipped, it is *never registered* — the log says `scheduled: itsm
disabled — no job registered`. It only appears after a restart.
```bash
docker compose --profile full restart worker
```

Cadence is `scheduling.itsm_interval_hours` (default 4). Every job also runs once shortly after
worker start, so a restart is the way to trigger a pass immediately.

If osTicket is reachable only through a corporate proxy, switch on `proxy.itsm.enabled` as well —
see the README's proxy section.

## 4. Verify

Test the API key:

```bash
curl -s -i -X POST \
  -H 'X-API-Key: <key>' -H 'Content-Type: application/json' \
  --data '{}' \
  http://192.168.0.3:8081/api/http.php/tickets.json
```

- `401 ... source IP not authorized` → the key's registered IP does not match where this request
  actually comes from. Fix the IP on the key, not the key itself.
- `400 ... Unexpected or invalid data received` or a validation error naming `email` / `name` /
  `subject` / `message` → the key and IP are correct; the empty test payload is simply invalid,
  which is what this probe wants to confirm.

Then watch the worker:

```bash
docker compose logs -f worker | grep -i osticket
```

Success looks like:

```
itsm.osticket: 2 host(s) to process
osticket: created #123456 for host=web01.corp.local|10.0.0.4 findings=7
```

`itsm.osticket: no unticket'd eligible findings` means it worked and there was nothing new to do.

A host already carrying a ticket produces no HTTP call at all:

```
osticket: host already has ticket #123456 — linking 2 finding(s) without notifying osTicket (no update endpoint)
```


## How deduplication works

Vulnaware tracks the host→ticket mapping in its own database (`finding_state.ticket_id`). It
**never queries osTicket** — there is no lookup endpoint to query.

- Renaming, closing or reassigning the ticket in osTicket changes nothing on Vulnaware's side;
  the stored number is not re-checked.
- **Deleting the ticket in osTicket does not make Vulnaware create a new one.** The stored
  `ticket_id` still points at the deleted ticket, and every later finding for that host is linked
  to that same (now-gone) number rather than raising a fresh ticket. Clear the mapping to let a
  fresh ticket be created:

```sql
UPDATE finding_state fs
   SET ticket_id = NULL, itsm_sent = false, ticketed_at = NULL
  FROM findings f
 WHERE fs.identity_fp = f.identity_fp
   AND f.asset_key = 'web01.corp.local|10.0.0.4';   -- name|ip, as stored
```

Two filters decide what gets ticketed at all. A finding must be **scope-eligible** (its severity
is in `prioritisation.eligible_severities` — see [options.md](options.md)) *and* carry an
**exploitation signal**: CISA KEV, VulnCheck KEV, PT Trending.

The one exception is the dashboard's **Push to ITSM** button, which needs no signal.

## Troubleshooting

| Log line | Cause |
|---|---|
| `scheduled: itsm disabled — no job registered` | No `itsm.<platform>.enabled` was true at worker start — set `itsm.osTicket.enabled` and restart the worker |
| `scheduled: itsm config is ambiguous — more than one ITSM platform is enabled (…)` | Two or more platforms are enabled at once. The job is still registered and ticks normally, but every run resolves the same ambiguity and raises an `itsm_error` health alert on the ops channel — disable all but one to clear it |
| `itsm.osticket: disabled — skipping` | `itsm.osTicket.enabled` turned false after the job was registered |
| `itsm.osticket: client could not be built (missing base_url / api key)` | One of `itsm.osTicket.base_url`, `OSTICKET_API_KEY` is empty |
| `itsm.osticket: itsm.osTicket.from_name / from_email not set` | Submitter identity never configured |
| `itsm.osticket: no unticket'd eligible findings` | Working correctly — nothing new to ticket. In-scope findings with no exploitation signal never appear here |
| `osticket.create … → HTTP 401: API key not found/active or source IP not authorized` | Key is bound to the wrong source IP, or was deactivated |
| `osticket.create … → HTTP 401: API key not authorized` | Key is valid but `Can Create Tickets` is unchecked |
| `osticket.create … → HTTP 400: … Unexpected or invalid data received` | The payload sent an unrecognised field — file a bug, this indicates a Vulnaware/osTicket version mismatch |
| `osticket.create … → HTTP 500: Unable to create new ticket :user Incomplete client information` | osTicket's server-side "Contact Information" form rejected `itsm.osTicket.from_name` / `from_email`. **Confirmed live cause: a `.local` (or bare `localhost`) email domain** — osTicket rejects it outright regardless of RFC822 syntax validity, with this same generic message. Use a real domain (`vulnaware@yourcorp.com`, or `vulnaware@example.com` if there is no dedicated mailbox) — see the warning in step 2 above. If the domain is already a normal one, check Admin → Manage → Forms → Contact Information for a field marked Required that `itsm.osTicket.from_phone`-style config doesn't cover (Vulnaware sends only name + email); tickets created via the API are validated *more* strictly than the web portal, so a field that's optional there can still block the API |
| `osticket.create … → HTTP 500: Unable to create new ticket : email: …` | A different validation message, keyed on `email` rather than `user` — osTicket's own form-level email format check rejected the value; check it is a syntactically valid address |
| `osticket: host already has ticket #… — linking … without notifying osTicket` | Expected — see "How deduplication works" above; not an error |
| `itsm.osticket: AI top-up skipped: …` | Harmless — the optional pre-ticket enrichment failed; tickets are raised without the AI analysis field |


## Reference

- Full settings list: [options.md](options.md) → `itsm` section, or run `settings itsm` in
  the console.
- osTicket's own API docs: <https://docs.osticket.com> → Developer Documentation → API Docs.
