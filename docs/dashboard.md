# Working with the Dashboard

![dashboard](img/dashboard.png)

By default, dashboard is loopback-only, reach it from a workstation 
with a local SSH port forward:
```bash
ssh -N -L 8443:127.0.0.1:443 username@vulnaware-host
```

Then open `https://127.0.0.1:8443` (a self-signed-cert warning is expected on first connect). See
[docs/ssh_tunnel.md](./ssh_tunnel.md) for trusting the certificate, making the tunnel
persistent, and locking the forwarding account down.


### Accounts and what they can do

**Every dashboard account has the same privileges.** `run_config.py add_user` takes a `role`
(`analyst` by default) and stores it, but nothing in the application checks it — an
analyst can delete findings, push Jira tickets and send notifications exactly like an admin. The
field is informational: treat it as a label for your own records, not as an access control. Give
an account out only to someone you would give all of it to.

**There is no login throttle or lockout.** Passwords are argon2id-hashed. 
The dashboard is bound to loopback (`127.0.0.1:443`)
  precisely because this is the containment boundary — do not publish it to a network without
  putting an authenticating proxy in front.


### Sorting the findings table

The search term is carried through and the page resets to 1 — page 7 of the old order 
means nothing in the new one.

Severity sorts by **rank**, not alphabetically, so `critical → high → medium → low → info`.
Sorting is done in the database, so it orders the whole result set rather than just the page
you are looking at.


### Card actions

The vulnerability card carries four buttons. All four are plain form posts — the dashboard has
no REST API and runs no JavaScript beyond the delete confirmation.

| Button | What it does |
|---|---|
| **Notify by TG** | Sends this finding's card to the configured Telegram chats now |
| **Notify by Email** | Sends this finding as a one-row digest now |
| **Push to ITSM** | Creates or updates the Jira ticket for this finding's **host** |
| **Delete record** | Removes the finding and suppresses it (see below) |

Four things worth knowing:

- **Manual sends ignore the exploitation-signal gate.** The scheduled pipeline only sends
  findings carrying a KEV / Trending / Exploit signal; these buttons send whatever you are
  looking at. That is deliberate — untagged findings are listed precisely so a human can judge
  them.
- **Push to ITSM acts on the host, not the CVE.** The ticket unit is the asset, so this raises
  or refreshes the single ticket covering that host. Clicking it on a second finding for the
  same host updates that ticket rather than opening another.
- **A send marks the finding as sent**, so the scheduled run will not send it again on the next
  tick. The buttons show a ↻ once a channel has been used, and re-sending is allowed.

### What Delete actually does

Delete is the only destructive action on the dashboard, so it goes through a confirmation page
rather than a browser dialog. The page repeats what you are about to remove and warns
you when the finding has already been ticketed or notified.

Delete removes the finding from database table `findings` — `finding_priority` and `finding_state` go with it —
and records a **dismissal**. The dismissal is what makes it stick: the scanner import runs every
few minutes and would otherwise re-insert the row on the next tick.

Suppression is bounded by the finding's **content hash**, so it lasts only while the finding
stays as it is:

| Next import sees | Result |
|---|---|
| The same finding, unchanged | Stays deleted (`dismissed_skip=` in the import log) |
| Severity raised, CVSS moved, remediation text changed | **Comes back**, and the dismissal is cleared |

So deleting a finding can never hide it after it gets worse. The deletion itself is recorded in
`audit_log` with your username; that entry has no foreign key, so it outlives the record it
describes.

One thing Delete does **not** do: close a Jira ticket. If the finding was ticketed, the ticket
stays open, and if it was the last ticketed finding on its host the next ITSM run will open a
new one. The confirmation page says so, naming the ticket. Close it in Jira first.

To bring a dismissed finding back by hand, delete its row from `dismissed_findings` table in database — it returns
on the next import tick:

```sql
DELETE FROM dismissed_findings WHERE identity_fp = '<fingerprint>';
```

