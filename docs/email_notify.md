# Email notification setup

Vulnaware sends two kinds of email, to two separate recipient lists:

- **Vulnerability digest** → `notifications.email.to_addresses` setting. One HTML email per notify tick
  containing every newly-eligible finding (not one email per finding — that's the Telegram
  channel's job).
- **Ops health alerts** → `notifications.email.ops_to_addresses` setting. Sent when a pipeline job
  fails or a feed goes stale. Point this at your ops/on-call list, not the SOC list.

Both are rendered from editable Jinja2 templates in
`vulnaware/notification/templates/email/` (`vuln_digest.html.j2`, `health_alert.html.j2`).

## 1. Collect your SMTP details

You need six things from whoever runs your mail relay:

| Setting | Example | Notes |
|---|---|---|
| `smtp_host` | `smtp.corp.local` | Hostname or IP of the relay |
| `smtp_port` | `587` | Any port — see below |
| `tls_mode` | `starttls` | How the connection is secured |
| `smtp_user` | `vulnaware@corp.local` | Leave empty for an unauthenticated internal relay |
| `smtp_password` | — | Leave empty for an unauthenticated internal relay |
| `from_address` | `vulnaware@corp.local` | The `From:` header |

**`tls_mode` decides the transport, and the port number has no say in it:**

| `tls_mode` | Behaviour | Use when |
|---|---|---|
| `starttls` (default) | Plain connect, then upgrade with STARTTLS | The relay advertises STARTTLS — the common case on 587 and 25 |
| `ssl` | Implicit TLS: encrypted from the first byte (`SMTP_SSL`) | The relay expects TLS immediately — conventionally 465, but any port |
| `none` | Plain, unencrypted | Dev mail catchers (MailHog, Mailpit, `smtp4dev`) that speak no TLS at all |

A port is where the server listens, not what it speaks. Implicit TLS on `13465` and STARTTLS on
`2525` are both perfectly ordinary, so set `tls_mode` to what your relay actually does and put
whatever port it uses in `smtp_port`.

If you set `starttls` and the relay does not advertise it, the send **fails** rather than
quietly falling back to cleartext — asking for encryption and getting none is exactly what a
downgrade attack produces, and a stripped EHLO reply is indistinguishable from a relay that
genuinely has no TLS. Use `none` when you mean it.

An unrecognised `tls_mode` in a hand-edited `config.yaml` logs an error and falls back to
`starttls`, never to `none`: a typo must not be a silent way to turn encryption off.

Authentication is skipped entirely when either `smtp_user` or `smtp_password` is empty, which
is the normal setup for an internal relay that accepts mail from trusted hosts by IP.

## 2. TLS trust (self-signed and internal-CA relays)

By default Vulnaware verifies the relay's certificate against the system trust store — the
public roots. An internal relay usually presents a self-signed certificate, or one issued by a
corporate CA that isn't in that store, and the send fails:

```
email.send error: [SSL: CERTIFICATE_VERIFY_FAILED] certificate verify failed: unable to get local issuer certificate
```

Three settings fix that, in increasing order of compromise. **Work down the list and stop at
the first one that works** — each step below the first gives up a real protection.

### 2.1 Trust the certificate (recommended)

Put the trust material where the `worker` container can read it. The `worker` container — not `app` — sends
the mail, and it mounts `./certs/ca` at `/run/ca`:

```bash
# On the HOST. certs/ca ships in the repo (empty), so the folder is already there.

# Your corporate CA…
cp corp-root-ca.pem certs/ca/

# …or, for a self-signed relay with no CA behind it, the server's OWN
# certificate — OpenSSL accepts a leaf as its own trust anchor:
openssl s_client -connect smtp.corp.local:587 -starttls smtp </dev/null 2>/dev/null \
  | openssl x509 > certs/ca/mail-relay.crt
```

```bash
python run_config.py
#   (config)> set notifications.email.tls_ca_path /run/ca
#   (config)> save
```

`tls_ca_path` takes either a single PEM file or a directory; a directory is scanned
(non-recursively) for `*.pem`, `*.crt` and `*.cer`. These are **added to** the system roots, not
substituted for them, so adding an internal CA never breaks sending to a public relay.

Verification now genuinely passes — the connection is encrypted *and* authenticated.

### 2.2 Relax the hostname check

If the chain now validates but the send still fails with:

```
email.send error: [SSL: CERTIFICATE_VERIFY_FAILED] Hostname mismatch, certificate is not valid for 'smtp.corp.local'
```

…the certificate is trusted but its CN/SAN doesn't match the name you connect to — common on
internal relays reached by an alias or a bare IP.

```bash
#   (config)> set notifications.email.tls_check_hostname false
```

The chain is **still verified**; only the name match is waived. Prefer re-issuing the
certificate with the right SAN when you can.

### 2.3 Disable verification (last resort)

```bash
#   (config)> set notifications.email.tls_verify false
```

This accepts any certificate at all. The connection stays encrypted but is no longer
authenticated, so anyone able to intercept the route can read the mail. Vulnaware logs a
warning on **every** connection and there is no way to silence it:

```
email.tls: certificate verification DISABLED for smtp.corp.local:587 — the connection is encrypted but unauthenticated
```

That warning is the record. If it bothers you, the fix is §2.1 — loading the CA makes it stop.

## 3. Configure Vulnaware

Run the console on the **host** — `set` / `set_secret` / `save`:

```bash
python run_config.py
#   (config)> set notifications.email.smtp_host smtp.corp.local
#   (config)> set notifications.email.smtp_port 587
#   (config)> set notifications.email.tls_mode starttls    # starttls | ssl | none
#   (config)> set notifications.email.from_address vulnaware@corp.local
#   (config)> set notifications.email.to_addresses soc@corp.local,analysts@corp.local
#   (config)> set notifications.email.ops_to_addresses ops@corp.local
#
#   -- credentials (skip both on an unauthenticated relay) --
#   (config)> set_secret notifications.email.smtp_user
#     Enter value for notifications.email.smtp_user: vulnaware@corp.local
#   (config)> set_secret notifications.email.smtp_password
#     Enter value for notifications.email.smtp_password: <hidden, typed twice>
#
#   (config)> set notifications.email.enabled true
#   (config)> save
```

`smtp_password` is one of the four true password keys, so it is entered blind and confirmed
twice. `smtp_user` is a username — it's still a secret and still goes to `.env`, but it is
echoed once so you can check it.

Non-secret values land in `vulnaware/config.yaml`; the two credentials land in `.env` as:

```bash
SMTP_USER=...
SMTP_PASSWORD=...
```

### Recipient lists

`to_addresses` and `ops_to_addresses` are lists. Passing a comma-separated string to `set` is
the supported way to enter them — the console splits it and stores a proper YAML list:

```yaml
notifications:
  email:
    to_addresses:
      - soc@corp.local
      - analysts@corp.local
```

If you hand-edit `config.yaml`, keep it a YAML list. A bare string
(`to_addresses: soc@corp.local`) is read as **no recipients at all**, and the worker logs
`email enabled but smtp_host or to_addresses missing — skipping` rather than failing loudly.

Leaving `ops_to_addresses` empty simply means no health alerts by email; the vulnerability
digest is unaffected.

## 4. Optional settings

| Key | Default | Effect |
|---|---|---|
| `notifications.email.hide_assets` | falls back to the Telegram toggle | `true` redacts hostname/FQDN from the digest |
| `scheduling.notify_interval_hours` | `1` | How often the digest is assembled and sent |

Ops health alerts (a failed import, a stale feed, …) send once per event type and stay silent
until a later tick sees the condition clear, at which point one recovery notice goes out — there
is no repeat interval to tune.

`hide_assets` has no default of its own: when unset it inherits
`notifications.telegram.hide_assets`, so a single toggle covers both channels. Set it
explicitly to diverge — e.g. full detail by email, redacted on Telegram.

## 5. Verify

On the next notify tick (hourly by default) the `worker` assembles one digest for every finding
not yet emailed, sends it, and marks those findings so they are never re-sent — unless the
finding's content hash changes, which resets the flag and re-notifies on escalation.

```bash
docker compose logs -f worker | grep -i email
```

Success looks like `email.send ok subject='Vulnaware Alert: 3 new finding(s)' recipients=2`.

To trigger a send immediately instead of waiting for the tick, restart the worker — every job
is scheduled to run once on startup:

```bash
docker compose --profile full restart worker
```

## Troubleshooting

| Log line | Cause |
|---|---|
| `email enabled but smtp_host or to_addresses missing — skipping` | `smtp_host` empty, or `to_addresses` isn't a YAML list |
| `email: nothing new to send` | Working correctly — every eligible finding has already been emailed |
| `email.send: smtp_host is empty — email disabled` | `notifications.email.smtp_host` never set |
| `… does not advertise STARTTLS but … tls_mode is 'starttls'` | The relay cannot do STARTTLS. Set `tls_mode` to `ssl` if it uses implicit TLS, or `none` if it genuinely has no TLS |
| `email.tls: tls_mode is 'none' — mail … sent unencrypted` | Expected on a dev catcher; a warning, not an error |
| `email.tls: unknown tls_mode 'x' — using 'starttls'` | Typo in `config.yaml`; valid values are `starttls`, `ssl`, `none` |
| `CERTIFICATE_VERIFY_FAILED … unable to get local issuer certificate` | The relay's CA isn't trusted — set `tls_ca_path` ([§2.1](#21-trust-the-certificate-recommended)) |
| `CERTIFICATE_VERIFY_FAILED … Hostname mismatch` | Certificate is trusted but its CN/SAN doesn't match the host — [§2.2](#22-relax-the-hostname-check) |
| `email.tls: tls_ca_path … does not exist` | Path not visible inside the worker — is the value `/run/ca` (the in-container path), not a host path? |
| `email.tls: no .pem/.crt/.cer files in tls_ca_path …` | Directory mounted but empty, or the certificates have another extension |
| `email.tls: could not load …` | The file isn't valid PEM — check it starts with `-----BEGIN CERTIFICATE-----` |
| `email.tls: certificate verification DISABLED …` | `tls_verify` is `false`; expected only if you set it deliberately |
| `email.send SMTPException: …` | Rejected by the relay — check credentials, `from_address` and any sender restrictions |
| Nothing at all in the logs | `notifications.email.enabled` still `false`, or no findings are scope-eligible yet |

Three things that are easy to miss:

- **SMTP is never proxied.** The `proxy.*` toggles cover feed downloads, Telegram and Jira
  only. A mail relay reachable only through the corporate proxy will not work.
- **The `app` container doesn't send mail** — the `worker` container does. Check its logs, not
  the dashboard's. This is also why the CA mount is on `worker`, not `app`.
- **`tls_ca_path` is a path inside the container.** `/run/ca` is where `./certs/ca` on the host
  is mounted; a host path like `./certs/ca` will not resolve there.

## Reference

- Full settings list: [options.md](options.md) → `notifications` section, or run
  `settings notifications` in the console.
