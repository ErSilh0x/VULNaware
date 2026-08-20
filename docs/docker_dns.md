# Resolving a LAN Hotname From Inside the Containers

`app` and `worker` run in their own Docker network namespace. A hostname that resolves fine from
the Docker **host** (via the host's `/etc/hosts`, a local resolver, or a corporate DNS server the
host is configured against) does **not** automatically resolve from inside the containers —
they only see whatever DNS the Docker daemon itself gives them, which for a LAN-only name
(one that never appears in public/corporate DNS, e.g. a hostname you invented for a test
appliance) is nothing. The symptom is a name-resolution failure from whichever integration is
configured with that hostname — a scanner API, an SMTP relay, an ITSM base URL — even though
`curl`ing the same name from the host works.

## The fix: `extra_hosts`

Docker Compose's `extra_hosts:` on a service adds static hostname → IP entries to that
container's `/etc/hosts`, independent of any DNS server — exactly the same mechanism as editing
`/etc/hosts` on a normal machine, scoped to the container. This repo already uses it: `app` and
`worker` in `docker-compose.yml` both carry one, pre-populated for on-prem mail gateways:

```yaml
    extra_hosts: # if problem with dns resolves, for example for mail gateways...
      - "mail.p1.mail.test:host-gateway"
      - "mail.p2.mail.test:host-gateway"
      - "mail.p3.mail.test:host-gateway"
      - "mail.p4.mail.test:host-gateway"
```

Add a line for whatever hostname you need resolved, giving it the **literal IP** of the LAN
device it points to:

```yaml
    extra_hosts:
      - "znuny.itsm:192.168.0.3"
```

Do this in both the `app` and `worker` blocks — `app` sends outbound calls from the dashboard's
Notify/Push buttons, `worker` from the scheduled jobs, and either one hitting the unresolvable
name fails independently of the other.

`host-gateway` — the special value the existing mail entries use instead of a literal IP — means
"resolve to the Docker host's own gateway address," for a service that's bound to the **host
machine itself** (e.g. a relay running directly on the host, or reachable via a tunnel/port-
forward terminating on the host). For a *different* device on the LAN — like a separate Znuny
appliance at `192.168.0.3` — use that device's real IP instead, as in the example above.
`host-gateway` would resolve to the wrong machine in that case.

## Applying the change

Edit `docker-compose.yml`. A plain `restart` will **not** pick up a compose file
change — same reason a `.env` secret change needs more than a restart. Docker only re-evaluates a service's
configuration when the container is recreated, not on every start.

```bash
docker-compose up -d --force-recreate app worker
```

## Verifying it resolves

From inside the container, not the host:

```bash
docker exec <worker-container-name> getent hosts znuny.itsm
```

Should print the IP you configured. If it doesn't, the compose file wasn't actually reloaded —
recheck the `up -d --force-recreate` step above, and confirm you edited the same
`docker-compose*.yml` file that's actually running (`docker inspect <container> --format
'{{.Config.Labels}}'` shows the compose project/file it was started from).


## Reference

- Docker Compose's own reference for `extra_hosts`:
  <https://docs.docker.com/compose/compose-file/05-services/#extra_hosts>.
