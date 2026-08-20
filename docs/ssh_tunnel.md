# Reaching the dashboard over an SSH tunnel

Vulnaware's dashboard has no remote listener by design — this doc covers the one thing that gets
you in from a workstation: an SSH local port forward, plus the certificate-trust and persistence
steps that make it comfortable to use daily.


## 1. Why there is no remote listener

The `app` container binds `0.0.0.0:443` *inside* the container
(`VULNAWARE_DASHBOARD_BIND_HOST` in `docker-compose.yml`), but the host only publishes it as
`127.0.0.1:443:443` — so the port exists solely on the Docker host's own loopback interface, not
on any network-facing address. `vulnaware/config.yaml` keeps the same default
(`dashboard.bind_host: 127.0.0.1`) for host-side runs outside Docker. There is no dashboard REST
API and no other way in — the only path from a workstation is to forward that loopback port over
SSH.


## 2. The tunnel

```bash
ssh -N -L 8443:127.0.0.1:443 username@vulnaware-host
```

Leave this running (`-N`: no remote shell, just the forward). The `127.0.0.1` in `-L` resolves
**on the server** — it's the same loopback address the `docker-compose.yml` port mapping binds
to, not your workstation's. Local port `8443` is arbitrary; `443` would need root on most clients,
so a high port is easier. Add `-p <port>` / `-i <key>` as your SSH setup requires.

## 3. Opening the UI

```
https://127.0.0.1:8443/login
```

Use `https`, not `http` — the app is TLS-only. The tunnel only forwards the raw TCP stream; TLS
still terminates inside the `app` container, so the browser is talking end-to-end HTTPS through an
SSH pipe. The certificate warning you'll see on first connect comes from Vulnaware's own
self-signed cert.

## 4. Getting rid of the certificate warning

The dashboard cert is self-signed with `CN=vulnaware` (see `README.md` step 2,
`openssl req -x509 … -subj "/CN=vulnaware"`), which will never match a bare
`https://127.0.0.1:8443` — both untrusted *and* a name mismatch. Two ways to clean this up:

- **Accept once.** Click through the browser warning; nothing about the tunnel changes on
  reconnect, most browsers only ask again if the cert itself changes.
- **Make the name match, then trust it.** 
- Add a hosts-file entry so the CN resolves locally:

  ```
  # /etc/hosts (or C:\Windows\System32\drivers\etc\hosts on Windows)
  127.0.0.1 vulnaware
  ```

  Browse `https://vulnaware:8443` instead, and import `certs/vulnaware.crt` (generated on the
  server in the README's step 2) into your OS or browser trust store. 


## 5. Making it permanent

Add rows to `~/.ssh/config` so the daily command shrinks to `ssh -N vulnaware-tunnel`:

```
Host vulnaware-tunnel
    HostName vulnaware-host
    User <username>
    LocalForward 8443 127.0.0.1:443
    ExitOnForwardFailure yes
    ServerAliveInterval 30
    ServerAliveCountMax 3
```

```bash
ssh -N vulnaware-tunnel        # foreground
ssh -N -f vulnaware-tunnel     # background, detaches after auth
```

For a tunnel that survives network blips and laptop sleep without manual restarts, wrap it in
`autossh` (`autossh -M 0 -N vulnaware-tunnel`, `ServerAlive*` above lets it detect a dead
connection) or a systemd `--user` unit running the same `ssh -N` command with `Restart=on-failure`.

## 6. Windows

Built-in OpenSSH (Windows 10/11) takes the identical command from PowerShell or `cmd`:

```
ssh -N -L 8443:127.0.0.1:443 username@vulnaware-host
```

PuTTY equivalent: **Connection → SSH → Tunnels** — Source port `8443`, Destination
`127.0.0.1:443`, leave **Local** selected, click **Add**, then open the session as usual from
**Session**.

## 7. Keeping it locked down

- **Do not** change `dashboard.bind_host` or the `docker-compose.yml` `ports:` mapping to
  `0.0.0.0` to "make this easier" — that publishes a self-signed-TLS admin login to the network.
  The tunnel exists so that never has to happen.
- Use SSH keys, not passwords, for the account this tunnel connects as.
- If the account is dedicated to tunnelling, restrict it in `authorized_keys` 
so it can forward and nothing else:

  ```
  restrict,port-forwarding,permitopen="127.0.0.1:443",command="/bin/false" ssh-ed25519 AAAA... user@laptop
  ```

- Sessions expire after `dashboard.session_lifetime` (8 hours by default) regardless of how long
  the tunnel itself stays up — closing the tunnel doesn't need to be part of your logout routine,
  but don't leave it open on a shared machine either.

## 8. Verify / Troubleshoot

On the server, confirm the app is actually listening:

```bash
docker compose ps                                              # app should be "Up"
curl -k https://127.0.0.1/login -o /dev/null -w '%{http_code}\n'   # expect 200
```

From the client, with the tunnel up:

```bash
curl -k https://127.0.0.1:8443/login -o /dev/null -w '%{http_code}\n'   # expect 200
```

| Symptom | Cause / fix |
|---|---|
| `docker compose ps` shows `app` not `Up`, or the server-side `curl` above doesn't return `200` | stack isn't running — bring it up per the README before touching the tunnel |
| `channel 2: open failed: connect failed: Connection refused` | `app` container isn't up, or isn't published on `127.0.0.1:443` on the server |
| `bind: Address already in use` when starting the tunnel | local `8443` is already taken — pick another local port, e.g. `-L 8444:127.0.0.1:443` |
| Browser just hangs, no TLS handshake, no cert prompt | `-L` forwarded to the wrong side — double check it's `-L <local-port>:127.0.0.1:443`, not the other way round |
| Login form POSTs but no session cookie is set / repeated 403s | opened `http://` instead of `https://` — the session cookie is `Secure`, so it's silently dropped over plain HTTP |
