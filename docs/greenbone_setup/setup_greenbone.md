# Greenbone GMP Integration Setup

This project runs Greenbone Community Edition with the official Docker Compose stack and exposes a separate SSH endpoint for `python-gvm` integrations.

The web ports are not used for this integration:

- `8443` is the GSA web interface.
- `9392` is nginx/GSA web routing.
- `2222` is the integration SSH endpoint created by `docker-compose.integration.yaml`.

The Python client uses this path:

```text
python-gvm -> SSH on 192.168.0.3:2222 -> socat -> /run/gvmd/gvmd.sock -> gvmd
```

## TLS Certificates

No TLS certificates are required for this setup.

`python-gvm` supports several transports. `TLSConnection` uses GMP over TLS and requires certificate files such as `certfile`, `keyfile`, and `cafile`. This project uses `SSHConnection` instead, so SSH provides transport encryption and server identity checking. Greenbone authentication is still done separately with the GMP username and password.

## Why SSH and Socat

`python-gvm` sends Greenbone Management Protocol XML to `gvmd`. In the Community Edition containers, `gvmd` listens on a Unix socket at:

```text
/run/gvmd/gvmd.sock
```

It does not listen on the GSA web ports. The `gmp-ssh` sidecar exposes a locked-down SSH service. After SSH login, the user is forced to run:

```sh
socat STDIO UNIX-CONNECT:/run/gvmd/gvmd.sock
```

`socat` only copies bytes between the SSH session and the Unix socket. It does not authenticate to Greenbone and it does not interpret GMP.

## Files

- `docker-compose.yaml`: main Greenbone stack, unchanged.
- `docker-compose.integration.yaml`: adds the `gmp-ssh` sidecar.
- `gmp-ssh/`: Docker image files for the SSH bridge.
- `.env`: local credentials and connection settings.
- `.env.example`: example settings.
- `gpm_test.py`: Python connection test.
- `requirements.txt`: Python dependencies for the remote integration host.

## Configure Credentials

Edit `.env` on the Docker host:

```env
GREENBONE_HOST=192.168.0.3
GMP_SSH_PORT=2222
GMP_SSH_KNOWN_HOSTS_FILE=.ssh/known_hosts
GMP_SSH_USERNAME=gmp
GMP_SSH_PASSWORD=replace-with-a-strong-ssh-password
GREENBONE_GMP_USERNAME=admin
GREENBONE_GMP_PASSWORD=replace-with-your-greenbone-password
```

There are two credential layers:

- `GMP_SSH_USERNAME` and `GMP_SSH_PASSWORD` authenticate to the SSH sidecar.
- `GREENBONE_GMP_USERNAME` and `GREENBONE_GMP_PASSWORD` authenticate to Greenbone through GMP.
- `GMP_SSH_KNOWN_HOSTS_FILE` is where the remote Python client stores the SSH host key for the sidecar.

For a remote integration host, create the same `.env` values next to the Python script, or provide them as environment variables by your service manager.

## How To  Start Without Losing Current Data

Do not run `docker compose down -v`; that removes named volumes and would delete Greenbone data.

Start only the integration sidecar:

```bash
docker compose -f docker-compose.yaml -f docker-compose.integration.yaml up -d --build gmp-ssh
```

Check the sidecar:

```bash
docker compose -f docker-compose.yaml -f docker-compose.integration.yaml ps gmp-ssh
docker compose -f docker-compose.yaml -f docker-compose.integration.yaml logs -f gmp-ssh
```

The sidecar waits until `/run/gvmd/gvmd.sock` exists, then starts SSH.

## Install Python Dependencies

On the remote integration host:

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
```

`python-gvm` is the official Greenbone Python library. `python-dotenv` lets the test script read `.env`.

## Test the Network Port

From the remote integration host:

```bash
nc -vz 192.168.0.3 2222
```

Expected result: TCP connection succeeds.

If this fails, check host firewall rules, routing, and the `ports` binding in `docker-compose.integration.yaml`.

## Test GMP With Python

Put `gpm_test.py`, `requirements.txt`, and a `.env` file on the remote integration host.

Run:

```bash
source .venv/bin/activate
python gpm_test.py
```

Expected output:

```text
GMP status: 200 OK
GMP version: 22.7
```

The exact GMP version may differ depending on the Greenbone image version.

## Troubleshooting

If Python raises `GvmError: Something went wrong with writing the known_hosts file - no such file or directory`, the remote host is missing the directory for the SSH known-hosts file. The current `gpm_test.py` creates the path from `GMP_SSH_KNOWN_HOSTS_FILE` automatically. To fix it manually:

```bash
mkdir -p .ssh
touch .ssh/known_hosts
```

For a service deployment, set `GMP_SSH_KNOWN_HOSTS_FILE` to a persistent writable path, for example:

```env
GMP_SSH_KNOWN_HOSTS_FILE=/var/lib/greenbone-integration/known_hosts
```

If SSH authentication fails, check:

- `GMP_SSH_USERNAME`
- `GMP_SSH_PASSWORD`
- `docker-compose.integration.yaml` is running
- port `2222` is reachable from the remote host

If SSH succeeds but Greenbone authentication fails, check:

- `GREENBONE_GMP_USERNAME`
- `GREENBONE_GMP_PASSWORD`
- the user exists in Greenbone
- the user has permissions for the requested GMP commands

If the sidecar logs show it is waiting for `/run/gvmd/gvmd.sock`, check whether `gvmd` is running and healthy:

```bash
docker compose -f docker-compose.yaml ps gvmd
```

If you see host key warnings after recreating the sidecar, remove the old SSH host key for this endpoint from the remote host:

```bash
ssh-keygen -R '[192.168.0.3]:2222'
```

The integration sidecar stores SSH host keys in the named volume `gmp_ssh_host_keys`, so normal container restarts should keep a stable SSH identity.
