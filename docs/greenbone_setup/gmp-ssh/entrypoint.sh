#!/bin/sh
set -eu

: "${GMP_SSH_USERNAME:?Set GMP_SSH_USERNAME before starting gmp-ssh}"
: "${GMP_SSH_PASSWORD:?Set GMP_SSH_PASSWORD before starting gmp-ssh}"

if ! printf '%s\n' "$GMP_SSH_USERNAME" | grep -Eq '^[a-z_][a-z0-9_-]{0,31}$'; then
  echo "Invalid GMP_SSH_USERNAME. Use a Linux-safe name like gmp_integration." >&2
  exit 1
fi

if ! getent group "$GMP_SSH_USERNAME" >/dev/null 2>&1; then
  addgroup -S "$GMP_SSH_USERNAME"
fi

if ! id "$GMP_SSH_USERNAME" >/dev/null 2>&1; then
  adduser -D -h "/home/$GMP_SSH_USERNAME" -s /bin/sh -G "$GMP_SSH_USERNAME" "$GMP_SSH_USERNAME"
fi

printf '%s:%s\n' "$GMP_SSH_USERNAME" "$GMP_SSH_PASSWORD" | chpasswd

mkdir -p /etc/ssh/host_keys
if [ ! -f /etc/ssh/host_keys/ssh_host_ed25519_key ]; then
  ssh-keygen -q -t ed25519 -N "" -f /etc/ssh/host_keys/ssh_host_ed25519_key
fi
if [ ! -f /etc/ssh/host_keys/ssh_host_rsa_key ]; then
  ssh-keygen -q -t rsa -b 3072 -N "" -f /etc/ssh/host_keys/ssh_host_rsa_key
fi
chmod 600 /etc/ssh/host_keys/ssh_host_*_key

until [ -S /run/gvmd/gvmd.sock ]; do
  echo "Waiting for /run/gvmd/gvmd.sock..."
  sleep 2
done

exec /usr/sbin/sshd -D -e
