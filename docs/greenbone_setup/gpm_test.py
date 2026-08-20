import os
from pathlib import Path

from dotenv import load_dotenv
from gvm.connections import SSHConnection
from gvm.protocols.gmp import GMPv227
from gvm.transforms import EtreeCheckCommandTransform


def require_env(name: str) -> str:
    value = os.getenv(name)
    if not value:
        raise RuntimeError(f"Missing required environment variable: {name}")
    return value


load_dotenv()

known_hosts_file = Path(
    os.getenv("GMP_SSH_KNOWN_HOSTS_FILE", ".ssh/known_hosts")
).expanduser()
known_hosts_file.parent.mkdir(parents=True, exist_ok=True)
known_hosts_file.touch(exist_ok=True)

ssh = SSHConnection(
    hostname=require_env("GREENBONE_HOST"),
    port=int(os.getenv("GMP_SSH_PORT", "2222")),
    username=require_env("GMP_SSH_USERNAME"),
    password=require_env("GMP_SSH_PASSWORD"),
    known_hosts_file=str(known_hosts_file),
    auto_accept_host=True,
)

with GMPv227(connection=ssh, transform=EtreeCheckCommandTransform()) as gmp:
    gmp.authenticate(
        require_env("GREENBONE_GMP_USERNAME"),
        require_env("GREENBONE_GMP_PASSWORD"),
    )
    response = gmp.get_version()
    print(f"GMP status: {response.get('status')} {response.get('status_text')}")
    print(f"GMP version: {response.findtext('version')}")
