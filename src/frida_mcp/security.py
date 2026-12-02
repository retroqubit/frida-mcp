import ipaddress
import os
from typing import Optional, Set


def format_address(host: str, port: int) -> str:
    if not 1 <= port <= 65535:
        raise ValueError("Port must be between 1 and 65535")
    bare = host.strip().strip("[]")
    if not bare:
        raise ValueError("Remote host must not be empty")
    try:
        address = ipaddress.ip_address(bare)
        return (
            f"[{address.compressed}]:{port}"
            if address.version == 6
            else f"{address.compressed}:{port}"
        )
    except ValueError:
        return f"{bare}:{port}"


def require_allowed_remote_host(
    host: str, allowed_hosts: Optional[Set[str]] = None
) -> None:
    bare = host.strip().strip("[]").lower()
    configured = allowed_hosts
    if configured is None:
        configured = {
            value.strip().strip("[]").lower()
            for value in os.getenv("FRIDA_MCP_ALLOWED_REMOTE_HOSTS", "").split(",")
            if value.strip()
        }
    try:
        is_loopback = ipaddress.ip_address(bare).is_loopback
    except ValueError:
        is_loopback = bare == "localhost"
    if not is_loopback and bare not in configured:
        raise ValueError(
            f"Remote host {host!r} is not allowed. Add it to FRIDA_MCP_ALLOWED_REMOTE_HOSTS."
        )


def read_secret_from_env(variable_name: Optional[str]) -> Optional[str]:
    if variable_name is None:
        return None
    if not variable_name or not variable_name.replace("_", "").isalnum():
        raise ValueError("Secret environment variable name is invalid")
    value = os.getenv(variable_name)
    if not value:
        raise ValueError(f"Environment variable {variable_name!r} is not set")
    return value
