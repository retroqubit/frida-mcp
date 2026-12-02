#!/usr/bin/env python3
"""
Command line entry point specifically for Claude Desktop integration.

This script is designed to be the target of the command in claude_desktop_config.json.
It sets up a basic Frida MCP server with STDIO transport for Claude to communicate with.
"""

import frida
from mcp.server.fastmcp import FastMCP
from pydantic import Field
from typing import Any, Dict, List, Optional

from frida_mcp.security import (
    format_address,
    read_secret_from_env,
    require_allowed_remote_host,
)
from frida_mcp.session_manager import SessionManager

mcp = FastMCP("Frida")
_session_manager = SessionManager()


@mcp.tool()
def enumerate_processes(
    device_id: Optional[str] = Field(
        default=None,
        description="Optional ID of the device to enumerate processes from. Uses USB device if not specified.",
    )
) -> List[Dict[str, Any]]:
    """List all processes running on the system.

    Returns:
        A list of process information dictionaries containing:
        - pid: Process ID
        - name: Process name
    """
    if device_id:
        device = frida.get_device(device_id)
    else:
        device = frida.get_usb_device()
    processes = device.enumerate_processes()
    return [{"pid": process.pid, "name": process.name} for process in processes]


@mcp.tool()
def enumerate_devices() -> List[Dict[str, Any]]:
    """List all devices connected to the system.

    Returns:
        A list of device information dictionaries containing:
        - id: Device ID
        - name: Device name
        - type: Device type
    """
    devices = frida.enumerate_devices()
    return [
        {
            "id": device.id,
            "name": device.name,
            "type": device.type,
        }
        for device in devices
    ]


@mcp.tool()
def get_device(
    device_id: str = Field(description="The ID of the device to get"),
) -> Dict[str, Any]:
    """Get a device by its ID.

    Returns:
        Information about the device
    """
    try:
        device = frida.get_device(device_id)
        return {
            "id": device.id,
            "name": device.name,
            "type": device.type,
        }
    except frida.InvalidArgumentError:
        raise ValueError(f"Device with ID {device_id} not found")


@mcp.tool()
def get_usb_device() -> Dict[str, Any]:
    """Get the USB device connected to the system.

    Returns:
        Information about the USB device
    """
    try:
        device = frida.get_usb_device()
        return {
            "id": device.id,
            "name": device.name,
            "type": device.type,
        }
    except frida.InvalidArgumentError:
        raise ValueError("No USB device found")


@mcp.tool()
def get_local_device() -> Dict[str, Any]:
    """Get the local device.

    Returns:
        Information about the local device
    """
    try:
        device = frida.get_local_device()
        return {
            "id": device.id,
            "name": device.name,
            "type": device.type,
        }
    except frida.InvalidArgumentError:  # Or other relevant Frida exceptions
        raise ValueError("No local device found or error accessing it.")


@mcp.tool()
def add_remote_device(
    host: str = Field(description="Remote Frida hostname or IP address."),
    port: int = Field(default=27042, description="Remote Frida port."),
    certificate: Optional[str] = Field(
        default=None, description="Optional TLS certificate path."
    ),
    origin: Optional[str] = Field(default=None, description="Optional Origin header."),
    token_env: Optional[str] = Field(
        default=None,
        description="Environment variable containing the authentication token. Raw tokens are not accepted.",
    ),
    keepalive_interval: Optional[int] = Field(
        default=None, description="Optional keepalive interval in seconds."
    ),
) -> Dict[str, Any]:
    """Connect to an allowlisted remote Frida endpoint.

    Loopback is allowed by default. Other hosts must be listed in the
    FRIDA_MCP_ALLOWED_REMOTE_HOSTS environment variable.
    """
    require_allowed_remote_host(host)
    address = format_address(host, port)
    token = read_secret_from_env(token_env)
    kwargs: Dict[str, Any] = {}
    if certificate is not None:
        kwargs["certificate"] = certificate
    if origin is not None:
        kwargs["origin"] = origin
    if token is not None:
        kwargs["token"] = token
    if keepalive_interval is not None:
        kwargs["keepalive_interval"] = keepalive_interval
    try:
        device = frida.get_device_manager().add_remote_device(address, **kwargs)
    except Exception as exc:
        raise ValueError(f"Failed to add remote device at {address}: {exc}") from exc
    return {
        "id": device.id,
        "name": device.name,
        "type": device.type,
        "address": address,
    }


@mcp.tool()
def remove_remote_device(
    host: str = Field(description="Remote Frida hostname or IP address."),
    port: int = Field(default=27042, description="Remote Frida port."),
) -> Dict[str, Any]:
    """Disconnect a previously added, allowlisted remote Frida endpoint."""
    require_allowed_remote_host(host)
    address = format_address(host, port)
    try:
        frida.get_device_manager().remove_remote_device(address)
    except Exception as exc:
        raise ValueError(f"Failed to remove remote device at {address}: {exc}") from exc
    return {"success": True, "address": address}


@mcp.tool()
def get_process_by_name(
    name: str = Field(
        description="The name (or part of the name) of the process to find. Case-insensitive."
    ),
    device_id: Optional[str] = Field(
        default=None,
        description="Optional ID of the device to search the process on. Uses USB device if not specified.",
    ),
) -> dict:
    """Find a process by name."""
    if device_id:
        device = frida.get_device(device_id)
    else:
        device = frida.get_usb_device()
    for proc in device.enumerate_processes():
        if name.lower() in proc.name.lower():
            return {"pid": proc.pid, "name": proc.name, "found": True}
    return {"found": False, "error": f"Process '{name}' not found"}


@mcp.tool()
def attach_to_process(
    pid: int = Field(description="The process ID to attach to."),
    device_id: Optional[str] = Field(
        default=None,
        description="Device ID. Uses the USB device when omitted.",
    ),
) -> Dict[str, Any]:
    """Attach and retain a managed session until detach_session is called."""
    try:
        device = frida.get_device(device_id) if device_id else frida.get_usb_device()
        session_id = _session_manager.create(
            device.attach(pid), pid, device_id or device.id
        )
        return {"success": True, "pid": pid, "session_id": session_id}
    except Exception as exc:
        return {"success": False, "error": str(exc)}


@mcp.tool()
def spawn_process(
    program: str = Field(description="The program or application identifier to spawn."),
    args: Optional[List[str]] = Field(
        default=None, description="Optional list of arguments for the program."
    ),
    device_id: Optional[str] = Field(
        default=None,
        description="Optional ID of the device where the program should be spawned. Uses USB device if not specified.",
    ),
) -> Dict[str, Any]:
    """Spawn a program.

    Returns:
        Information about the spawned process
    """
    try:
        if device_id:
            device = frida.get_device(device_id)
        else:
            device = frida.get_usb_device()

        pid = device.spawn(program, args=args or [])

        return {"pid": pid}
    except Exception as e:
        raise ValueError(f"Failed to spawn {program}: {str(e)}")


@mcp.tool()
def resume_process(
    pid: int = Field(description="The ID of the process to resume."),
    device_id: Optional[str] = Field(
        default=None,
        description="Optional ID of the device where the process is running. Uses USB device if not specified.",
    ),
) -> Dict[str, Any]:
    """Resume a process by ID.

    Returns:
        Status information
    """
    try:
        if device_id:
            device = frida.get_device(device_id)
        else:
            device = frida.get_usb_device()

        device.resume(pid)

        return {"success": True, "pid": pid}
    except Exception as e:
        raise ValueError(f"Failed to resume process {pid}: {str(e)}")


@mcp.tool()
def kill_process(
    pid: int = Field(description="The process ID to kill."),
    device_id: Optional[str] = Field(
        default=None, description="Device ID. Uses the USB device when omitted."
    ),
    confirm: bool = Field(
        default=False,
        description="Must be true to acknowledge that this terminates the target process.",
    ),
) -> Dict[str, Any]:
    """Kill a process after explicit confirmation."""
    if not confirm:
        raise ValueError("kill_process requires confirm=true")
    try:
        device = frida.get_device(device_id) if device_id else frida.get_usb_device()
        device.kill(pid)
        return {"success": True, "pid": pid}
    except Exception as exc:
        raise ValueError(f"Failed to kill process {pid}: {exc}") from exc


@mcp.resource("frida://version")
def get_version() -> str:
    """Get the Frida version."""
    return frida.__version__


@mcp.resource("frida://processes")
def get_processes_resource() -> str:
    """Get a list of all processes from the USB device as a readable string."""
    device = frida.get_usb_device()
    processes = device.enumerate_processes()
    return "\n".join([f"PID: {p.pid}, Name: {p.name}" for p in processes])


@mcp.resource("frida://devices")
def get_devices_resource() -> str:
    """Get a list of all devices as a readable string."""
    devices = frida.enumerate_devices()
    return "\n".join([f"ID: {d.id}, Name: {d.name}, Type: {d.type}" for d in devices])


@mcp.tool()
def create_interactive_session(
    process_id: int = Field(description="The process ID to attach to."),
    device_id: Optional[str] = Field(
        default=None, description="Device ID. Uses the USB device when omitted."
    ),
) -> Dict[str, Any]:
    """Create and retain a managed Frida session."""
    try:
        device = frida.get_device(device_id) if device_id else frida.get_usb_device()
        session_id = _session_manager.create(
            device.attach(process_id), process_id, device_id or device.id
        )
        return {
            "status": "success",
            "process_id": process_id,
            "session_id": session_id,
        }
    except Exception as exc:
        return {"status": "error", "error": str(exc)}


@mcp.tool()
def list_sessions() -> List[Dict[str, Any]]:
    """List active managed sessions and their persistent scripts."""
    return _session_manager.list()


@mcp.tool()
def execute_in_session(
    session_id: str = Field(description="Managed session ID."),
    javascript_code: str = Field(description="Frida JavaScript to execute."),
    keep_alive: bool = Field(
        default=False, description="Keep the script loaded for hooks and messages."
    ),
    timeout_seconds: float = Field(
        default=5.0,
        ge=0.1,
        le=60.0,
        description="Maximum time to wait for the initial execution receipt.",
    ),
) -> Dict[str, Any]:
    """Execute JavaScript and optionally retain it as a persistent script."""
    try:
        return _session_manager.execute(
            session_id,
            javascript_code,
            keep_alive=keep_alive,
            timeout_seconds=timeout_seconds,
        )
    except Exception as exc:
        return {"status": "error", "error": str(exc)}


@mcp.tool()
def get_session_messages(
    session_id: str = Field(description="Managed session ID."),
    clear: bool = Field(
        default=True, description="Clear returned messages from the bounded queue."
    ),
) -> Dict[str, Any]:
    """Read persistent-script messages and the count dropped by queue limits."""
    result = _session_manager.get_messages(session_id, clear=clear)
    return {"status": "success", **result}


@mcp.tool()
def unload_script(
    session_id: str = Field(description="Managed session ID."),
    script_id: str = Field(description="Persistent script ID."),
) -> Dict[str, Any]:
    """Unload one persistent script without detaching its session."""
    _session_manager.unload_script(session_id, script_id)
    return {"success": True, "session_id": session_id, "script_id": script_id}


@mcp.tool()
def detach_session(
    session_id: str = Field(description="Managed session ID."),
) -> Dict[str, Any]:
    """Unload all scripts, detach the Frida session, and release server state."""
    _session_manager.detach(session_id)
    return {"success": True, "session_id": session_id}


def main():
    """Run the CLI entry point for Claude Desktop integration."""
    mcp.run()


if __name__ == "__main__":
    main()
