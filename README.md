# Frida MCP

An MCP stdio server for authorized Frida dynamic instrumentation.

## Capabilities

- Enumerate local, USB, and configured remote Frida devices.
- Attach to, spawn, resume, and explicitly kill processes.
- Create managed sessions with collision-resistant IDs.
- Execute one-shot or persistent Frida JavaScript.
- Read bounded asynchronous message queues.
- List and detach sessions and unload individual scripts.
- Clean server state automatically when a Frida session detaches.

## Safety defaults

- Remote connections are loopback-only by default.
- Permit other hosts explicitly with `FRIDA_MCP_ALLOWED_REMOTE_HOSTS`.
- Authentication tokens are read from environment variables, never passed as
  MCP arguments.
- `kill_process` requires `confirm=true`.
- Persistent-message queues and initial script logs are bounded.

Frida JavaScript executes inside the target process. Only connect this server
to trusted MCP clients and authorized test targets.

## Install

Requires Python 3.10+ and a Frida version compatible with the target server or
Gadget.

```bash
python -m pip install .
```

Claude Desktop configuration:

```json
{
  "mcpServers": {
    "frida": {
      "command": "frida-mcp",
      "env": {
        "FRIDA_MCP_ALLOWED_REMOTE_HOSTS": "vivo"
      }
    }
  }
}
```

For a token-protected endpoint, put the token in an environment variable and
pass only its variable name to `add_remote_device`:

```text
token_env = "FRIDA_REMOTE_TOKEN"
```

## ADB-forwarded Android Gadget

Keep Gadget bound to device loopback and forward it through ADB:

```bash
adb forward tcp:27042 tcp:27042
```

Then call `add_remote_device` with:

```text
host = "127.0.0.1"
port = 27042
```

This remains correct when ADB itself reaches the phone through Tailscale:

```text
MCP -> 127.0.0.1:27042 -> ADB forward -> Tailscale -> Android Gadget
```

Do not expose an unauthenticated Gadget on `0.0.0.0`.

## Managed lifecycle

1. `add_remote_device`
2. `enumerate_processes`
3. `create_interactive_session` or `attach_to_process`
4. `execute_in_session`
5. `get_session_messages`
6. `unload_script`
7. `detach_session`
8. `remove_remote_device`

Persistent execution returns a `script_id`. Retain it for explicit unloading.
`list_sessions` reports active session and script IDs. Message results include
`dropped_messages` when queue limits discard old output.

## Development

```bash
python -m pip install -e ".[dev]"
black --check src tests
mypy src
python -m unittest discover -s tests -v
```

## License

MIT
