# Embedded MCP server

ModerPlus runs a Model Context Protocol server inside the desktop app. It exposes
the full engine to AI harnesses over localhost HTTP.

## Control

| Action | How |
|---|---|
| Start | Workbench -> **MCP Bridge -> START** |
| Stop | Workbench -> **MCP Bridge -> STOP** (also stops with the app) |
| Autostart | Launch with `MODERPLUS_MCP_AUTOSTART=1` |
| Port | Default `7788`; configurable in the bridge page or `StartMCP(port)` |
| Status | `MCPStatus()` / `mcp_connection_info` |

## Endpoint

```text
http://127.0.0.1:7788/mcp
```

The root path `/` is also served. The listener binds loopback only.

## Protocol

HTTP POST with JSON-RPC 2.0 bodies. Supported methods:

- `tools/list` - returns every tool with its JSON Schema.
- `tools/call` - executes one tool and returns its JSON result.

```sh
# list tools
curl -s http://127.0.0.1:7788/mcp \
  -H 'content-type: application/json' \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/list"}'
```

```sh
# call a tool
curl -s http://127.0.0.1:7788/mcp \
  -H 'content-type: application/json' \
  -d '{"jsonrpc":"2.0","id":2,"method":"tools/call",
       "params":{"name":"binary_info",
                 "arguments":{"path":"C:\\Windows\\System32\\notepad.exe"}}}'
```

## Harness configuration

The workbench generates ready-to-copy snippets on the **MCP Bridge** page, or
call `emit_opencode_config` / `emit_claude_config` directly.

```jsonc
// opencode.json
{
  "mcp": {
    "moder-plus": {
      "type": "http",
      "url": "http://127.0.0.1:7788/mcp",
      "enabled": true
    }
  }
}
```

```jsonc
// Claude Desktop (mcpServers block)
{
  "mcpServers": {
    "moder-plus": {
      "type": "http",
      "url": "http://127.0.0.1:7788/mcp"
    }
  }
}
```

## Tool catalogue

80 tools across inspection, patching, resources, disassembly, process memory,
mod projects, presets, gate analysis, .NET and harness configuration.

See [`tools.md`](tools.md) for the complete table. The authoritative schemas are
in [`mcp.go`](../mcp.go).

## Smoke test

With the bridge running:

```powershell
powershell -ExecutionPolicy Bypass -File scripts\test_mcp.ps1 -Target C:\Windows\System32\notepad.exe
```

Read-only checks run against the supplied binary. Mutation checks run against a
temporary copy and clean up afterwards.

## Safety

The bridge is localhost-only and unauthenticated by design: any local process
that can reach the port can use every tool. Stop it when idle. Every call is
recorded in the activity feed and `%AppData%\ModerPlus\audit.log`. Mutating tools
create backups and restore points first. Read [`SECURITY.md`](../SECURITY.md).
