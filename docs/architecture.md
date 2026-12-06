# Architecture

ModerPlus is a single Go binary with an embedded Vite frontend and an embedded
Model Context Protocol server. The desktop UI and external AI harnesses call the
**same** `App` methods - there is no second implementation behind MCP.

```text
+------------------------------+        +---------------------------+
|  Wails workbench (frontend)  |        |  AI harness (OpenCode,    |
|  index.html - main.js - CSS  |        |  Claude, custom client)   |
+--------------+---------------+        +-------------+-------------+
               | generated JS bindings                | HTTP / JSON-RPC
               v                                      v
+-------------------------------------------------------------------+
|  App (app.go) - bound methods                                     |
|  target metadata - patching - resources - presets - projects      |
+-------------------------------------------------------------------+
|  Engine                                                            |
|  pe_engine.go    sections, RVA, signatures, previews, batch       |
|  pe_deep.go      data directories, imports, disassembly, history  |
|  resources.go    RT_* resources, icons, version info              |
|  dotnet.go       CLR header, metadata, string patching            |
|  memory_windows.go  process/module/region/memory operations       |
|  presets.go      reversible recipes + gate inspection             |
|  mod_project.go  fingerprint-gated project files                  |
|  distribution.go packaging                                         |
+-------------------------------------------------------------------+
|  Safety layer                                                      |
|  snapshots - persistent backups - expected-byte gates - audit log |
+-------------------------------------------------------------------+
```

## Startup

1. `main.go` embeds `frontend/dist` and starts the Wails window.
2. `NewApp` creates the `App` and its `MCPServer` (not started by default).
3. `startup` stores the Wails context; when `MODERPLUS_MCP_AUTOSTART` is set,
   the MCP listener starts on `127.0.0.1:7788`.
4. A single-instance lock prevents two workbenches from fighting over the same
   backups and MCP port.

## Request paths

### UI

The frontend imports generated bindings from `frontend/wailsjs/go/main/App.js`.
Every button calls an exported `App` method. Results are plain JSON-tagged Go
structs, so the UI renders the same payloads MCP clients receive.

### MCP

`mcp.go` serves `/mcp` and `/` on localhost:

- `tools/list` returns the catalogue built by `MCPServer.tools()`.
- `tools/call` dispatches through `callTool`, which forwards to the matching
  `App` method and returns structured JSON.
- Each call increments the counter, appends an activity entry, and writes a
  line to the audit log.

## Patch safety

`ApplyPatch`, `ApplyPatchRVA`, `ApplyPatchBatch` and the preset/plan paths all
follow the same order:

1. Validate the request (offset bounds, hex parsing, optional expected bytes).
2. Write a restore-point snapshot under the app-data history directory.
3. Create the persistent original backup once per target.
4. Patch a copy in memory and atomically replace the file (temp file + rename).
5. Record the new SHA-256 and log the operation.

`UndoLast` restores the most recent snapshot; `Rollback` restores the original
backup. Mod projects additionally gate on the recorded target SHA-256 so a plan
cannot silently apply to a different build.

## Storage

| Data | Location |
|---|---|
| Original backups | `%AppData%\ModerPlus\backups\` |
| Restore-point history | app-data history directory |
| Mod projects | `%AppData%\ModerPlus\projects\` |
| Recent targets | `%AppData%\ModerPlus\recent.json` |
| Audit log | `%AppData%\ModerPlus\audit.log` |
| Temporary patches | target directory (renamed into place) |

Override the app-data directory used for recent targets with
`MODERPLUS_CONFIG_DIR` (useful for tests and portable setups).

## Design constraints

- **Windows-only**, x86/x64 PE files, file-level and live-process operations.
- **No PE rebuild.** The engine patches existing bytes and resource blobs; it
  does not add sections, fix relocations, or rebuild headers.
- **Compact decoder/encoder.** The disassembler and assembler intentionally
  cover common instructions, not the complete ISA.
- **.NET editing is string-level.** No IL rewriting.
- **Injection is the classic `LoadLibraryW` path.** No manual mapping or driver.
- **MCP is localhost-only** by design; there is no remote authentication layer.
