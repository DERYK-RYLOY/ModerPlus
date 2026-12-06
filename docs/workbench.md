# Workbench UI

ModerPlus ships a resizable desktop workbench built on Wails v2 + a Vite frontend.
The Go engine is bound directly to the UI; every button calls a real `App` method.

## Navigation

| Page | Purpose |
|---|---|
| **Overview** | Dashboard: target drop zone, engine stats, recent targets, latest audit entries, runtime paths. |
| **Target** | Fingerprint (SHA-256, arch, subsystem, entry RVA, image base, CLR flag), sections, data directories, imports, exports. |
| **Inspect** | String search (ASCII/UTF-16), wildcard signatures, disassembly, code caves. Results can be staged into the patch lab. |
| **Patch Lab** | File-offset and RVA patching, preview, expected-byte gating, restore points, undo, full rollback, and common transforms. |
| **Presets** | Reversible preset recipes plus a purchase-gate scan. Scan first, then apply. |
| **MCP Bridge** | Start/stop the embedded MCP server, copy the endpoint, browse the tool catalogue, copy OpenCode/Claude config. |
| **Activity** | Full audit trail with source filters (UI / agent / system). |

## Opening a target

- **Ctrl+O**, the **OPEN PE** button, the drop zone, or a recent-target entry.
- Native file dialog; drag-and-drop from Explorer is supported.
- Successful loads are recorded in `recent.json` under the app-data directory
  (`%AppData%\ModerPlus\recent.json` on Windows, override with `MODERPLUS_CONFIG_DIR`).

## Patch safety

Every write runs the same engine path as MCP:

1. Restore point is snapshotted in the app-data history.
2. A persistent backup is written once per target.
3. Atomic replace (temp file + rename) applies the new bytes.
4. `UNDO LAST` restores the most recent snapshot; `FULL ROLLBACK` restores the original backup.

## Development

```sh
wails dev          # live-reload workbench
wails build        # regenerates bindings + frontend, then packages ModerPlus.exe
go test ./...      # backend tests
```

The frontend lives in `frontend/`:

- `index.html` - shell, pages, panels
- `src/main.js` - state, rendering, event wiring
- `src/style.css` - design system (dark instrument panel)

Wails-generated bindings live in `frontend/wailsjs/` and are refreshed by `wails build`.
