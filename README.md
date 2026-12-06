<div align="center">

<img src="assets/images/moderplus-preview.jpg" alt="ModerPlus - Windows PE workbench with an embedded MCP bridge" width="860" />

# ModerPlus

**A Windows PE workbench with an embedded MCP bridge.**

Inspect and patch binaries, edit resources, work with live process memory, and let AI agents drive the same engine over the Model Context Protocol.

[![CI](https://github.com/DERYK-RYLOY/ModerPlus/actions/workflows/ci.yml/badge.svg)](https://github.com/DERYK-RYLOY/ModerPlus/actions/workflows/ci.yml)
[![Release](https://github.com/DERYK-RYLOY/ModerPlus/actions/workflows/release.yml/badge.svg)](https://github.com/DERYK-RYLOY/ModerPlus/actions/workflows/release.yml)
[![Latest release](https://img.shields.io/github/v/release/DERYK-RYLOY/ModerPlus?display_name=tag)](https://github.com/DERYK-RYLOY/ModerPlus/releases/latest)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-blue.svg)](LICENSE)
[![Platform: Windows](https://img.shields.io/badge/platform-Windows%2010%2F11-0078D6.svg)](#requirements)
[![Go](https://img.shields.io/badge/Go-1.26%2B-00ADD8.svg)](go.mod)
[![Wails](https://img.shields.io/badge/Wails-v2.17.1-DF0000.svg)](https://wails.io)
[![MCP tools](https://img.shields.io/badge/MCP_tools-80-7C3AED.svg)](docs/tools.md)

[**Download**](https://github.com/DERYK-RYLOY/ModerPlus/releases/latest) |
[**Website**](https://deryk-ryloy.github.io/ModerPlus/) |
[**Documentation**](docs/) |
[**MCP API**](docs/mcp.md) |
[**Changelog**](CHANGELOG.md)

</div>

---

<div align="center">
<img src="assets/images/workbench-overview.png" alt="ModerPlus workbench" width="960" />
<p><em>The workbench: live target state, engine statistics, recent targets and the audit feed.</em></p>
</div>

## Why ModerPlus

- **One focused workbench.** Inspection, patching, resources, process memory, mod packaging and an MCP bridge in a single desktop app.
- **Reversible by design.** Every write creates a restore point and a persistent backup first. Preview patches, gate them on expected bytes, undo the last write, or roll the whole target back.
- **AI-native, not AI-bolted-on.** The same engine is exposed as 80 MCP tools on localhost. An agent can inspect a binary, plan a patch, apply it, verify the hash and roll back, with the audit trail to prove it.
- **No hidden service.** The UI, the engine and the MCP server ship in one executable. There is no cloud account, telemetry endpoint or remote control plane.

## Capabilities

| Area | What you get |
|---|---|
| **PE inspection** | Fingerprint (SHA-256, arch, subsystem, entry RVA, image base), sections, data directories, imports/exports, RVA to file-offset mapping |
| **Search** | ASCII and UTF-16LE strings, wildcard byte signatures, section-scoped scans, zero-fill code-cave discovery |
| **Binary patching** | File-offset, RVA and atomic batch patches; preview; expected-byte gating; restore points; undo; full rollback |
| **Resources and metadata** | Resource enumeration/read/replace/add/delete/import/export, icon replacement, version info, manifest, string tables |
| **.NET** | Managed-binary detection, CLR header, metadata tables, equal-length string patching |
| **Disassembly** | Built-in x86/x64 decoder plus a compact encoder for high-value instructions (`nop`, `jmp`, `call`, `ret`, conditional jumps, `mov`, `xor`, ...) |
| **Process and memory** | Process/module/region enumeration, read/write/scan/protect/alloc/free, pointer chains, snapshots and diffs, undo, DLL injection |
| **Mod projects** | Fingerprint-gated projects, apply/rollback, packaging, distribution zips |
| **Presets and gates** | Reversible recipes (`no-bloat`, `no-ads`, `no-telemetry`, `strip-trial`, ...), purchase-gate inspection, call-site plans |
| **MCP bridge** | 80 tools over HTTP JSON-RPC 2.0, localhost-only, live activity feed and persistent audit log |
| **Workbench UI** | Seven-page dark desktop UI with native file picker, drag-and-drop, recent targets and stage-any-result-into-patch workflow |

Full tool list: [`docs/tools.md`](docs/tools.md). Engine layout: [`docs/architecture.md`](docs/architecture.md).

## Install

**Windows 10/11 + WebView2 Runtime.**

- **Installer (recommended)** - download `ModerPlus-amd64-installer.exe` from [Releases](https://github.com/DERYK-RYLOY/ModerPlus/releases/latest). Branded installer with license page, shortcuts, uninstaller and WebView2 check.
- **Portable** - download `ModerPlus-windows-amd64-portable.zip`, extract, run `ModerPlus.exe`. No installation.
- Every release ships SHA-256 checksums alongside the binaries.

## MCP bridge

Start the bridge from **MCP Bridge -> START** (default `127.0.0.1:7788`), or launch the app with `MODERPLUS_MCP_AUTOSTART=1`.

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

```sh
# inspect the advertised catalogue
curl -s http://127.0.0.1:7788/mcp \
  -H 'content-type: application/json' \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/list"}'
```

The UI can copy ready-made OpenCode and Claude Desktop configuration snippets. The server binds to localhost only and stops with the app.

## Safety model

ModerPlus can modify files and live process memory. The engine is built to make that work reviewable:

- **Backups first** - the original bytes are stored before the first write to a target.
- **Snapshot history** - every write records a restore point; `UNDO LAST` and `FULL ROLLBACK` are one click.
- **Preview and gates** - review original/new bytes before applying; optional expected-byte checks refuse stale patches.
- **Fingerprint-gated projects** - a saved mod project only applies to the build it was authored against.
- **Localhost MCP** - no remote exposure; every agent call lands in the activity feed and audit log at `%AppData%\ModerPlus\audit.log`.

Only modify software you own or are authorized to modify. See [`SECURITY.md`](SECURITY.md).

## Scope

ModerPlus is intentionally focused:

- Windows-only, x86/x64 PE files.
- It patches existing bytes and resource blobs; it does not rebuild PE headers or fix relocations.
- The disassembler and encoder cover common instructions, not the complete ISA.
- .NET editing is string-level; there is no IL rewriting.
- DLL injection uses the classic `LoadLibraryW` path, not manual mapping or a driver.
- MCP is localhost-only and has no remote authentication layer.

## Build from source

Requirements: Windows 10/11, Go 1.26+, Node.js + npm, Wails CLI v2.17.1, WebView2.

```sh
git clone https://github.com/DERYK-RYLOY/ModerPlus.git
cd ModerPlus

wails build        # frontend + bindings + build/bin/ModerPlus.exe
wails dev          # live-reload development
go test ./...      # backend tests (frontend/dist must exist)
```

Installer and portable packaging:

```powershell
wails build -nsis                                  # requires NSIS makensis on PATH
powershell -ExecutionPolicy Bypass -File scripts\package.ps1
```

See [`docs/building.md`](docs/building.md) and [`docs/installer.md`](docs/installer.md).

## Repository layout

```text
ModerPlus/
|-- main.go, app.go          Wails entry, App bindings
|-- ui.go                    workbench helpers, recents, explorer integration
|-- mcp.go                   embedded MCP server, 80-tool catalogue
|-- pe_engine.go, pe_deep.go PE parsing, patching, disassembly
|-- memory_windows.go        process + memory operations
|-- resources.go, dotnet.go  resources, metadata, CLR
|-- presets.go, mod_project.go, distribution.go
|-- frontend/                Vite workbench UI
|-- build/                   Wails packaging + NSIS installer
|-- docs/                    architecture, tools, build, installer, MCP
|-- site/                    GitHub Pages showcase
|-- scripts/                 packaging + asset generation
`-- .github/                 CI, release, Pages, templates
```

## Documentation

| Document | Contents |
|---|---|
| [Workbench](docs/workbench.md) | UI navigation, target loading, patch safety |
| [Architecture](docs/architecture.md) | Engine layers, data flow, storage locations |
| [MCP](docs/mcp.md) | Endpoint, protocol, tool families, harness setup |
| [Tools](docs/tools.md) | Complete 80-tool catalogue |
| [Building](docs/building.md) | Local development and build |
| [Installer](docs/installer.md) | NSIS branding, signing, packaging |
| [Publishing](docs/publishing.md) | Release workflow and repository operations |

## License

[Apache License 2.0](LICENSE) (c) 2026 RYLOY (DERYK-RYLOY).

ModerPlus is an independent tool. It is not affiliated with, endorsed by, or sponsored by any software vendor whose binaries you choose to inspect.
