<div align="center">

<img src="assets/images/modplus_appicon.png" alt="ModerPlus" width="128" height="128" />

# ModerPlus

**Moder Plus — a professional Windows desktop modding tool.**
Inspect & patch Windows binaries (PE), author mods, and drive everything from AI harnesses via an embedded **Model Context Protocol (MCP)** server.

[![CI](https://github.com/DERYK-RYLOY/ModerPlus/actions/workflows/ci.yml/badge.svg)](https://github.com/DERYK-RYLOY/ModerPlus/actions/workflows/ci.yml)
[![Release](https://github.com/DERYK-RYLOY/ModerPlus/actions/workflows/release.yml/badge.svg)](https://github.com/DERYK-RYLOY/ModerPlus/actions/workflows/release.yml)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)
[![Wails](https://img.shields.io/badge/Wails-v2.17.1-red.svg)](https://wails.io)
[![Go](https://img.shields.io/badge/Go-1.26+-00ADD8.svg)](https://go.dev)
[![Platform](https://img.shields.io/badge/platform-Windows-0078D6.svg)](#requirements)
[![MCP](https://img.shields.io/badge/MCP-server-7C3AED.svg)](#embedded-mcp-server)

### ⬇️ [**Download the latest installer**](https://github.com/DERYK-RYLOY/ModerPlus/releases/latest) · [Showcase site](site/) · [Docs](docs/)

</div>

---

## Screenshot

<div align="center">
<img src="assets/images/moderplus_banner.jpg" alt="ModerPlus" width="720" />
</div>

## What it does

- **PE inspection** — sections, data directories, RVA↔offset, strings, pattern scan, code caves, version info, manifest, resources, .NET/CLR + metadata tables.
- **Binary patching** — `apply_patch`, `apply_patch_rva`, `apply_patch_batch`, `preview_patch`, `rollback`, `undo_last`, patch history, mod projects.
- **Disassembly & assembly** — `disassemble`, `assemble`, `assemble_patch`.
- **Process / memory tooling** — list processes/modules/regions, `read_memory`, `write_memory`, `scan_memory`, `protect_memory`, `alloc_memory`, `free_memory`, `read_pointer_chain`, snapshots/diff, `undo_write`, `inject_dll`.
- **Mod projects & presets** — `create_mod_project`, `list_mod_projects`, `list_presets`, `apply_preset`, `apply_advanced_unlock`, `inspect_purchase_gates`.
- **Embedded MCP server** for AI harnesses (OpenCode, Claude, …).

## Embedded MCP server

ModerPlus runs its own **Model Context Protocol** server over HTTP:

- `StartMCP(port)` / `StopMCP()` / `MCPStatus()` — default port **`7788`**
- endpoint **`http://127.0.0.1:7788/mcp`** (also served at `/`)
- JSON-RPC `tools/list` + `tools/call`; a read-only smoke test lives at `scripts/test_peakclip.ps1`
- full tool list in [`mcp.go`](mcp.go); see [`docs/mcp.md`](docs/mcp.md)

## Requirements

- **Windows 10/11** + **WebView2 Runtime** (the installer checks/installs it)
- To build: **Go 1.26+** (this project builds on 1.27.4), **Node.js + npm**, **Wails CLI v2.17.1** on `PATH`

## Install (anyone)

**Recommended — NSIS installer** (professional, branded, adds Start-menu + Desktop shortcuts, uninstaller, license step):

```text
Download ModerPlus-<arch>-installer.exe from Releases and run it.
```

**Portable** — no install: download `ModerPlus-windows-amd64-portable.zip`, extract, run `ModerPlus.exe`.

See [`docs/installer.md`](docs/installer.md).

## Build from source

```sh
git clone https://github.com/DERYK-RYLOY/ModerPlus.git
cd ModerPlus

wails build                 # wails regenerates frontend/wailsjs + frontend/dist, then compiles -> build/bin/ModerPlus.exe
wails dev                   # live-reload development
go test ./...               # unit + integration tests (frontend/dist must exist; run `wails build` or `npm run build` in frontend first)
```

Frontend-only:

```sh
cd frontend && npm ci && npm run build
```

## Package + installer

```powershell
# regenerate branded installer assets from the three brand images (no external tools)
powershell -ExecutionPolicy Bypass -File scripts\make-installer-assets.ps1 -Root .

wails build -nsis           # -> build/bin/ModerPlus-<arch>-installer.exe   (requires NSIS 'makensis' on PATH)

powershell -ExecutionPolicy Bypass -File scripts\package.ps1   # portable zip + checksums
```

A professional **NSIS MUI2** installer is configured in `build/windows/installer/project.nsi`, branded with
your images (`assets/installer/*`, generated from `assets/images/*`), shipping the Apache-2.0 license, README,
shortcuts, uninstaller, HiDPI, WebView2 check, and a "Launch" finish action. **`makensis` isn't bundled**; CI
(`.github/workflows/release.yml`) installs NSIS. See [`docs/installer.md`](docs/installer.md).

## Project structure

```
ModerPlus/
├─ main.go                     # Wails entry; //go:embed all:frontend/dist; window + MCP wiring   (root package main — Wails requirement)
├─ app.go  mcp.go  pe_engine.go  pe_deep.go  purchase_inspector.go  distribution.go  ...
├─ *_test.go                   # Go tests (same package; must live in root)
├─ go.mod  go.sum  wails.json  # Go module + Wails v2 config        (root — Wails requirement)
├─ .gitignore  LICENSE  README.md  CHANGELOG.md  CONTRIBUTING.md  SECURITY.md  CODE_OF_CONDUCT.md
├─ assets/                     # committed brand assets
│  ├─ images/                  #   the three brand images (appicon / logo / banner)
│  ├─ installer/               #   generated icon.ico + BMPs for the NSIS installer
│  └─ modplus_*.png
├─ frontend/                   # Vite web UI
│  ├─ src/  wailsjs/  index.html  package.json  package-lock.json   (wailsjs is generated; kept committed)
├─ build/                      # Wails packaging
│  ├─ appicon.png  appicon.original.png
│  ├─ darwin/  windows/        #   icons, manifests, NSIS installer (wails_tools.nsh, project.nsi, resources)
│  └─ bin/                     #   BUILD OUTPUT (gitignored)
├─ scripts/                    # dev/ops scripts
│  ├─ make-installer-assets.ps1  package.ps1  test_peakclip.ps1
├─ docs/                       # documentation (building, installer, MCP, publishing)
├─ site/                       # GitHub Pages showcase site (advanced static; deploys from site/)
└─ .github/                    # CI/CD + community
   ├─ workflows/  ISSUE_TEMPLATE/  PULL_REQUEST_TEMPLATE.md  CODEOWNERS  dependabot.yml  FUNDING.yml
```

> **"Everything in clean folders" vs. Wails/Go:** a Wails v2 app **requires** `main.go`, `go.mod`, `go.sum`,
> `wails.json`, `.gitignore`, `README.md`, `LICENSE` at the repo root, and all `package main` + `*_test.go`
> in one root package. Everything that *can* live in a folder, does. (Splitting Go into `internal/…` packages
> would require a refactor + re-verified build.)

## Branding images

Three brand images power the app icon, installer UI, README, and showcase site:

| Image | Role |
|---|---|
| `assets/images/modplus_appicon.png` | app icon → `build/appicon.png`, `icon.ico`, installer icon |
| `assets/images/modplus_logo.png` | logo → installer header/welcome, site header |
| `assets/images/moderplus_banner.jpg` | wide banner → installer welcome, site hero, screenshot |

> The mapping is inferred from filenames/dimensions (I can't view images in this environment); swap freely.
> `scripts/make-installer-assets.ps1` regenerates all derived assets.

## Contributing & security

- [`CONTRIBUTING.md`](CONTRIBUTING.md) · [`CODE_OF_CONDUCT.md`](CODE_OF_CONDUCT.md) · [`SECURITY.md`](SECURITY.md) · [`CHANGELOG.md`](CHANGELOG.md)

## License

[Apache License 2.0](LICENSE). Copyright 2026 RYLOY (DERYK-RYLOY).
