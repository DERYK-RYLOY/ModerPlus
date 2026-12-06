# Contributing to ModerPlus

Thanks for improving ModerPlus.

## Development environment

- Windows 10/11 with WebView2 Runtime
- Go 1.26+ (project builds on Go 1.27.x)
- Node.js + npm
- Wails CLI v2.17.1:
  `go install github.com/wailsapp/wails/v2/cmd/wails@v2.17.1`
- NSIS `makensis` only if you build the installer

```sh
wails dev          # live-reload workbench
wails build        # generate bindings, build frontend, compile ModerPlus.exe
go vet ./...
go test ./...      # run after a frontend build so frontend/dist exists
```

## Before opening a pull request

- `go vet ./...` and `go test ./...` pass.
- `wails build` succeeds.
- New behavior is covered by a test where practical.
- `CHANGELOG.md` has an entry under **Unreleased**.
- No secrets, tokens, personal paths, or build artifacts are committed.
  `node_modules`, `frontend/dist`, `build/bin`, `dist`, `*.exe` are ignored.
- UI changes include a screenshot or clear before/after description.
- Documentation is updated when behavior changes.

## Code layout

ModerPlus is a Wails v2 app, so `main.go`, `go.mod`, `go.sum`, `wails.json` and
all `package main` files/tests live at the repository root. Everything that can
live in a folder does:

- `frontend/` - Vite workbench
- `docs/` - user and contributor documentation
- `scripts/` - packaging and asset generation
- `build/` - Wails and NSIS packaging
- `site/` - GitHub Pages showcase

Keep engine code in the narrowest existing file: PE parsing in `pe_engine.go` /
`pe_deep.go`, memory in `memory_windows.go`, MCP wiring in `mcp.go`, and UI
bindings in `ui.go`.

## Commit style

Conventional Commits are preferred:

```text
feat: add memory snapshot diff page
fix: refuse patches that extend beyond EOF
docs: document expected-byte gates
build: pin NSIS version in release workflow
test: cover recent-target deduplication
```

## Branding changes

The three source images live in `assets/images/`. After replacing one, run:

```powershell
powershell -ExecutionPolicy Bypass -File scripts\make-installer-assets.ps1 -Root .
wails build -nsis
```

Review the app icon, installer header and welcome bitmap visually before
shipping.

## Security

Do not report vulnerabilities in public issues. See [SECURITY.md](SECURITY.md).
Only test against binaries and processes you are authorized to modify.
