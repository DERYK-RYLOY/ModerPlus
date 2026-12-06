# Changelog

All notable changes to **ModerPlus** are documented here.
Format: [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).
Versioning: [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Planned
- Memory workbench page (process -> modules -> read/write/scan/snapshot/diff in the UI).
- Mod-project and distribution pages.
- Multi-target tabs with independent patch stacks.
- Resource editor UI for icons, manifests and string tables.

## [0.3.0] - 2026-12-06

**Workbench release.** The fixed status window becomes a full desktop workstation.

### Added
- **Seven-page workbench:** Overview, Target, Inspect, Patch Lab, Presets, MCP Bridge, Activity.
- **Overview dashboard:** target drop zone, engine/tool/preset/call statistics, recent targets, live audit preview, runtime paths.
- **Target page:** fingerprint (SHA-256, arch, subsystem, entry RVA, image base, CLR flag), section table, data directories, imports and exports.
- **Inspect lab:** ASCII/UTF-16 string search, wildcard signature scanning, disassembly and code-cave discovery - each result can be staged into the patch editor.
- **Patch Lab:** file-offset and RVA modes, preview, expected-byte gating, restore-point list, undo, full rollback, NOP/branch/invert/force-return transforms.
- **Preset page:** scan and apply flows with purchase-gate findings.
- **MCP Bridge page:** start/stop, live endpoint, 80-tool catalogue, copyable OpenCode and Claude configs.
- **Activity page:** full audit table with source filters.
- Native target picker, drag-and-drop, `Ctrl+O`, persistent recent targets with missing-file detection.
- `ui.go`: `PickTargetFile`, `PickExportFile`, `RememberTarget`, `RecentTargets`, `ForgetRecentTargets`, `Overview`, `ListMCPTools`, `OpenInExplorer`, `OpenBackupFolder`.
- `ui_test.go` coverage for recent targets and the dashboard aggregate.
- Documentation set: workbench, architecture, full 80-tool catalogue, smoke test.
- Workbench screenshot, social preview and redesigned showcase site.
- `scripts/make-site-assets.ps1` for the screenshot, 1200x630 social preview and compact web icon.

### Changed
- App version **0.3.0**; window 1180x740, resizable (minimum 960x600).
- `MODERPLUS_CONFIG_DIR` overrides the app-data directory for recent targets.
- Site and documentation rewritten around the actual capability set.
- MCP smoke test renamed to `scripts/test_mcp.ps1`, generic target, valid mutation flow.
- Repository assets consolidated; duplicate brand files removed and the frontend logo reduced to a web-sized image.
- CI now checks gofmt; the release workflow runs tests before packaging.
- Release notes are extracted from this file by `scripts/release-notes.ps1`.

### Fixed
- Tests use an isolated config directory and no longer write into the real user profile.
- Release upload no longer includes the installer twice.
- Showcase site text, metadata and install asset names corrected.

## [0.1.0] - 2026-12-04

Initial engine and repository.

### Added
- PE inspection: sections, data directories, RVA mapping, strings, patterns, code caves, version info, manifest, resources, .NET metadata.
- Binary patching: offset, RVA, batch, preview, history, undo, rollback, patch projects.
- Disassembly and compact assembly encoder.
- Process and memory tooling: enumerate, read/write/scan/protect/alloc/free, pointer chains, snapshots, DLL injection.
- Mod projects, presets, purchase-gate inspection, distribution packaging.
- Embedded MCP server (80 tools) and harness configuration emitters.
- Wails desktop shell, NSIS installer, portable packaging, CI, release and Pages workflows.
- Apache-2.0 license, contribution and security policies.
