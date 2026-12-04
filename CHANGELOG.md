# Changelog

All notable changes to **ModerPlus** are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and this project adheres to
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added
- Professional GitHub-ready repository layout (`docs/`, `site/`, `scripts/`, `assets/`, `.github/`).
- Apache-2.0 `LICENSE`, `CONTRIBUTING`, `SECURITY`, `CODE_OF_CONDUCT`, `CHANGELOG`.
- Polished `README` with badges + download button.
- Advanced static **GitHub Pages** showcase site (`site/`) with branded download button.
- Professional **NSIS MUI2** installer (`build/windows/installer/project.nsi`) branded with the three images.
- `scripts/make-installer-assets.ps1` — reproducible image→`icon.ico`/BMP/`appicon-512` generation (no external tools).
- `scripts/package.ps1` — portable zip + SHA-256 checksums for Releases.
- `scripts/test_peakclip.ps1` — MCP smoke test (sanitized; no personal paths).
- CI (`go vet` + `go test` + `wails build`), **Release** (NSIS + portable + `gh release`), and **Pages** workflows.
- Clean folder structure.

### Changed
- `wails.json` author filled; app icon replaced with brand app-icon (original kept as `build/appicon.original.png`).

### Removed
- Generated artifacts from version control / disk: `frontend/node_modules`, `frontend/dist`, `frontend/package.json.md5`, `build/bin`, root `ModerPlus.exe`, `press`.
- Personal local-path leaks from `go.mod` comment and `test_peakclip.ps1`.

## [1.0.0] - TBD
- Initial public release.
