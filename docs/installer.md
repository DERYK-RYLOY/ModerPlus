# Installer and packaging

Two distributables are produced for each release.

## Portable build

```sh
wails build
powershell -ExecutionPolicy Bypass -File scripts\package.ps1
```

- `build/bin/ModerPlus.exe` - single executable, frontend embedded.
- `dist/ModerPlus-windows-amd64-portable.zip` - executable + README + LICENSE.
- `dist/*.sha256` - SHA-256 checksums.

## NSIS installer

```sh
wails build -nsis
```

Requires `makensis` on `PATH`. The result is
`build/bin/ModerPlus-<arch>-installer.exe`.

The installer is an NSIS MUI2 configuration in
`build/windows/installer/project.nsi`, with Wails helpers in `wails_tools.nsh`.
It includes:

- branded icon, header bitmap and welcome/finish artwork;
- Apache-2.0 license page with acceptance;
- install directory selection and install details;
- Start-menu and optional desktop shortcuts;
- uninstaller and registry registration;
- WebView2 Runtime check;
- HiDPI manifest;
- finish-page actions: launch ModerPlus, open README, open the repository;
- Windows version metadata (product name, version, company, copyright).

## Branding pipeline

Source images in `assets/images/` generate the derived installer assets:

```powershell
powershell -ExecutionPolicy Bypass -File scripts\make-installer-assets.ps1 -Root .
```

Outputs:

```text
assets/installer/icon.ico
assets/installer/appicon-512.png
assets/installer/header.bmp
assets/installer/welcome.bmp
build/windows/icon.ico
```

Review the generated artwork visually before releasing.

## Version consistency

The application version appears in:

- `app.go` - `AppVersion` (used by the UI and MCP `app_info`)
- `wails.json` - `info.productVersion` (Windows file metadata)
- `CHANGELOG.md` - release notes
- The Git tag - `v0.3.0`

Bump all four together.

## Signing

`project.nsi` contains optional signing hooks (`!finalize` / `!uninstfinalize`).
For public distribution, sign the executable and the installer with a trusted
code-signing certificate. The release workflow is ready to accept signing
secrets when configured.

## Release checks

Before publishing:

1. `go vet ./...` and `go test ./...` pass.
2. `wails build -nsis` succeeds.
3. Installer runs on a clean Windows VM.
4. Portable zip extracts and launches.
5. Checksums are attached to the GitHub Release.
