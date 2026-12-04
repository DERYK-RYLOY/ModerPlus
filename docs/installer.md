# Installer

Two distributables are produced:

## 1) Portable (no install)

`wails build` → single `build/bin/ModerPlus.exe` (frontend embedded). `scripts/package.ps1` zips it + README/LICENSE
+ a SHA-256 checksum as `ModerPlus-windows-amd64-portable.zip`.

## 2) Professional NSIS MUI2 installer

`wails build -nsis` → `build/bin/ModerPlus-<arch>-installer.exe`. Requires **NSIS `makensis`** on `PATH`
(`choco install nsis`, `winget install NSIS.NSIS`, or https://nsis.sourceforge.io). CI installs it.

**Config:** `build/windows/installer/project.nsi` (+ `wails_tools.nsh`, standard Wails macros). It is branded with
your images and adds:

- branded **icon** (`MUI_ICON`/`MUI_UNICON` ← `assets/installer/icon.ico`), **header** + **welcome/finish** bitmaps;
- **license page** (Apache-2.0 `LICENSE`, accept checkbox), directory page, install/uninstall details, HiDPI, abort warning;
- **Start-menu + Desktop shortcuts**, uninstaller, **WebView2 check**, optional **code signing** hooks;
- finish page **Launch** + **View README** + **GitHub link**; ships `README.md` + `LICENSE`;
- full **Windows version info** (`VIAddVersionKey`, `ManifestDPIAware`).

**Branding assets** are generated (mechanical, no external tools) from the three brand images by
`scripts/make-installer-assets.ps1` → `assets/installer/{icon.ico,appicon-512.png,header.bmp,welcome.bmp}`.
Regenerate with `powershell -ExecutionPolicy Bypass -File scripts\make-installer-assets.ps1 -Root .`, then
**review outputs visually**. App icon source is `build/appicon.png` (set to your brand app-icon; original backed up
as `build/appicon.original.png`); Wails regenerates `build/windows/icon.ico`.

> The installer **could not be compile-verified here** (`makensis` not installed) and visual quality **could not
> be verified** (no image-input in this environment). Build on a machine with NSIS and inspect before releasing.

## Signing

`project.nsi` includes commented `!finalize`/`!uninstfinalize signtool` hooks. Sign `ModerPlus.exe`, the
installer, and uninstaller with a trusted certificate for public distribution.

## Release

See [publishing.md](publishing.md). `.github/workflows/release.yml` builds NSIS + portable + checksums and runs
`gh release create`.
