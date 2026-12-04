# Contributing

Thanks for helping improve **ModerPlus**!

## Dev setup

1. Windows 10/11 + WebView2.
2. Go 1.26+ (this repo builds on 1.27.4).
3. Node.js + npm.
4. Wails CLI v2.17.1: `go install github.com/wailsapp/wails/v2/cmd/wails@v2.17.1`.
5. (For installer builds) NSIS `makensis` on `PATH`.

```sh
wails dev                 # live reload
wails build               # verify a clean build
go test ./...             # tests (build frontend first so frontend/dist exists)
```

## Before you open a PR

- `go vet ./...` and `go test ./...` pass.
- `wails build` succeeds.
- No secrets, tokens, personal paths, or generated artifacts (`node_modules`, `frontend/dist`, `build/bin`, `*.exe`, `frontend/package.json.md5`) committed.
- Match existing style; keep `package main` + tests in root (Wails/Go requirement); keep everything else in clean folders.
- Update `CHANGELOG.md`.

## Branding changes

If you change the brand images, run `scripts/make-installer-assets.ps1 -Root .` and re-verify the app icon + installer artwork. **Please review outputs visually** — asset generation is mechanical.

## Commit style

Conventional Commits preferred: `feat:`, `fix:`, `docs:`, `build:`, `chore:`, `refactor:`, `test:`.
