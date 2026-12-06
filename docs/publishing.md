# Publishing

## One-time authentication

```sh
gh auth login --scopes repo,workflow
```

Repository deletion requires the `delete_repo` scope:

```sh
gh auth refresh -h github.com -s delete_repo
```

Verify the active account and scopes:

```sh
gh auth status
```

## Release flow

Releases are automated. Pushing a semantic version tag triggers
`.github/workflows/release.yml`, which:

1. Builds the frontend so `go:embed` has an input.
2. Checks gofmt, runs `go vet ./...` and `go test ./...`.
3. Installs NSIS and regenerates the branded installer assets.
4. Builds `wails build -nsis`.
5. Packages the portable zip, copies the installer and writes SHA-256 files.
6. Extracts the matching section from `CHANGELOG.md` with
   `scripts/release-notes.ps1`.
7. Publishes the GitHub Release with the curated notes and every file in `dist/`.

```sh
git tag v0.3.0
git push origin v0.3.0
```

Alternatively run the workflow manually:

```sh
gh workflow run release.yml -f tag=v0.3.0
```

The manual path creates the tag at the current default-branch commit.

## Repository bootstrap

Create the public repository with the right metadata on the first push:

```sh
gh repo create DERYK-RYLOY/ModerPlus --public \
  --description "Windows PE workbench with an embedded MCP bridge" \
  --homepage "https://deryk-ryloy.github.io/ModerPlus/" \
  --source=. --remote=origin --push

git push origin v0.3.0
```

## Repository reset

The current repository can be replaced with a clean history:

```sh
gh repo delete DERYK-RYLOY/ModerPlus --yes
gh repo create DERYK-RYLOY/ModerPlus --public \
  --description "Windows PE workbench with an embedded MCP bridge" \
  --homepage "https://deryk-ryloy.github.io/ModerPlus/" \
  --source=. --remote=origin --push
```

Only do this after the working tree is clean and the release tag is ready. A
deleted repository cannot be restored by the CLI.

## Repository settings

- Description: `Windows PE workbench with an embedded MCP bridge`
- Homepage: `https://deryk-ryloy.github.io/ModerPlus/`
- Topics: `windows`, `reverse-engineering`, `pe-format`, `binary-patching`,
  `wails`, `golang`, `mcp`, `modding`, `disassembler`, `process-memory`,
  `ai-agent`, `desktop-app`
- Pages source: **GitHub Actions** (Settings -> Pages)
- Secret scanning and push protection: enabled
- Issues: enabled; Discussions: optional
- Social preview: upload `assets/images/moderplus-preview.jpg`

Use the API for topics:

```sh
gh api --method PUT repos/DERYK-RYLOY/ModerPlus/topics \
  -f names='["windows","reverse-engineering","pe-format","binary-patching","wails","golang","mcp","modding","disassembler","process-memory","ai-agent","desktop-app"]'
```

## Pages

`.github/workflows/pages.yml` deploys `site/` on changes under `site/` or manual
dispatch. No build step is required - the site is static. The Pages source must
be set to **GitHub Actions** once in repository settings.

The site includes:

- `index.html` - product overview, capabilities, MCP example and install links
- `style.css` - dark/light responsive design, no external dependencies
- `app.js` - mobile navigation and copy buttons
- `assets/og-image.jpg` - 1200x630 social preview
- `robots.txt`, `sitemap.xml`, `404.html`

## Hygiene

- `.gitignore` covers build output, `node_modules`, `frontend/dist`, `dist`.
- Never commit certificates, tokens or personal absolute paths.
- `go.mod` has no local `replace` directives.
- Attach checksums to every release.
- Run `scripts/make-site-assets.ps1` after changing the screenshot or brand art.
