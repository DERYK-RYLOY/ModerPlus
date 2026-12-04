# Publishing with `gh` CLI

Requires `gh auth login` with `repo` scope (+ `workflow` for CI). **Creating a PUBLIC repo + pushing is
hard to undo; confirm the repo name + that no secrets/artifacts/personal paths are committed first.**

```sh
# from repo root, on branch main, clean tree
gh repo create <owner>/<name> --public --source=. --remote=origin --push --description "Moder Plus"
```

**Repo name:** GitHub names can't contain spaces or `+`. Use e.g. `ModerPlus`. Set git identity if needed:
`git config user.name "RYLOY"` / `git config user.email "DERYK-RYLOY@users.noreply.github.com"`.

## Release

```sh
git tag v1.0.0 && git push origin v1.0.0          # triggers .github/workflows/release.yml
# or: gh release create v1.0.0 dist/* --title "ModerPlus v1.0.0" --notes-file CHANGELOG.md --generate-notes
```

## Pages

`.github/workflows/pages.yml` deploys `site/`. In repo **Settings → Pages → Source: GitHub Actions**.

## Hygiene

- `.gitignore`: `build/bin`, `*.exe`, `node_modules`, `frontend/dist`, `frontend/package.json.md5`.
- No secrets/tokens; no personal local paths; no local `replace` in `go.mod`.
- Enable secret scanning + push protection on the repo.
