# Security policy

## Supported versions

| Version | Supported |
|---|---|
| Latest release (0.3.x) | Yes |
| Latest `main` | Yes - development |
| Older tags | Best effort |

## Reporting a vulnerability

Do **not** open a public issue for security reports.

Use GitHub **private vulnerability reporting**:
[Security -> Report a vulnerability](https://github.com/DERYK-RYLOY/ModerPlus/security/advisories/new).

Include the version, Windows build, reproduction steps, and impact. Reports are
acknowledged as quickly as possible, and disclosure is coordinated before any
public write-up.

## What ModerPlus can do

ModerPlus is a PE and process-memory tool. It can:

- read and write files on disk,
- patch PE binaries and their resources,
- read, write, scan and re-protect live process memory,
- allocate memory in another process and inject a DLL,
- expose all of the above over a local HTTP MCP endpoint.

Treat it with the same care as a debugger or an administrative shell.

## Design properties

- **Localhost only.** The MCP server binds `127.0.0.1:7788`; it does not listen
  on external interfaces. Any local process that can reach the port has the
  same power the workbench has - stop the bridge when it is not in use.
- **Backups before writes.** The first patch to a target creates a persistent
  copy of the original bytes. Every write records a restore point.
- **Expected-byte gates.** A patch can be refused unless the current bytes match
  what was reviewed.
- **Fingerprint-gated projects.** Saved mod projects only apply to the target
  build they were authored against.
- **Audit trail.** UI and agent operations are recorded in the feed and in
  `%AppData%\ModerPlus\audit.log`.

## Operational guidance

- Run ModerPlus on a machine you control.
- Only inspect or modify software you own or are explicitly authorized to
  modify. Third-party licenses, terms of service and local law still apply.
- Keep backups; review previews before applying patches; verify hashes of
  downloaded releases.
- Do not expose the MCP port through a proxy, tunnel or firewall rule.
- When reporting a bug, remove personal paths and binary contents from logs.

## Supply chain

- Go dependencies are pinned in `go.mod` / `go.sum`.
- The frontend is built from `frontend/package-lock.json` in CI.
- Releases are produced by the `Release` workflow; portable packages include
  SHA-256 checksums.
- Code signing hooks exist in the NSIS installer and are enabled when a
  certificate is configured.

## License and warranty

Apache License 2.0. The software is provided **as is**, without warranty. The
authors are not liable for misuse or damage. You are responsible for complying
with applicable law and any agreements that cover the software you modify.
