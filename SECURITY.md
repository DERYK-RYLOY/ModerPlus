# Security Policy

## Reporting a vulnerability

**Please do not open a public issue for security reports.** Use GitHub **private vulnerability reporting**:
`Security` → `Report a vulnerability` (or `.../security/advisories/new`). We'll acknowledge promptly and
coordinate disclosure. Include version, OS, repro, and impact.

## Supported versions

Latest `main` + latest release tag. Older tags receive fixes on a best-effort basis.

## Safe use (important for a modding + memory tool)

ModerPlus can **read/write process memory**, **patch binaries**, **inject DLLs**, **disassemble/assemble**, and
**expose all of that over a local HTTP MCP server** (`http://127.0.0.1:7788/mcp` by default).

- **Only target binaries you own or are explicitly authorized to modify.** Modifying software you don't control
  may violate licenses, terms of service, or law, and may void warranties.
- **MCP server binds to localhost**; do not expose it on a network. Treat any local process that can reach the
  port as having the same power you have. Stop the MCP server when not in use.
- Run on machines you control; review patches (`preview_patch`, `rollback`, `undo_last`, `patch_history` exist
  for a reason); keep backups.
- This software is provided **AS IS**, with no warranty; the authors aren't liable for misuse or damage
  (Apache-2.0 §7–8). You are responsible for complying with applicable law and policy.
