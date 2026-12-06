# MCP tool catalogue

ModerPlus exposes **80 tools** over the embedded Model Context Protocol server.
The authoritative schemas live in [`mcp.go`](../mcp.go); this page is the human-readable index.

## Endpoint

| Property | Value |
|---|---|
| Transport | HTTP, JSON-RPC 2.0 |
| Default URL | `http://127.0.0.1:7788/mcp` (also served at `/`) |
| Binding | localhost only |
| Start | Workbench -> **MCP Bridge -> START**, or `MODERPLUS_MCP_AUTOSTART=1` |
| Stop | Workbench -> **STOP**, or close the app |

## Calling a tool

```sh
curl -s http://127.0.0.1:7788/mcp \
  -H 'content-type: application/json' \
  -d '{
    "jsonrpc": "2.0",
    "id": 1,
    "method": "tools/call",
    "params": {
      "name": "load_target",
      "arguments": { "path": "C:\\Windows\\System32\\notepad.exe" }
    }
  }'
```

Protocol methods: `tools/list` and `tools/call`. Every call is timestamped in the
activity feed and appended to `%AppData%\ModerPlus\audit.log`.

## Conventions

- **Paths** are absolute Windows paths.
- **Offsets and RVAs** accept hex (`0x1000`) or decimal.
- **Bytes and signatures** accept space-separated or contiguous hex; `??` is a wildcard.
- **Mutations are reversible**: the engine takes a restore point and persistent backup before writing.
- **Batch plans** use JSON arrays of `{ "offset": "0x...", "bytes": "90 90", "expect": "..." }`.

## Tools

### Inspection

| Tool | Description |
|---|---|
| `load_target` | Load a Windows PE file (.exe/.dll) and return its fingerprint and metadata |
| `app_info` | Get information about the ModerPlus app, MCP server, and version |
| `binary_info` | Parse imported DLLs/functions and exported function names |
| `list_sections` | List PE sections with virtual addresses, raw offsets, and flags |
| `get_section_data` | Extract raw data from a named PE section (.text, .data, .rsrc) as hex |
| `strings_in_section` | Find printable ASCII strings in a binary, with a minimum length |
| `rva_to_offset` | Map a relative virtual address (RVA) to a file offset via the PE section table |
| `data_directories` | List PE data directories (export, import, resource, TLS, relocations, etc.) |
| `find_pattern` | Find wildcard hex byte signatures (use ?? for wildcards) in a file |
| `find_string` | Find a text string in a file as ASCII or UTF-16LE |
| `find_pattern_in_section` | Wildcard signature scan limited to one PE section |
| `find_string_in_section` | ASCII/UTF-16 string scan limited to one PE section |
| `find_code_caves` | Find zero/NOP/INT3 padding runs inside executable sections for safe code insertion |
| `version_info` | Parse the RT_VERSION resource: file/product version and version strings |
| `get_manifest` | Return the application manifest XML |
| `list_string_table` | List the 16 strings in one RT_STRING block |
| `list_resources` | Enumerate PE resources (.rsrc) with type, name, language, size, RVA, file offset, and SHA256 |

### Patching

| Tool | Description |
|---|---|
| `apply_patch` | Apply a byte patch to a file at a file offset (hex). Use with care; reversible with rollback. |
| `apply_patch_rva` | Patch by RVA (mapped through the section table) with optional original-byte gating |
| `apply_patch_batch` | Atomically apply multiple validated patches with optional expected-byte gating and one rollback point |
| `preview_patch` | Preview bytes at an offset and a prospective patch without writing anything |
| `rollback` | Restore the original file from the backup taken before patching |
| `undo_last` | Undo the most recent patch step from history |
| `patch_history` | List stored pre-patch restore points for a file |
| `save_patch_project` | Save a reusable, fingerprint-gated patch project |
| `list_patch_projects` | List saved patch projects |
| `set_manifest` | Replace the application manifest XML |
| `set_version_string` | Update a VS_VERSIONINFO string value (in place when it fits) |
| `replace_icon` | Replace RT_ICON image data for a given icon id |
| `set_string_table_entry` | Replace one string in an RT_STRING table |

### Disassembly & assembly

| Tool | Description |
|---|---|
| `disassemble` | Decode x86/x64 machine instructions at a file offset with mnemonics and lengths |
| `assemble` | Assemble x86/x64 instructions (nop, int3, ret, jmp/call/jcc, xor, mov) into bytes |
| `assemble_patch` | Assemble an instruction and apply it at a file offset with optional byte gating |

### Resources

| Tool | Description |
|---|---|
| `read_resource` | Read one resource's raw bytes as hex |
| `replace_resource` | Replace a resource's bytes (atomic rebuild + rollback) |
| `add_resource` | Add or update a resource (atomic rebuild + rollback) |
| `delete_resource` | Remove a resource from the tree (atomic rebuild + rollback) |
| `export_resource` | Write one resource to a file on disk |
| `import_resource` | Read a file from disk and add/replace it as a resource |

### Process & memory

| Tool | Description |
|---|---|
| `list_processes` | Enumerate running Windows processes |
| `list_modules` | Enumerate a process's loaded modules |
| `list_memory_regions` | Enumerate committed memory regions of a process |
| `read_memory` | Read raw bytes from a live process at an address |
| `write_memory` | Write raw bytes into a live process at an address |
| `scan_memory` | Scan committed readable memory for a wildcard byte pattern |
| `protect_memory` | Change page protection at an address range |
| `alloc_memory` | Reserve executable memory in a target process |
| `free_memory` | Release memory allocated in a target process |
| `current_pid` | Return this process's PID |
| `resolve_module_offset` | Convert module name + offset to a runtime address |
| `read_pointer_chain` | Follow a pointer chain with offsets |
| `memory_snapshot` | Return a raw hex snapshot of a memory region |
| `memory_diff` | Compare two hex snapshots and list byte differences |
| `undo_write` | Restore the bytes captured before the last write_memory call |
| `inject_dll` | Load a DLL into a target process (CreateRemoteThread + LoadLibraryW) |

### Mods & distribution

| Tool | Description |
|---|---|
| `create_mod_project` | Save a .mplusproj.json mod project |
| `list_mod_projects` | List saved .mplusproj.json mod projects |
| `apply_mod_project` | Apply a saved mod project to its target with fingerprint gating |
| `rollback_mod_project` | Roll back a saved mod project's target from backup |
| `package_mod` | Package a mod project (+ optional patched target) into a zip |
| `build_distribution` | Create a distributable release zip (patched target, original, checksums, restore script, manifest) |

### Presets & gate analysis

| Tool | Description |
|---|---|
| `list_presets` | List reversible, fingerprint-gated modding presets |
| `apply_preset` | Apply a reversible preset (no-bloat, no-ads, no-telemetry, strip-trial, pro-unlocked, made-free, license-unlocked, faster, strip-version) |
| `inspect_purchase_gates` | Scan a PE file for purchase/license/trial/unlock gate evidence (strings, APIs, imports, registry keys) |
| `apply_advanced_unlock` | Massive #6 upgrade: instruction-accurate call-site patching + bloat stripping, reversible, fingerprint-gated. Modes: no-bloat, no-ads, no-telemetry, strip-trial, pro-unlocked, made-free, license-unlocked, faster, strip, strip-version |
| `list_call_sites` | Locate call/jmp sites referencing a named API |
| `invert_branch` | Invert a conditional branch at an offset |
| `nop_call` | Replace a call instruction with length-preserving NOPs |
| `force_return` | Replace instruction at offset with mov eax,value; ret stub |
| `remove_debug_info` | Strip debug directory + PDB reference + checksum |

### .NET

| Tool | Description |
|---|---|
| `is_managed` | Check if a PE file is a managed .NET assembly |
| `clr_header` | Parse the .NET CLR header |
| `metadata_info` | Parse .NET CLI metadata root and streams |
| `patch_dotnet_string` | Replace a same-length string in a managed assembly |
| `list_dotnet_tables` | List populated ECMA-335 CLI metadata tables with row counts |

### MCP harness

| Tool | Description |
|---|---|
| `mcp_connection_info` | Return MCP endpoint + status for harness registration |
| `emit_opencode_config` | Return an OpenCode MCP registration snippet |
| `emit_claude_config` | Return a Claude Desktop MCP registration snippet |
| `write_opencode_config` | Write an OpenCode config file registering this MCP server |
| `write_claude_config` | Write a Claude Desktop config file registering this MCP server |
