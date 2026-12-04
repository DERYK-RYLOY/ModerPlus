# Embedded MCP server

ModerPlus embeds a **Model Context Protocol** server (`mcp.go`) exposing the modding engine to AI harnesses.

## Control

- `StartMCP(port)` / `StopMCP()` / `MCPStatus()`; default port **7788**; `0` = keep current.
- HTTP endpoints: **`/mcp`** and **`/`**; `Unicode` JSON-RPC; bound to localhost.
- `GetActivity()` agent activity feed.

## Protocol

`tools/list`, `tools/call` (JSON-RPC 2.0). `app_info`, `mcp_connection_info`, `list_presets`, …
Smoke test: `scripts/test_peakclip.ps1` (read-only + mutations on a **copy**; `-Target` required; no personal defaults).

## Tools (from `mcp.go`)

PE inspection: `load_target`, `app_info`, `binary_info`, `list_sections`, `get_section_data`, `strings_in_section`,
`rva_to_offset`, `data_directories`, `find_pattern`, `find_string`, `find_pattern_in_section`, `find_string_in_section`,
`find_code_caves`, `version_info`, `get_manifest`, `list_string_table`, `set_manifest`, `set_version_string`,
`is_managed`, `clr_header`, `metadata_info`, `list_dotnet_tables`, `list_call_sites`.

Patching: `apply_patch`, `apply_patch_rva`, `apply_patch_batch`, `preview_patch`, `rollback`, `undo_last`,
`patch_history`, `save_patch_project`, `list_patch_projects`, `replace_icon`, `set_string_table_entry`,
`apply_advanced_unlock`, `apply_preset`.

Disasm/asm: `disassemble`, `assemble`, `assemble_patch`.

Resources: `list_resources`, `read_resource`, `replace_resource`, `add_resource`, `delete_resource`, `export_resource`,
`import_resource`.

Memory/process: `list_processes`, `list_modules`, `list_memory_regions`, `read_memory`, `write_memory`, `scan_memory`,
`protect_memory`, `alloc_memory`, `free_memory`, `current_pid`, `resolve_module_offset`, `read_pointer_chain`,
`memory_snapshot`, `memory_diff`, `undo_write`, `inject_dll`.

Mods/presets/security: `create_mod_project`, `list_mod_projects`, `list_presets`, `apply_preset`, `apply_advanced_unlock`,
`inspect_purchase_gates`, `list_presets`, `mcp_connection_info`, `app_info`.

Authoritative list + schemas: `mcp.go` (`s.tools()`).

## Safety

Read `SECURITY.md`. Only target binaries you're authorized to modify; MCP binds localhost; stop it when not in use;
preview + rollback + undo + backups.
