package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// MCPTool describes a tool exposed to AI harnesses over MCP
type MCPTool struct {
	Name        string                 `json:"name"`
	Description string                 `json:"description"`
	InputSchema map[string]interface{} `json:"inputSchema"`
}

// Activity is one entry in the agent activity feed
type Activity struct {
	Time   string `json:"time"`
	Source string `json:"source"`
	Tool   string `json:"tool"`
	Detail string `json:"detail"`
	OK     bool   `json:"ok"`
}

// MCPStatusInfo is the status of the MCP server
type MCPStatusInfo struct {
	Running  bool   `json:"running"`
	Port     int    `json:"port"`
	Endpoint string `json:"endpoint"`
	Version  string `json:"version"`
	Calls    int    `json:"calls"`
}

// MCPServer is a small Model Context Protocol server that exposes the
// modding engine to AI harnesses (OpenCode, Claude, etc.) over HTTP.
type MCPServer struct {
	mu       sync.Mutex
	server   *http.Server
	listener net.Listener
	running  bool
	port     int
	calls    int
	activity []Activity
	app      *App
}

// NewMCPServer creates the MCP server bound to the given App
func NewMCPServer(app *App) *MCPServer {
	return &MCPServer{
		port:     7788,
		activity: make([]Activity, 0, 200),
		app:      app,
	}
}

// StartMCP starts the MCP HTTP server on the given port (0 = use current)
func (a *App) StartMCP(port int) *MCPStatusInfo {
	return a.mcp.Start(port)
}

// StopMCP stops the MCP HTTP server
func (a *App) StopMCP() *MCPStatusInfo {
	return a.mcp.Stop()
}

// MCPStatus returns the current MCP server status
func (a *App) MCPStatus() *MCPStatusInfo {
	return a.mcp.Status()
}

// GetActivity returns the agent activity feed
func (a *App) GetActivity() []Activity {
	return a.mcp.Activity()
}

// Start starts the MCP server
func (s *MCPServer) Start(port int) *MCPStatusInfo {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.running {
		return s.statusLocked()
	}
	if port > 0 {
		s.port = port
	}

	listener, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", s.port))
	if err != nil {
		s.addActivityLocked("system", "mcp/start", fmt.Sprintf("failed to listen on port %d: %v", s.port, err), false)
		return s.statusLocked()
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/mcp", s.handleMCP)
	mux.HandleFunc("/", s.handleMCP)

	s.listener = listener
	s.server = &http.Server{Handler: mux, ReadHeaderTimeout: 5 * time.Second}
	s.running = true
	s.addActivityLocked("system", "mcp/start", fmt.Sprintf("MCP server listening on 127.0.0.1:%d", s.port), true)

	go func() {
		_ = s.server.Serve(listener)
	}()

	return s.statusLocked()
}

// Stop stops the MCP server
func (s *MCPServer) Stop() *MCPStatusInfo {
	s.mu.Lock()
	defer s.mu.Unlock()

	if !s.running {
		return s.statusLocked()
	}

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	_ = s.server.Shutdown(ctx)
	s.running = false
	s.listener = nil
	s.server = nil
	s.addActivityLocked("system", "mcp/stop", "MCP server stopped", true)
	return s.statusLocked()
}

// Status returns a copy of the current status
func (s *MCPServer) Status() *MCPStatusInfo {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.statusLocked()
}

func (s *MCPServer) statusLocked() *MCPStatusInfo {
	return &MCPStatusInfo{
		Running:  s.running,
		Port:     s.port,
		Endpoint: fmt.Sprintf("http://127.0.0.1:%d/mcp", s.port),
		Version:  AppVersion,
		Calls:    s.calls,
	}
}

// Activity returns a copy of the activity feed
func (s *MCPServer) Activity() []Activity {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]Activity, len(s.activity))
	copy(out, s.activity)
	return out
}

// Log records an activity entry (used by UI-driven engine operations too)
func (s *MCPServer) Log(source, tool, detail string, ok bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.addActivityLocked(source, tool, detail, ok)
}

func (s *MCPServer) addActivityLocked(source, tool, detail string, ok bool) {
	s.activity = append(s.activity, Activity{
		Time:   time.Now().Format("15:04:05"),
		Source: source,
		Tool:   tool,
		Detail: detail,
		OK:     ok,
	})
	if len(s.activity) > 200 {
		s.activity = s.activity[len(s.activity)-200:]
	}

	// Append to the persistent audit log
	dir := filepath.Dir(mustBackupDir())
	if err := os.MkdirAll(dir, 0o700); err == nil {
		line := fmt.Sprintf("%s\t%s\t%s\t%s\t%t\n", time.Now().UTC().Format(time.RFC3339), source, tool, detail, ok)
		if f, err := os.OpenFile(filepath.Join(dir, "audit.log"), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600); err == nil {
			_, _ = f.WriteString(line)
			_ = f.Close()
		}
	}
}

// handleMCP handles MCP JSON-RPC over HTTP (Streamable HTTP style, JSON responses)
func (s *MCPServer) handleMCP(w http.ResponseWriter, r *http.Request) {
	defer func() {
		if recovered := recover(); recovered != nil {
			writeRPCError(w, json.RawMessage("null"), -32603, fmt.Sprintf("internal error: %v", recovered))
		}
	}()

	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Access-Control-Allow-Origin", "*")
	w.Header().Set("Access-Control-Allow-Headers", "Content-Type, Mcp-Session-Id")
	w.Header().Set("Access-Control-Allow-Methods", "POST, GET, OPTIONS")

	if r.Method == http.MethodOptions {
		w.WriteHeader(http.StatusOK)
		return
	}
	if r.Method != http.MethodPost {
		http.Error(w, `{"error":"POST required"}`, http.StatusMethodNotAllowed)
		return
	}

	var req struct {
		JSONRPC string          `json:"jsonrpc"`
		ID      json.RawMessage `json:"id"`
		Method  string          `json:"method"`
		Params  json.RawMessage `json:"params"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeRPCError(w, json.RawMessage("null"), -32700, "Parse error")
		return
	}

	// Notifications (no id) get 202 Accepted
	if len(req.ID) == 0 || string(req.ID) == "null" {
		w.WriteHeader(http.StatusAccepted)
		return
	}

	var result interface{}
	var rpcErrCode int
	var rpcErrMsg string

	switch req.Method {
	case "initialize":
		result = map[string]interface{}{
			"protocolVersion": "2024-11-05",
			"capabilities": map[string]interface{}{
				"tools": map[string]interface{}{"listChanged": false},
			},
			"serverInfo": map[string]interface{}{
				"name":    "moder-plus",
				"version": AppVersion,
			},
		}
	case "tools/list":
		result = map[string]interface{}{"tools": s.tools()}
	case "tools/call":
		var params struct {
			Name      string                 `json:"name"`
			Arguments map[string]interface{} `json:"arguments"`
		}
		if err := json.Unmarshal(req.Params, &params); err != nil {
			rpcErrCode, rpcErrMsg = -32602, "Invalid params"
			break
		}
		content, ok := s.callTool(params.Name, params.Arguments)
		result = map[string]interface{}{
			"content": []map[string]interface{}{{"type": "text", "text": content}},
			"isError": !ok,
		}
		s.mu.Lock()
		s.calls++
		s.mu.Unlock()
	case "ping":
		result = map[string]interface{}{}
	default:
		rpcErrCode, rpcErrMsg = -32601, "Method not found: "+req.Method
	}

	if rpcErrCode != 0 {
		writeRPCError(w, req.ID, rpcErrCode, rpcErrMsg)
		return
	}

	_ = json.NewEncoder(w).Encode(map[string]interface{}{
		"jsonrpc": "2.0",
		"id":      req.ID,
		"result":  result,
	})
}

func writeRPCError(w http.ResponseWriter, id json.RawMessage, code int, message string) {
	_ = json.NewEncoder(w).Encode(map[string]interface{}{
		"jsonrpc": "2.0",
		"id":      id,
		"error":   map[string]interface{}{"code": code, "message": message},
	})
}

// tools returns the MCP tool definitions
func (s *MCPServer) tools() []MCPTool {
	return []MCPTool{
		{
			Name:        "load_target",
			Description: "Load a Windows PE file (.exe/.dll) and return its fingerprint and metadata",
			InputSchema: map[string]interface{}{
				"type": "object",
				"properties": map[string]interface{}{
					"path": map[string]interface{}{"type": "string", "description": "Absolute path to the EXE/DLL"},
				},
				"required": []string{"path"},
			},
		},
		{
			Name:        "apply_patch",
			Description: "Apply a byte patch to a file at a file offset (hex). Use with care; reversible with rollback.",
			InputSchema: map[string]interface{}{
				"type": "object",
				"properties": map[string]interface{}{
					"path":   map[string]interface{}{"type": "string", "description": "Absolute path to the file"},
					"offset": map[string]interface{}{"type": "string", "description": "Hex offset, e.g. 0x1000"},
					"bytes":  map[string]interface{}{"type": "string", "description": "Space-separated hex bytes, e.g. 90 90 90"},
				},
				"required": []string{"path", "offset", "bytes"},
			},
		},
		{
			Name:        "rollback",
			Description: "Restore the original file from the backup taken before patching",
			InputSchema: map[string]interface{}{
				"type": "object",
				"properties": map[string]interface{}{
					"path": map[string]interface{}{"type": "string", "description": "Absolute path to the file"},
				},
				"required": []string{"path"},
			},
		},
		{
			Name:        "get_section_data",
			Description: "Extract raw data from a named PE section (.text, .data, .rsrc) as hex",
			InputSchema: map[string]interface{}{
				"type": "object",
				"properties": map[string]interface{}{
					"path":    map[string]interface{}{"type": "string", "description": "Absolute path to the PE file"},
					"section": map[string]interface{}{"type": "string", "description": "Section name, e.g. .text"},
				},
				"required": []string{"path", "section"},
			},
		},
		{
			Name:        "strings_in_section",
			Description: "Find printable ASCII strings in a binary, with a minimum length",
			InputSchema: map[string]interface{}{
				"type": "object",
				"properties": map[string]interface{}{
					"path":      map[string]interface{}{"type": "string", "description": "Absolute path to the file"},
					"minLength": map[string]interface{}{"type": "integer", "description": "Minimum string length", "default": 4},
				},
				"required": []string{"path"},
			},
		},
		{
			Name:        "app_info",
			Description: "Get information about the Moder Plus app, MCP server, and version",
			InputSchema: map[string]interface{}{
				"type":       "object",
				"properties": map[string]interface{}{},
			},
		},
		{
			Name:        "list_sections",
			Description: "List PE sections with virtual addresses, raw offsets, and flags",
			InputSchema: map[string]interface{}{
				"type":       "object",
				"properties": map[string]interface{}{"path": map[string]interface{}{"type": "string"}},
				"required":   []string{"path"},
			},
		},
		{
			Name:        "rva_to_offset",
			Description: "Map a relative virtual address (RVA) to a file offset via the PE section table",
			InputSchema: map[string]interface{}{
				"type": "object",
				"properties": map[string]interface{}{
					"path": map[string]interface{}{"type": "string"},
					"rva":  map[string]interface{}{"type": "string", "description": "e.g. 0x1000"},
				},
				"required": []string{"path", "rva"},
			},
		},
		{
			Name:        "find_pattern",
			Description: "Find wildcard hex byte signatures (use ?? for wildcards) in a file",
			InputSchema: map[string]interface{}{
				"type": "object",
				"properties": map[string]interface{}{
					"path":    map[string]interface{}{"type": "string"},
					"pattern": map[string]interface{}{"type": "string", "description": "e.g. E8 ?? ?? ?? ?? 90"},
				},
				"required": []string{"path", "pattern"},
			},
		},
		{
			Name:        "find_string",
			Description: "Find a text string in a file as ASCII or UTF-16LE",
			InputSchema: map[string]interface{}{
				"type": "object",
				"properties": map[string]interface{}{
					"path":  map[string]interface{}{"type": "string"},
					"query": map[string]interface{}{"type": "string"},
				},
				"required": []string{"path", "query"},
			},
		},
		{
			Name:        "preview_patch",
			Description: "Preview bytes at an offset and a prospective patch without writing anything",
			InputSchema: map[string]interface{}{
				"type": "object",
				"properties": map[string]interface{}{
					"path":   map[string]interface{}{"type": "string"},
					"offset": map[string]interface{}{"type": "string"},
					"bytes":  map[string]interface{}{"type": "string"},
				},
				"required": []string{"path", "offset", "bytes"},
			},
		},
		{
			Name:        "apply_patch_batch",
			Description: "Atomically apply multiple validated patches with optional expected-byte gating and one rollback point",
			InputSchema: map[string]interface{}{
				"type": "object",
				"properties": map[string]interface{}{
					"path": map[string]interface{}{"type": "string"},
					"ops":  map[string]interface{}{"type": "string", "description": "JSON array of {offset,bytes,expect}"},
				},
				"required": []string{"path", "ops"},
			},
		},
		{
			Name:        "disassemble",
			Description: "Decode x86/x64 machine instructions at a file offset with mnemonics and lengths",
			InputSchema: map[string]interface{}{
				"type": "object",
				"properties": map[string]interface{}{
					"path":   map[string]interface{}{"type": "string"},
					"offset": map[string]interface{}{"type": "string"},
					"count":  map[string]interface{}{"type": "integer", "default": 16},
				},
				"required": []string{"path", "offset"},
			},
		},
		{
			Name:        "data_directories",
			Description: "List PE data directories (export, import, resource, TLS, relocations, etc.)",
			InputSchema: map[string]interface{}{
				"type":       "object",
				"properties": map[string]interface{}{"path": map[string]interface{}{"type": "string"}},
				"required":   []string{"path"},
			},
		},
		{
			Name:        "binary_info",
			Description: "Parse imported DLLs/functions and exported function names",
			InputSchema: map[string]interface{}{
				"type":       "object",
				"properties": map[string]interface{}{"path": map[string]interface{}{"type": "string"}},
				"required":   []string{"path"},
			},
		},
		{
			Name:        "find_code_caves",
			Description: "Find zero/NOP/INT3 padding runs inside executable sections for safe code insertion",
			InputSchema: map[string]interface{}{
				"type": "object",
				"properties": map[string]interface{}{
					"path":    map[string]interface{}{"type": "string"},
					"minSize": map[string]interface{}{"type": "integer", "default": 32},
				},
				"required": []string{"path"},
			},
		},
		{
			Name:        "apply_patch_rva",
			Description: "Patch by RVA (mapped through the section table) with optional original-byte gating",
			InputSchema: map[string]interface{}{
				"type": "object",
				"properties": map[string]interface{}{
					"path":   map[string]interface{}{"type": "string"},
					"rva":    map[string]interface{}{"type": "string"},
					"bytes":  map[string]interface{}{"type": "string"},
					"expect": map[string]interface{}{"type": "string"},
				},
				"required": []string{"path", "rva", "bytes"},
			},
		},
		{
			Name:        "patch_history",
			Description: "List stored pre-patch restore points for a file",
			InputSchema: map[string]interface{}{
				"type":       "object",
				"properties": map[string]interface{}{"path": map[string]interface{}{"type": "string"}},
				"required":   []string{"path"},
			},
		},
		{
			Name:        "undo_last",
			Description: "Undo the most recent patch step from history",
			InputSchema: map[string]interface{}{
				"type":       "object",
				"properties": map[string]interface{}{"path": map[string]interface{}{"type": "string"}},
				"required":   []string{"path"},
			},
		},
		{
			Name:        "save_patch_project",
			Description: "Save a reusable, fingerprint-gated patch project",
			InputSchema: map[string]interface{}{
				"type": "object",
				"properties": map[string]interface{}{
					"path": map[string]interface{}{"type": "string"},
					"name": map[string]interface{}{"type": "string"},
					"ops":  map[string]interface{}{"type": "string"},
				},
				"required": []string{"path", "name", "ops"},
			},
		},
		{
			Name:        "list_patch_projects",
			Description: "List saved patch projects",
			InputSchema: map[string]interface{}{"type": "object", "properties": map[string]interface{}{}},
		},
		{
			Name:        "find_pattern_in_section",
			Description: "Wildcard signature scan limited to one PE section",
			InputSchema: map[string]interface{}{
				"type": "object",
				"properties": map[string]interface{}{
					"path":    map[string]interface{}{"type": "string"},
					"pattern": map[string]interface{}{"type": "string"},
					"section": map[string]interface{}{"type": "string"},
				},
				"required": []string{"path", "pattern", "section"},
			},
		},
		{
			Name:        "find_string_in_section",
			Description: "ASCII/UTF-16 string scan limited to one PE section",
			InputSchema: map[string]interface{}{
				"type": "object",
				"properties": map[string]interface{}{
					"path":    map[string]interface{}{"type": "string"},
					"query":   map[string]interface{}{"type": "string"},
					"section": map[string]interface{}{"type": "string"},
				},
				"required": []string{"path", "query", "section"},
			},
		},
		{
			Name:        "assemble",
			Description: "Assemble x86/x64 instructions (nop, int3, ret, jmp/call/jcc, xor, mov) into bytes",
			InputSchema: map[string]interface{}{
				"type": "object",
				"properties": map[string]interface{}{
					"instruction":   map[string]interface{}{"type": "string"},
					"currentOffset": map[string]interface{}{"type": "string", "default": "0x0"},
				},
				"required": []string{"instruction"},
			},
		},
		{
			Name:        "assemble_patch",
			Description: "Assemble an instruction and apply it at a file offset with optional byte gating",
			InputSchema: map[string]interface{}{
				"type": "object",
				"properties": map[string]interface{}{
					"path":        map[string]interface{}{"type": "string"},
					"offset":      map[string]interface{}{"type": "string"},
					"instruction": map[string]interface{}{"type": "string"},
					"expect":      map[string]interface{}{"type": "string"},
				},
				"required": []string{"path", "offset", "instruction"},
			},
		},
		{
			Name:        "list_resources",
			Description: "Enumerate PE resources (.rsrc) with type, name, language, size, RVA, file offset, and SHA256",
			InputSchema: map[string]interface{}{"type": "object", "properties": map[string]interface{}{"path": map[string]interface{}{"type": "string"}}, "required": []string{"path"}},
		},
		{
			Name:        "read_resource",
			Description: "Read one resource's raw bytes as hex",
			InputSchema: map[string]interface{}{"type": "object", "properties": map[string]interface{}{
				"path": map[string]interface{}{"type": "string"}, "type": map[string]interface{}{"type": "string"},
				"name": map[string]interface{}{"type": "string"}, "lang": map[string]interface{}{"type": "integer", "default": 0},
			}, "required": []string{"path", "type"}},
		},
		{
			Name:        "replace_resource",
			Description: "Replace a resource's bytes (atomic rebuild + rollback)",
			InputSchema: map[string]interface{}{"type": "object", "properties": map[string]interface{}{
				"path": map[string]interface{}{"type": "string"}, "type": map[string]interface{}{"type": "string"},
				"name": map[string]interface{}{"type": "string"}, "lang": map[string]interface{}{"type": "integer", "default": 0},
				"data": map[string]interface{}{"type": "string", "description": "hex"},
			}, "required": []string{"path", "type", "data"}},
		},
		{
			Name:        "add_resource",
			Description: "Add or update a resource (atomic rebuild + rollback)",
			InputSchema: map[string]interface{}{"type": "object", "properties": map[string]interface{}{
				"path": map[string]interface{}{"type": "string"}, "type": map[string]interface{}{"type": "string"},
				"name": map[string]interface{}{"type": "string"}, "lang": map[string]interface{}{"type": "integer", "default": 0},
				"data": map[string]interface{}{"type": "string", "description": "hex"},
			}, "required": []string{"path", "type", "name", "data"}},
		},
		{
			Name:        "delete_resource",
			Description: "Remove a resource from the tree (atomic rebuild + rollback)",
			InputSchema: map[string]interface{}{"type": "object", "properties": map[string]interface{}{
				"path": map[string]interface{}{"type": "string"}, "type": map[string]interface{}{"type": "string"},
				"name": map[string]interface{}{"type": "string"}, "lang": map[string]interface{}{"type": "integer", "default": 0},
			}, "required": []string{"path", "type"}},
		},
		{
			Name:        "version_info",
			Description: "Parse the RT_VERSION resource: file/product version and version strings",
			InputSchema: map[string]interface{}{"type": "object", "properties": map[string]interface{}{"path": map[string]interface{}{"type": "string"}}, "required": []string{"path"}},
		},
		{
			Name:        "export_resource",
			Description: "Write one resource to a file on disk",
			InputSchema: map[string]interface{}{"type": "object", "properties": map[string]interface{}{
				"path": map[string]interface{}{"type": "string"}, "type": map[string]interface{}{"type": "string"},
				"name": map[string]interface{}{"type": "string"}, "lang": map[string]interface{}{"type": "integer", "default": 0},
				"output": map[string]interface{}{"type": "string"},
			}, "required": []string{"path", "type", "output"}},
		},
		{
			Name:        "import_resource",
			Description: "Read a file from disk and add/replace it as a resource",
			InputSchema: map[string]interface{}{"type": "object", "properties": map[string]interface{}{
				"path": map[string]interface{}{"type": "string"}, "type": map[string]interface{}{"type": "string"},
				"name": map[string]interface{}{"type": "string"}, "lang": map[string]interface{}{"type": "integer", "default": 0},
				"input": map[string]interface{}{"type": "string"},
			}, "required": []string{"path", "type", "name", "input"}},
		},
		{
			Name:        "list_string_table",
			Description: "List the 16 strings in one RT_STRING block",
			InputSchema: map[string]interface{}{"type": "object", "properties": map[string]interface{}{"path": map[string]interface{}{"type": "string"}, "block": map[string]interface{}{"type": "integer"}}, "required": []string{"path", "block"}},
		},
		{
			Name:        "set_string_table_entry",
			Description: "Replace one string in an RT_STRING table",
			InputSchema: map[string]interface{}{"type": "object", "properties": map[string]interface{}{"path": map[string]interface{}{"type": "string"}, "string_id": map[string]interface{}{"type": "integer"}, "text": map[string]interface{}{"type": "string"}}, "required": []string{"path", "string_id", "text"}},
		},
		{
			Name:        "get_manifest",
			Description: "Return the application manifest XML",
			InputSchema: map[string]interface{}{"type": "object", "properties": map[string]interface{}{"path": map[string]interface{}{"type": "string"}}, "required": []string{"path"}},
		},
		{
			Name:        "set_manifest",
			Description: "Replace the application manifest XML",
			InputSchema: map[string]interface{}{"type": "object", "properties": map[string]interface{}{"path": map[string]interface{}{"type": "string"}, "xml": map[string]interface{}{"type": "string"}}, "required": []string{"path", "xml"}},
		},
		{
			Name:        "set_version_string",
			Description: "Update a VS_VERSIONINFO string value (in place when it fits)",
			InputSchema: map[string]interface{}{"type": "object", "properties": map[string]interface{}{"path": map[string]interface{}{"type": "string"}, "key": map[string]interface{}{"type": "string"}, "value": map[string]interface{}{"type": "string"}}, "required": []string{"path", "key", "value"}},
		},
		{
			Name:        "replace_icon",
			Description: "Replace RT_ICON image data for a given icon id",
			InputSchema: map[string]interface{}{"type": "object", "properties": map[string]interface{}{"path": map[string]interface{}{"type": "string"}, "icon_id": map[string]interface{}{"type": "integer"}, "icon_file": map[string]interface{}{"type": "string"}}, "required": []string{"path", "icon_id", "icon_file"}},
		},
		{
			Name:        "list_processes",
			Description: "Enumerate running Windows processes",
			InputSchema: map[string]interface{}{"type": "object", "properties": map[string]interface{}{}},
		},
		{
			Name:        "list_modules",
			Description: "Enumerate a process's loaded modules",
			InputSchema: map[string]interface{}{"type": "object", "properties": map[string]interface{}{"pid": map[string]interface{}{"type": "integer"}}, "required": []string{"pid"}},
		},
		{
			Name:        "list_memory_regions",
			Description: "Enumerate committed memory regions of a process",
			InputSchema: map[string]interface{}{"type": "object", "properties": map[string]interface{}{"pid": map[string]interface{}{"type": "integer"}}, "required": []string{"pid"}},
		},
		{
			Name:        "read_memory",
			Description: "Read raw bytes from a live process at an address",
			InputSchema: map[string]interface{}{"type": "object", "properties": map[string]interface{}{"pid": map[string]interface{}{"type": "integer"}, "address": map[string]interface{}{"type": "string"}, "size": map[string]interface{}{"type": "integer", "default": 64}}, "required": []string{"pid", "address"}},
		},
		{
			Name:        "write_memory",
			Description: "Write raw bytes into a live process at an address",
			InputSchema: map[string]interface{}{"type": "object", "properties": map[string]interface{}{"pid": map[string]interface{}{"type": "integer"}, "address": map[string]interface{}{"type": "string"}, "data": map[string]interface{}{"type": "string", "description": "hex"}}, "required": []string{"pid", "address", "data"}},
		},
		{
			Name:        "scan_memory",
			Description: "Scan committed readable memory for a wildcard byte pattern",
			InputSchema: map[string]interface{}{"type": "object", "properties": map[string]interface{}{"pid": map[string]interface{}{"type": "integer"}, "pattern": map[string]interface{}{"type": "string"}, "maxResults": map[string]interface{}{"type": "integer", "default": 100}}, "required": []string{"pid", "pattern"}},
		},
		{
			Name:        "protect_memory",
			Description: "Change page protection at an address range",
			InputSchema: map[string]interface{}{"type": "object", "properties": map[string]interface{}{"pid": map[string]interface{}{"type": "integer"}, "address": map[string]interface{}{"type": "string"}, "size": map[string]interface{}{"type": "integer"}, "protect": map[string]interface{}{"type": "integer"}}, "required": []string{"pid", "address", "size", "protect"}},
		},
		{
			Name:        "alloc_memory",
			Description: "Reserve executable memory in a target process",
			InputSchema: map[string]interface{}{"type": "object", "properties": map[string]interface{}{"pid": map[string]interface{}{"type": "integer"}, "size": map[string]interface{}{"type": "integer"}}, "required": []string{"pid", "size"}},
		},
		{
			Name:        "free_memory",
			Description: "Release memory allocated in a target process",
			InputSchema: map[string]interface{}{"type": "object", "properties": map[string]interface{}{"pid": map[string]interface{}{"type": "integer"}, "address": map[string]interface{}{"type": "string"}}, "required": []string{"pid", "address"}},
		},
		{
			Name:        "current_pid",
			Description: "Return this process's PID",
			InputSchema: map[string]interface{}{"type": "object", "properties": map[string]interface{}{}},
		},
		{
			Name:        "resolve_module_offset",
			Description: "Convert module name + offset to a runtime address",
			InputSchema: map[string]interface{}{"type": "object", "properties": map[string]interface{}{"pid": map[string]interface{}{"type": "integer"}, "module": map[string]interface{}{"type": "string"}, "offset": map[string]interface{}{"type": "string"}}, "required": []string{"pid", "module", "offset"}},
		},
		{
			Name:        "read_pointer_chain",
			Description: "Follow a pointer chain with offsets",
			InputSchema: map[string]interface{}{"type": "object", "properties": map[string]interface{}{"pid": map[string]interface{}{"type": "integer"}, "address": map[string]interface{}{"type": "string"}, "offsets": map[string]interface{}{"type": "array", "items": map[string]interface{}{"type": "integer"}}, "finalSize": map[string]interface{}{"type": "integer", "default": 8}}, "required": []string{"pid", "address"}},
		},
		{
			Name:        "memory_snapshot",
			Description: "Return a raw hex snapshot of a memory region",
			InputSchema: map[string]interface{}{"type": "object", "properties": map[string]interface{}{"pid": map[string]interface{}{"type": "integer"}, "address": map[string]interface{}{"type": "string"}, "size": map[string]interface{}{"type": "integer"}}, "required": []string{"pid", "address", "size"}},
		},
		{
			Name:        "memory_diff",
			Description: "Compare two hex snapshots and list byte differences",
			InputSchema: map[string]interface{}{"type": "object", "properties": map[string]interface{}{"before": map[string]interface{}{"type": "string"}, "after": map[string]interface{}{"type": "string"}}, "required": []string{"before", "after"}},
		},
		{
			Name:        "undo_write",
			Description: "Restore the bytes captured before the last write_memory call",
			InputSchema: map[string]interface{}{"type": "object", "properties": map[string]interface{}{}},
		},
		{
			Name:        "inject_dll",
			Description: "Load a DLL into a target process (CreateRemoteThread + LoadLibraryW)",
			InputSchema: map[string]interface{}{"type": "object", "properties": map[string]interface{}{"pid": map[string]interface{}{"type": "integer"}, "dll_path": map[string]interface{}{"type": "string"}}, "required": []string{"pid", "dll_path"}},
		},
		{
			Name:        "inspect_purchase_gates",
			Description: "Scan a PE file for purchase/license/trial/unlock gate evidence (strings, APIs, imports, registry keys)",
			InputSchema: map[string]interface{}{"type": "object", "properties": map[string]interface{}{"path": map[string]interface{}{"type": "string"}}, "required": []string{"path"}},
		},
		{
			Name:        "create_mod_project",
			Description: "Save a .mplusproj.json mod project",
			InputSchema: map[string]interface{}{"type": "object", "properties": map[string]interface{}{
				"path": map[string]interface{}{"type": "string"}, "name": map[string]interface{}{"type": "string"},
				"version": map[string]interface{}{"type": "string", "default": "1.0.0"}, "author": map[string]interface{}{"type": "string"},
				"notes": map[string]interface{}{"type": "string"}, "ops": map[string]interface{}{"type": "string"},
			}, "required": []string{"path", "name", "ops"}},
		},
		{
			Name:        "list_mod_projects",
			Description: "List saved .mplusproj.json mod projects",
			InputSchema: map[string]interface{}{"type": "object", "properties": map[string]interface{}{}},
		},
		{
			Name:        "apply_mod_project",
			Description: "Apply a saved mod project to its target with fingerprint gating",
			InputSchema: map[string]interface{}{"type": "object", "properties": map[string]interface{}{"project": map[string]interface{}{"type": "string"}}, "required": []string{"project"}},
		},
		{
			Name:        "rollback_mod_project",
			Description: "Roll back a saved mod project's target from backup",
			InputSchema: map[string]interface{}{"type": "object", "properties": map[string]interface{}{"project": map[string]interface{}{"type": "string"}}, "required": []string{"project"}},
		},
		{
			Name:        "package_mod",
			Description: "Package a mod project (+ optional patched target) into a zip",
			InputSchema: map[string]interface{}{"type": "object", "properties": map[string]interface{}{"project": map[string]interface{}{"type": "string"}, "output": map[string]interface{}{"type": "string"}, "includeTarget": map[string]interface{}{"type": "boolean", "default": false}}, "required": []string{"project", "output"}},
		},
		{
			Name:        "is_managed",
			Description: "Check if a PE file is a managed .NET assembly",
			InputSchema: map[string]interface{}{"type": "object", "properties": map[string]interface{}{"path": map[string]interface{}{"type": "string"}}, "required": []string{"path"}},
		},
		{
			Name:        "clr_header",
			Description: "Parse the .NET CLR header",
			InputSchema: map[string]interface{}{"type": "object", "properties": map[string]interface{}{"path": map[string]interface{}{"type": "string"}}, "required": []string{"path"}},
		},
		{
			Name:        "metadata_info",
			Description: "Parse .NET CLI metadata root and streams",
			InputSchema: map[string]interface{}{"type": "object", "properties": map[string]interface{}{"path": map[string]interface{}{"type": "string"}}, "required": []string{"path"}},
		},
		{
			Name:        "patch_dotnet_string",
			Description: "Replace a same-length string in a managed assembly",
			InputSchema: map[string]interface{}{"type": "object", "properties": map[string]interface{}{"path": map[string]interface{}{"type": "string"}, "old": map[string]interface{}{"type": "string"}, "new": map[string]interface{}{"type": "string"}}, "required": []string{"path", "old", "new"}},
		},
		{
			Name:        "list_dotnet_tables",
			Description: "List populated ECMA-335 CLI metadata tables with row counts",
			InputSchema: map[string]interface{}{"type": "object", "properties": map[string]interface{}{"path": map[string]interface{}{"type": "string"}}, "required": []string{"path"}},
		},
		{
			Name:        "build_distribution",
			Description: "Create a distributable release zip (patched target, original, checksums, restore script, manifest)",
			InputSchema: map[string]interface{}{"type": "object", "properties": map[string]interface{}{"project": map[string]interface{}{"type": "string"}, "output": map[string]interface{}{"type": "string"}, "applyProject": map[string]interface{}{"type": "boolean", "default": true}, "includeOriginal": map[string]interface{}{"type": "boolean", "default": true}}, "required": []string{"project", "output"}},
		},
		{
			Name:        "mcp_connection_info",
			Description: "Return MCP endpoint + status for harness registration",
			InputSchema: map[string]interface{}{"type": "object", "properties": map[string]interface{}{}},
		},
		{
			Name:        "emit_opencode_config",
			Description: "Return an OpenCode MCP registration snippet",
			InputSchema: map[string]interface{}{"type": "object", "properties": map[string]interface{}{}},
		},
		{
			Name:        "emit_claude_config",
			Description: "Return a Claude Desktop MCP registration snippet",
			InputSchema: map[string]interface{}{"type": "object", "properties": map[string]interface{}{}},
		},
		{
			Name:        "write_opencode_config",
			Description: "Write an OpenCode config file registering this MCP server",
			InputSchema: map[string]interface{}{"type": "object", "properties": map[string]interface{}{"output": map[string]interface{}{"type": "string"}}, "required": []string{"output"}},
		},
		{
			Name:        "write_claude_config",
			Description: "Write a Claude Desktop config file registering this MCP server",
			InputSchema: map[string]interface{}{"type": "object", "properties": map[string]interface{}{"output": map[string]interface{}{"type": "string"}}, "required": []string{"output"}},
		},
		{
			Name:        "list_presets",
			Description: "List reversible, fingerprint-gated modding presets",
			InputSchema: map[string]interface{}{"type": "object", "properties": map[string]interface{}{}},
		},
		{
			Name:        "apply_preset",
			Description: "Apply a reversible preset (no-bloat, no-ads, no-telemetry, strip-trial, pro-unlocked, made-free, license-unlocked, faster, strip-version)",
			InputSchema: map[string]interface{}{"type": "object", "properties": map[string]interface{}{"path": map[string]interface{}{"type": "string"}, "preset": map[string]interface{}{"type": "string"}, "apply": map[string]interface{}{"type": "boolean", "default": false}}, "required": []string{"path", "preset"}},
		},
		{
			Name:        "apply_advanced_unlock",
			Description: "Massive #6 upgrade: instruction-accurate call-site patching + bloat stripping, reversible, fingerprint-gated. Modes: no-bloat, no-ads, no-telemetry, strip-trial, pro-unlocked, made-free, license-unlocked, faster, strip, strip-version",
			InputSchema: map[string]interface{}{"type": "object", "properties": map[string]interface{}{"path": map[string]interface{}{"type": "string"}, "mode": map[string]interface{}{"type": "string", "default": "no-bloat"}, "apply": map[string]interface{}{"type": "boolean", "default": false}}, "required": []string{"path"}},
		},
		{
			Name:        "list_call_sites",
			Description: "Locate call/jmp sites referencing a named API",
			InputSchema: map[string]interface{}{"type": "object", "properties": map[string]interface{}{"path": map[string]interface{}{"type": "string"}, "api": map[string]interface{}{"type": "string"}}, "required": []string{"path", "api"}},
		},
		{
			Name:        "invert_branch",
			Description: "Invert a conditional branch at an offset",
			InputSchema: map[string]interface{}{"type": "object", "properties": map[string]interface{}{"path": map[string]interface{}{"type": "string"}, "offset": map[string]interface{}{"type": "string"}}, "required": []string{"path", "offset"}},
		},
		{
			Name:        "nop_call",
			Description: "Replace a call instruction with length-preserving NOPs",
			InputSchema: map[string]interface{}{"type": "object", "properties": map[string]interface{}{"path": map[string]interface{}{"type": "string"}, "offset": map[string]interface{}{"type": "string"}}, "required": []string{"path", "offset"}},
		},
		{
			Name:        "force_return",
			Description: "Replace instruction at offset with mov eax,value; ret stub",
			InputSchema: map[string]interface{}{"type": "object", "properties": map[string]interface{}{"path": map[string]interface{}{"type": "string"}, "offset": map[string]interface{}{"type": "string"}, "value": map[string]interface{}{"type": "integer", "default": 1}}, "required": []string{"path", "offset"}},
		},
		{
			Name:        "remove_debug_info",
			Description: "Strip debug directory + PDB reference + checksum",
			InputSchema: map[string]interface{}{"type": "object", "properties": map[string]interface{}{"path": map[string]interface{}{"type": "string"}}, "required": []string{"path"}},
		},
	}
}

func argString(args map[string]interface{}, key string) string {
	if v, ok := args[key].(string); ok {
		return v
	}
	return ""
}

func argInt(args map[string]interface{}, key string, def int) int {
	if v, ok := args[key].(float64); ok {
		return int(v)
	}
	return def
}

func argBool(args map[string]interface{}, key string, def bool) bool {
	if v, ok := args[key].(bool); ok {
		return v
	}
	return def
}

// callTool dispatches a tool call to the App engine and returns JSON text.
// The returned bool is true only when the underlying operation succeeded.
func (s *MCPServer) callTool(name string, args map[string]interface{}) (string, bool) {
	detail := ""
	ok := true
	var out interface{}

	switch name {
	case "load_target":
		path := argString(args, "path")
		result := s.app.LoadTarget(path)
		ok = result != nil && result.Loaded
		out = result
		detail = path
	case "apply_patch":
		path := argString(args, "path")
		offset := argString(args, "offset")
		bytes := argString(args, "bytes")
		result := s.app.ApplyPatch(path, offset, bytes)
		ok = result != nil && result.Success
		out = result
		detail = fmt.Sprintf("%s @ %s", path, offset)
	case "rollback":
		path := argString(args, "path")
		result := s.app.Rollback(path)
		ok = result != nil && result.Error == ""
		out = result
		detail = path
	case "get_section_data":
		path := argString(args, "path")
		section := argString(args, "section")
		data := s.app.GetSectionData(path, section)
		ok = data != nil && data.Success
		if data != nil && len(data.DataHex) > 512 {
			copyData := *data
			copyData.DataHex = copyData.DataHex[:512] + "...(truncated)"
			out = &copyData
		} else {
			out = data
		}
		detail = fmt.Sprintf("%s %s", path, section)
	case "strings_in_section":
		path := argString(args, "path")
		minLen := argInt(args, "minLength", 4)
		result := s.app.StringsInSection(path, minLen)
		ok = result != nil && result.Success
		if result != nil && len(result.Strings) > 100 {
			copyResult := *result
			copyResult.Strings = copyResult.Strings[:100]
			out = &copyResult
		} else {
			out = result
		}
		detail = fmt.Sprintf("%s min=%d", path, minLen)
	case "app_info":
		out = s.app.AppInfo()
		detail = "app info"
	case "list_sections":
		path := argString(args, "path")
		out = s.app.ListSections(path)
		ok = out.(*SectionList).Success
		detail = path
	case "rva_to_offset":
		path := argString(args, "path")
		rva := argString(args, "rva")
		out = s.app.RVAFileOffset(path, rva)
		ok = out.(*RvaResult).Success
		detail = fmt.Sprintf("%s %s", path, rva)
	case "find_pattern":
		path := argString(args, "path")
		pattern := argString(args, "pattern")
		result := s.app.FindPattern(path, pattern)
		ok = result.Success
		if result != nil && len(result.Matches) > 100 {
			copyResult := *result
			copyResult.Matches = copyResult.Matches[:100]
			copyResult.Count = len(result.Matches)
			out = &copyResult
		} else {
			out = result
		}
		detail = fmt.Sprintf("%s %s", path, pattern)
	case "find_string":
		path := argString(args, "path")
		query := argString(args, "query")
		result := s.app.FindString(path, query)
		ok = result.Success
		if result != nil && len(result.Matches) > 100 {
			copyResult := *result
			copyResult.Matches = copyResult.Matches[:100]
			copyResult.Count = len(result.Matches)
			out = &copyResult
		} else {
			out = result
		}
		detail = fmt.Sprintf("%s %q", path, query)
	case "preview_patch":
		path := argString(args, "path")
		offset := argString(args, "offset")
		bytes := argString(args, "bytes")
		out = s.app.PreviewPatch(path, offset, bytes)
		ok = out.(*PreviewResult).Success
		detail = fmt.Sprintf("%s @ %s", path, offset)
	case "apply_patch_batch":
		path := argString(args, "path")
		ops := argString(args, "ops")
		out = s.app.ApplyPatchBatch(path, ops)
		ok = out.(*PatchResult).Success
		detail = fmt.Sprintf("%s (%d bytes of ops)", path, len(ops))
	case "disassemble":
		path := argString(args, "path")
		offset := argString(args, "offset")
		count := argInt(args, "count", 16)
		out = s.app.Disassemble(path, offset, count)
		ok = out.(*DisassemblyResult).Success
		detail = fmt.Sprintf("%s @ %s", path, offset)
	case "data_directories":
		path := argString(args, "path")
		out = s.app.DataDirectories(path)
		ok = out.(*DirectoryResult).Success
		detail = path
	case "binary_info":
		path := argString(args, "path")
		out = s.app.BinaryInfo(path)
		ok = out.(*BinaryInfo).Success
		detail = path
	case "find_code_caves":
		path := argString(args, "path")
		minSize := argInt(args, "minSize", 32)
		out = s.app.FindCodeCaves(path, minSize)
		ok = out.(*CodeCaveResult).Success
		detail = fmt.Sprintf("%s min=%d", path, minSize)
	case "apply_patch_rva":
		path := argString(args, "path")
		rva := argString(args, "rva")
		out = s.app.ApplyPatchRVA(path, rva, argString(args, "bytes"), argString(args, "expect"))
		ok = out.(*PatchResult).Success
		detail = fmt.Sprintf("%s @ RVA %s", path, rva)
	case "patch_history":
		path := argString(args, "path")
		out = s.app.PatchHistory(path)
		ok = out.(*HistoryResult).Success
		detail = path
	case "undo_last":
		path := argString(args, "path")
		out = s.app.UndoLast(path)
		ok = out.(*RollbackResult).Error == ""
		detail = path
	case "save_patch_project":
		path := argString(args, "path")
		name := argString(args, "name")
		out = s.app.SavePatchProject(path, name, argString(args, "ops"))
		ok = out.(*ProjectResult).Success
		detail = name
	case "list_patch_projects":
		out = s.app.ListPatchProjects()
		detail = "list projects"
	case "find_pattern_in_section":
		path := argString(args, "path")
		pattern := argString(args, "pattern")
		section := argString(args, "section")
		out = s.app.FindPatternInSection(path, pattern, section)
		ok = out.(*PatternResult).Success
		detail = fmt.Sprintf("%s %s in %s", path, pattern, section)
	case "find_string_in_section":
		path := argString(args, "path")
		query := argString(args, "query")
		section := argString(args, "section")
		out = s.app.FindStringInSection(path, query, section)
		ok = out.(*StringResultEx).Success
		detail = fmt.Sprintf("%s %q in %s", path, query, section)
	case "assemble":
		instruction := argString(args, "instruction")
		current := argString(args, "currentOffset")
		out = s.app.Assemble(instruction, current)
		ok = out.(*AssembleResult).Success
		detail = instruction
	case "assemble_patch":
		path := argString(args, "path")
		offset := argString(args, "offset")
		instruction := argString(args, "instruction")
		out = s.app.AssemblePatch(path, offset, instruction, argString(args, "expect"))
		ok = out.(*PatchResult).Success
		detail = fmt.Sprintf("%s @ %s: %s", path, offset, instruction)
	case "list_resources":
		path := argString(args, "path")
		out = s.app.ListResources(path)
		ok = out.(*ResourceList).Success
		detail = path
	case "read_resource":
		path := argString(args, "path")
		out = s.app.ReadResource(path, argString(args, "type"), argString(args, "name"), uint32(argInt(args, "lang", 0)))
		ok = out.(*ResourceData).Success
		detail = fmt.Sprintf("%s %s", path, argString(args, "type"))
	case "replace_resource":
		path := argString(args, "path")
		out = s.app.ReplaceResource(path, argString(args, "type"), argString(args, "name"), uint32(argInt(args, "lang", 0)), argString(args, "data"))
		ok = out.(*ResourceChangeResult).Success
		detail = fmt.Sprintf("%s %s", path, argString(args, "type"))
	case "add_resource":
		path := argString(args, "path")
		out = s.app.AddResource(path, argString(args, "type"), argString(args, "name"), uint32(argInt(args, "lang", 0)), argString(args, "data"))
		ok = out.(*ResourceChangeResult).Success
		detail = fmt.Sprintf("%s %s", path, argString(args, "name"))
	case "delete_resource":
		path := argString(args, "path")
		out = s.app.DeleteResource(path, argString(args, "type"), argString(args, "name"), uint32(argInt(args, "lang", 0)))
		ok = out.(*ResourceChangeResult).Success
		detail = fmt.Sprintf("%s %s", path, argString(args, "type"))
	case "version_info":
		path := argString(args, "path")
		out = s.app.VersionInfo(path)
		ok = out.(*VersionResult).Success
		detail = path
	case "export_resource":
		path := argString(args, "path")
		out = s.app.ExportResource(path, argString(args, "type"), argString(args, "name"), uint32(argInt(args, "lang", 0)), argString(args, "output"))
		ok = out.(*ResourceChangeResult).Success
		detail = fmt.Sprintf("%s %s", path, argString(args, "output"))
	case "import_resource":
		path := argString(args, "path")
		out = s.app.ImportResource(path, argString(args, "type"), argString(args, "name"), uint32(argInt(args, "lang", 0)), argString(args, "input"))
		ok = out.(*ResourceChangeResult).Success
		detail = fmt.Sprintf("%s %s", path, argString(args, "input"))
	case "list_string_table":
		path := argString(args, "path")
		out = s.app.ListStringTable(path, uint32(argInt(args, "block", 0)))
		ok = out.(*StringTableResult).Success
		detail = fmt.Sprintf("%s block=%d", path, argInt(args, "block", 0))
	case "set_string_table_entry":
		path := argString(args, "path")
		out = s.app.SetStringTableEntry(path, uint32(argInt(args, "string_id", 0)), argString(args, "text"))
		ok = out.(*ResourceChangeResult).Success
		detail = fmt.Sprintf("%s id=%d", path, argInt(args, "string_id", 0))
	case "get_manifest":
		path := argString(args, "path")
		out = s.app.GetManifest(path)
		ok = out.(*ResourceData).Success
		detail = path
	case "set_manifest":
		path := argString(args, "path")
		out = s.app.SetManifest(path, argString(args, "xml"))
		ok = out.(*ResourceChangeResult).Success
		detail = path
	case "set_version_string":
		path := argString(args, "path")
		out = s.app.SetVersionString(path, argString(args, "key"), argString(args, "value"))
		ok = out.(*ResourceChangeResult).Success
		detail = fmt.Sprintf("%s %s", path, argString(args, "key"))
	case "replace_icon":
		path := argString(args, "path")
		out = s.app.ReplaceIcon(path, uint32(argInt(args, "icon_id", 0)), argString(args, "icon_file"))
		ok = out.(*ResourceChangeResult).Success
		detail = fmt.Sprintf("%s id=%d", path, argInt(args, "icon_id", 0))
	case "list_processes":
		out = s.app.ListProcesses()
		ok = out.(*ProcessList).Success
	case "list_modules":
		out = s.app.ListModules(uint32(argInt(args, "pid", 0)))
		ok = out.(*ModuleList).Success
	case "list_memory_regions":
		out = s.app.ListMemoryRegions(uint32(argInt(args, "pid", 0)))
		ok = out.(*RegionList).Success
	case "read_memory":
		out = s.app.ReadMemory(uint32(argInt(args, "pid", 0)), argString(args, "address"), uint32(argInt(args, "size", 64)))
		ok = out.(*MemoryData).Success
	case "write_memory":
		out = s.app.WriteMemory(uint32(argInt(args, "pid", 0)), argString(args, "address"), argString(args, "data"))
		ok = out.(*MemoryWriteResult).Success
	case "scan_memory":
		out = s.app.ScanMemory(uint32(argInt(args, "pid", 0)), argString(args, "pattern"), argInt(args, "maxResults", 100))
		ok = out.(*MemoryScanResult).Success
	case "protect_memory":
		out = s.app.ProtectMemory(uint32(argInt(args, "pid", 0)), argString(args, "address"), uint32(argInt(args, "size", 0)), uint32(argInt(args, "protect", 4)))
		ok = out.(*MemoryWriteResult).Success
	case "alloc_memory":
		out = s.app.AllocMemory(uint32(argInt(args, "pid", 0)), uint32(argInt(args, "size", 0)))
		ok = out.(*MemoryData).Success
	case "free_memory":
		out = s.app.FreeMemory(uint32(argInt(args, "pid", 0)), argString(args, "address"))
		ok = out.(*MemoryWriteResult).Success
	case "current_pid":
		out = s.app.CurrentPID()
		detail = fmt.Sprintf("pid=%d", out.(uint32))
	case "resolve_module_offset":
		out = s.app.ResolveModuleOffset(uint32(argInt(args, "pid", 0)), argString(args, "module"), argString(args, "offset"))
		ok = out.(*MemoryData).Success
	case "read_pointer_chain":
		offsets := []int64{}
		if rawOffsets, isList := args["offsets"].([]interface{}); isList {
			for _, value := range rawOffsets {
				if number, isNumber := value.(float64); isNumber {
					offsets = append(offsets, int64(number))
				}
			}
		}
		out = s.app.ReadPointerChain(uint32(argInt(args, "pid", 0)), argString(args, "address"), offsets, uint32(argInt(args, "finalSize", 8)))
		ok = out.(*PointerChainResult).Success
	case "memory_snapshot":
		out = s.app.SnapshotMemory(uint32(argInt(args, "pid", 0)), argString(args, "address"), uint32(argInt(args, "size", 0)))
		ok = out.(*MemoryData).Success
	case "memory_diff":
		out = s.app.MemoryDiff(argString(args, "before"), argString(args, "after"))
		ok = true
	case "undo_write":
		out = s.app.UndoWrite()
		ok = out.(*MemoryWriteResult).Success
	case "inject_dll":
		out = s.app.InjectDLL(uint32(argInt(args, "pid", 0)), argString(args, "dll_path"))
		ok = out.(*InjectionResult).Success
	case "inspect_purchase_gates":
		path := argString(args, "path")
		out = s.app.InspectPurchaseGates(path)
		ok = out.(*PurchaseReport).Success
		detail = path
	case "create_mod_project":
		path := argString(args, "path")
		name := argString(args, "name")
		out = s.app.CreateModProject(path, name, argString(args, "version"), argString(args, "author"), argString(args, "notes"), argString(args, "ops"))
		ok = out.(*ModProjectResult).Success
		detail = name
	case "list_mod_projects":
		out = s.app.ListModProjects()
		detail = "list mod projects"
	case "apply_mod_project":
		project := argString(args, "project")
		out = s.app.ApplyModProject(project)
		ok = out.(*ModProjectResult).Success
		detail = project
	case "rollback_mod_project":
		project := argString(args, "project")
		out = s.app.RollbackModProject(project)
		ok = out.(*ModProjectResult).Success
		detail = project
	case "package_mod":
		project := argString(args, "project")
		out = s.app.PackageMod(project, argString(args, "output"), argBool(args, "includeTarget", false))
		ok = out.(*ModProjectResult).Success
		detail = project
	case "is_managed":
		path := argString(args, "path")
		out = s.app.IsManaged(path)
		ok = true
		detail = path
	case "clr_header":
		path := argString(args, "path")
		out = s.app.CLRHeader(path)
		ok = out.(*CLRHeaderInfo).Success
		detail = path
	case "metadata_info":
		path := argString(args, "path")
		out = s.app.MetadataInfo(path)
		ok = out.(*MetadataInfo).Success
		detail = path
	case "patch_dotnet_string":
		path := argString(args, "path")
		out = s.app.PatchDotNetString(path, argString(args, "old"), argString(args, "new"))
		ok = out.(*PatchResult).Success
		detail = path
	case "list_dotnet_tables":
		path := argString(args, "path")
		out = s.app.ListDotNetTables(path)
		ok = out.(*TableList).Success
		detail = path
	case "build_distribution":
		project := argString(args, "project")
		out = s.app.BuildDistribution(project, argString(args, "output"), argBool(args, "applyProject", true), argBool(args, "includeOriginal", true))
		ok = out.(*ModProjectResult).Success
		detail = project
	case "mcp_connection_info":
		out = s.app.MCPConnectionInfo()
	case "emit_opencode_config":
		out = s.app.EmitOpenCodeConfig()
	case "emit_claude_config":
		out = s.app.EmitClaudeConfig()
	case "write_opencode_config":
		out = s.app.WriteOpenCodeConfig(argString(args, "output"))
		ok = out.(*ModProjectResult).Success
	case "write_claude_config":
		out = s.app.WriteClaudeConfig(argString(args, "output"))
		ok = out.(*ModProjectResult).Success
	case "list_presets":
		out = s.app.ListPresets()
	case "apply_preset":
		path := argString(args, "path")
		out = s.app.ApplyPreset(path, argString(args, "preset"), argBool(args, "apply", false))
		ok = out.(*PresetResult).Success
		detail = fmt.Sprintf("%s %s", path, argString(args, "preset"))
	case "apply_advanced_unlock":
		path := argString(args, "path")
		out = s.app.ApplyAdvancedUnlock(path, argString(args, "mode"), argBool(args, "apply", false))
		ok = out.(*AdvancedPatchPlan).Success
		detail = fmt.Sprintf("%s %s", path, argString(args, "mode"))
	case "list_call_sites":
		path := argString(args, "path")
		out = s.app.ListCallSites(path, argString(args, "api"))
		ok = out.(*CallSiteResult).Success
		detail = fmt.Sprintf("%s %s", path, argString(args, "api"))
	case "invert_branch":
		path := argString(args, "path")
		out = s.app.InvertBranch(path, argString(args, "offset"))
		ok = out.(*PatchResult).Success
	case "nop_call":
		path := argString(args, "path")
		out = s.app.NopCall(path, argString(args, "offset"))
		ok = out.(*PatchResult).Success
	case "force_return":
		path := argString(args, "path")
		out = s.app.ForceReturn(path, argString(args, "offset"), argInt(args, "value", 1))
		ok = out.(*PatchResult).Success
	case "remove_debug_info":
		path := argString(args, "path")
		out = s.app.RemoveDebugInfo(path)
		ok = out.(*ModProjectResult).Success
		detail = path
	default:
		out = map[string]interface{}{"error": "Unknown tool: " + name}
		ok = false
		detail = name
	}

	s.mu.Lock()
	s.addActivityLocked("mcp", name, detail, ok)
	s.mu.Unlock()

	b, err := json.MarshalIndent(out, "", "  ")
	if err != nil {
		return fmt.Sprintf("{\"error\":\"%v\"}", err), false
	}
	return string(b), ok
}
