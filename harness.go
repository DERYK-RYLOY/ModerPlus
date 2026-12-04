package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
)

// HarnessConfig is a generated MCP harness configuration
type HarnessConfig struct {
	Harness  string                 `json:"harness"`
	Endpoint string                 `json:"endpoint"`
	Config   map[string]interface{} `json:"config"`
}

// MCPConnectionInfo returns the connection details for an AI harness
func (a *App) MCPConnectionInfo() *MCPStatusInfo {
	return a.mcp.Status()
}

func mcpEndpoint() string {
	return fmt.Sprintf("http://127.0.0.1:%d/mcp", 7788)
}

// EmitOpenCodeConfig returns an OpenCode MCP registration snippet
func (a *App) EmitOpenCodeConfig() *HarnessConfig {
	endpoint := a.mcp.Status().Endpoint
	if endpoint == "" {
		endpoint = mcpEndpoint()
	}
	config := map[string]interface{}{
		"mcp": map[string]interface{}{
			"moder-plus": map[string]interface{}{
				"type":    "http",
				"url":     endpoint,
				"enabled": true,
			},
		},
	}
	return &HarnessConfig{Harness: "opencode", Endpoint: endpoint, Config: config}
}

// EmitClaudeConfig returns a Claude Desktop MCP registration snippet
func (a *App) EmitClaudeConfig() *HarnessConfig {
	endpoint := a.mcp.Status().Endpoint
	if endpoint == "" {
		endpoint = mcpEndpoint()
	}
	config := map[string]interface{}{
		"mcpServers": map[string]interface{}{
			"moder-plus": map[string]interface{}{
				"type": "http",
				"url":  endpoint,
			},
		},
	}
	return &HarnessConfig{Harness: "claude", Endpoint: endpoint, Config: config}
}

// WriteOpenCodeConfig writes an OpenCode config file registering this MCP server
func (a *App) WriteOpenCodeConfig(outputPath string) *ModProjectResult {
	data, err := json.MarshalIndent(a.EmitOpenCodeConfig().Config, "", "  ")
	if err != nil {
		return &ModProjectResult{Error: err.Error()}
	}
	if err := os.MkdirAll(filepath.Dir(outputPath), 0o755); err != nil {
		return &ModProjectResult{Error: err.Error()}
	}
	if err := os.WriteFile(outputPath, data, 0o600); err != nil {
		return &ModProjectResult{Error: err.Error()}
	}
	return &ModProjectResult{Success: true, Path: outputPath, Message: "OpenCode MCP config written"}
}

// WriteClaudeConfig writes a Claude Desktop config registering this MCP server
func (a *App) WriteClaudeConfig(outputPath string) *ModProjectResult {
	data, err := json.MarshalIndent(a.EmitClaudeConfig().Config, "", "  ")
	if err != nil {
		return &ModProjectResult{Error: err.Error()}
	}
	if err := os.MkdirAll(filepath.Dir(outputPath), 0o755); err != nil {
		return &ModProjectResult{Error: err.Error()}
	}
	if err := os.WriteFile(outputPath, data, 0o600); err != nil {
		return &ModProjectResult{Error: err.Error()}
	}
	return &ModProjectResult{Success: true, Path: outputPath, Message: "Claude MCP config written"}
}
