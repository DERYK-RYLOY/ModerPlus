package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"testing"
)

func TestMCPServerEndToEnd(t *testing.T) {
	app := NewApp()
	const port = 17888

	status := app.StartMCP(port)
	if !status.Running || status.Port != port {
		t.Fatalf("server did not start: %+v", status)
	}
	defer app.StopMCP()

	body := []byte(`{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}`)
	resp, err := http.Post("http://127.0.0.1:17888/mcp", "application/json", bytes.NewReader(body))
	if err != nil {
		t.Fatalf("POST to MCP server: %v", err)
	}
	defer resp.Body.Close()

	var result struct {
		Result struct {
			Tools []MCPTool `json:"tools"`
		} `json:"result"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&result); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if len(result.Result.Tools) != 80 {
		t.Fatalf("expected 80 tools, got %d", len(result.Result.Tools))
	}

	stopped := app.StopMCP()
	if stopped.Running {
		t.Fatal("server still running after StopMCP")
	}
}
