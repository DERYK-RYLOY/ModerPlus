package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
)

func TestMCPInitializeAndTools(t *testing.T) {
	app := NewApp()
	server := app.mcp
	handler := http.HandlerFunc(server.handleMCP)

	post := func(body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "/mcp", bytes.NewBufferString(body))
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		return rec
	}

	rec := post(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("initialize status = %d, body = %s", rec.Code, rec.Body.String())
	}
	var initResp struct {
		Result struct {
			ProtocolVersion string `json:"protocolVersion"`
			ServerInfo      struct {
				Name string `json:"name"`
			} `json:"serverInfo"`
		} `json:"result"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &initResp); err != nil {
		t.Fatalf("initialize decode: %v", err)
	}
	if initResp.Result.ProtocolVersion == "" || initResp.Result.ServerInfo.Name != "moder-plus" {
		t.Fatalf("unexpected initialize result: %+v", initResp.Result)
	}

	rec = post(`{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}`)
	var toolsResp struct {
		Result struct {
			Tools []MCPTool `json:"tools"`
		} `json:"result"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &toolsResp); err != nil {
		t.Fatalf("tools/list decode: %v", err)
	}
	if len(toolsResp.Result.Tools) != 80 {
		t.Fatalf("expected 80 tools, got %d", len(toolsResp.Result.Tools))
	}

	rec = post(`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"app_info","arguments":{}}}`)
	var callResp struct {
		Result struct {
			Content []struct {
				Type string `json:"type"`
				Text string `json:"text"`
			} `json:"content"`
			IsError bool `json:"isError"`
		} `json:"result"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &callResp); err != nil {
		t.Fatalf("tools/call decode: %v", err)
	}
	if callResp.Result.IsError || len(callResp.Result.Content) == 0 {
		t.Fatalf("app_info call failed: %+v", callResp.Result)
	}
	if len(app.mcp.Activity()) == 0 {
		t.Fatal("expected activity entry after tool call")
	}
}

func TestApplyPatchAndRollback(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sample.bin")
	original := []byte{0x00, 0x01, 0x02, 0x03, 0x04, 0x05}
	if err := os.WriteFile(path, original, 0o600); err != nil {
		t.Fatal(err)
	}

	app := NewApp()
	result := app.ApplyPatch(path, "0x2", "AA BB")
	if !result.Success || result.PatchedBytes != 2 || result.PatchedOffset != 2 {
		t.Fatalf("unexpected patch result: %+v", result)
	}

	patched, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(patched, []byte{0x00, 0x01, 0xAA, 0xBB, 0x04, 0x05}) {
		t.Fatalf("unexpected patched bytes: %x", patched)
	}

	rollback := app.Rollback(path)
	if rollback.Error != "" {
		t.Fatalf("rollback failed: %s", rollback.Error)
	}
	restored, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(restored, original) {
		t.Fatalf("rollback did not restore original: %x", restored)
	}
}

func TestLoadTargetRejectsNonPE(t *testing.T) {
	path := filepath.Join(t.TempDir(), "notpe.exe")
	if err := os.WriteFile(path, []byte("not a pe file"), 0o600); err != nil {
		t.Fatal(err)
	}
	app := NewApp()
	info := app.LoadTarget(path)
	if info.Loaded || info.Error == "" {
		t.Fatalf("expected load failure with error, got %+v", info)
	}
}
