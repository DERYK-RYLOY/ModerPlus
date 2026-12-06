package main

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"time"

	"github.com/wailsapp/wails/v2/pkg/runtime"
)

// RecentTarget is one entry in the recent-targets list shown in the workbench
type RecentTarget struct {
	Path     string `json:"path"`
	Name     string `json:"name"`
	Size     int64  `json:"size"`
	SHA256   string `json:"sha256"`
	LastSeen string `json:"last_seen"`
	Exists   bool   `json:"exists"`
}

// OverviewInfo is the aggregate dashboard payload
type OverviewInfo struct {
	Version     string         `json:"version"`
	ToolCount   int            `json:"tool_count"`
	PresetCount int            `json:"preset_count"`
	BackupDir   string         `json:"backup_dir"`
	AuditLog    string         `json:"audit_log"`
	Recent      []RecentTarget `json:"recent"`
	MCP         *MCPStatusInfo `json:"mcp"`
}

const recentTargetLimit = 12

// uiConfigDir resolves the app data directory, with an env override used by
// tests and portable deployments.
func uiConfigDir() string {
	if dir := os.Getenv("MODERPLUS_CONFIG_DIR"); dir != "" {
		return dir
	}
	base, err := os.UserConfigDir()
	if err != nil {
		return ""
	}
	return filepath.Join(base, "ModerPlus")
}

func recentTargetsPath() string {
	dir := uiConfigDir()
	if dir == "" {
		return ""
	}
	return filepath.Join(dir, "recent.json")
}

func readRecentTargets() []RecentTarget {
	path := recentTargetsPath()
	if path == "" {
		return nil
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	var out []RecentTarget
	if err := json.Unmarshal(data, &out); err != nil {
		return nil
	}
	return out
}

func writeRecentTargets(entries []RecentTarget) error {
	path := recentTargetsPath()
	if path == "" {
		return os.ErrNotExist
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	data, err := json.MarshalIndent(entries, "", "  ")
	if err != nil {
		return err
	}
	return atomicWrite(path, data, 0o600)
}

// PickTargetFile opens the native file dialog and loads the chosen PE
func (a *App) PickTargetFile() *TargetInfo {
	if a.ctx == nil {
		return &TargetInfo{Error: "UI is not ready yet"}
	}
	path, err := runtime.OpenFileDialog(a.ctx, runtime.OpenDialogOptions{
		Title: "Select a Windows PE target",
		Filters: []runtime.FileFilter{
			{DisplayName: "Windows binaries (*.exe, *.dll, *.sys, *.mui, *.cpl)", Pattern: "*.exe;*.dll;*.sys;*.mui;*.cpl"},
			{DisplayName: "All files (*.*)", Pattern: "*.*"},
		},
	})
	if err != nil {
		return &TargetInfo{Error: err.Error()}
	}
	if path == "" {
		return &TargetInfo{Loaded: false}
	}
	info := a.LoadTarget(path)
	if info.Loaded {
		a.RememberTarget(path)
		a.mcp.Log("ui", "load_target", path, true)
	}
	return info
}

// PickExportFile opens the native save dialog and returns the chosen path
func (a *App) PickExportFile(defaultName string) string {
	if a.ctx == nil {
		return ""
	}
	if defaultName == "" {
		defaultName = "moder-plus-export.bin"
	}
	path, err := runtime.SaveFileDialog(a.ctx, runtime.SaveDialogOptions{
		Title:           "Choose an export location",
		DefaultFilename: defaultName,
	})
	if err != nil {
		return ""
	}
	return path
}

// RememberTarget records a successfully loaded target in the recent list
func (a *App) RememberTarget(filePath string) *RecentTarget {
	info, err := os.Stat(filePath)
	if err != nil {
		return nil
	}
	sum, _ := fileSHA256(filePath)
	entry := RecentTarget{
		Path:     filePath,
		Name:     filepath.Base(filePath),
		Size:     info.Size(),
		SHA256:   sum,
		LastSeen: time.Now().Format(time.RFC3339),
		Exists:   true,
	}

	a.uiMu.Lock()
	defer a.uiMu.Unlock()

	existing := readRecentTargets()
	merged := make([]RecentTarget, 0, len(existing)+1)
	merged = append(merged, entry)
	for _, item := range existing {
		if item.Path == entry.Path {
			continue
		}
		merged = append(merged, item)
	}
	if len(merged) > recentTargetLimit {
		merged = merged[:recentTargetLimit]
	}
	if err := writeRecentTargets(merged); err != nil {
		return nil
	}
	return &entry
}

// RecentTargets returns the recent-target list, refreshing existence flags
func (a *App) RecentTargets() []RecentTarget {
	a.uiMu.Lock()
	defer a.uiMu.Unlock()

	entries := readRecentTargets()
	for i := range entries {
		_, err := os.Stat(entries[i].Path)
		entries[i].Exists = err == nil
	}
	sort.SliceStable(entries, func(i, j int) bool {
		return entries[i].LastSeen > entries[j].LastSeen
	})
	return entries
}

// ForgetRecentTargets clears the recent-target list
func (a *App) ForgetRecentTargets() bool {
	a.uiMu.Lock()
	defer a.uiMu.Unlock()
	path := recentTargetsPath()
	if path == "" {
		return false
	}
	if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
		return false
	}
	return true
}

// ListMCPTools returns the tool catalogue advertised over MCP
func (a *App) ListMCPTools() []MCPTool {
	return a.mcp.tools()
}

// Overview returns the dashboard aggregate
func (a *App) Overview() *OverviewInfo {
	return &OverviewInfo{
		Version:     AppVersion,
		ToolCount:   len(a.mcp.tools()),
		PresetCount: len(presets),
		BackupDir:   mustBackupDir(),
		AuditLog:    filepath.Join(filepath.Dir(mustBackupDir()), "audit.log"),
		Recent:      a.RecentTargets(),
		MCP:         a.mcp.Status(),
	}
}

// OpenInExplorer reveals a file (or opens a folder) in Windows Explorer
func (a *App) OpenInExplorer(targetPath string) bool {
	if targetPath == "" {
		return false
	}
	info, err := os.Stat(targetPath)
	if err != nil {
		return false
	}
	var cmd *exec.Cmd
	if info.IsDir() {
		cmd = exec.Command("explorer", targetPath)
	} else {
		cmd = exec.Command("explorer", "/select,", targetPath)
	}
	return cmd.Start() == nil
}

// OpenBackupFolder reveals the persistent backup directory
func (a *App) OpenBackupFolder() bool {
	return a.OpenInExplorer(mustBackupDir())
}
