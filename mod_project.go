package main

import (
	"archive/zip"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// ModProject is a saved modding project
type ModProject struct {
	Format        string    `json:"format"`
	Name          string    `json:"name"`
	Version       string    `json:"version"`
	Author        string    `json:"author"`
	Notes         string    `json:"notes"`
	TargetPath    string    `json:"target_path"`
	TargetSHA256  string    `json:"target_sha256"`
	Created       string    `json:"created"`
	Ops           []PatchOp `json:"ops"`
	Fingerprint   string    `json:"fingerprint"`
	ToolsRequired []string  `json:"tools_required"`
}

// ModProjectResult is the result of a project operation
type ModProjectResult struct {
	Success bool   `json:"success"`
	Path    string `json:"path"`
	Message string `json:"message"`
	Error   string `json:"error"`
}

const modProjectFormat = "moder-plus-project/1"

func modProjectsDir() (string, error) {
	base, err := backupDir()
	if err != nil {
		return "", err
	}
	dir := filepath.Join(filepath.Dir(base), "projects")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	return dir, nil
}

func fileSHA256(path string) (string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(data)
	return fmt.Sprintf("%x", sum), nil
}

func sanitizeName(name string) string {
	name = strings.TrimSpace(name)
	if name == "" {
		return "mod"
	}
	replacer := strings.NewReplacer("/", "-", "\\", "-", ":", "-", "*", "-", "?", "-", "\"", "-", "<", "-", ">", "-", "|", "-")
	return replacer.Replace(name)
}

// CreateModProject saves a .mplusproj.json
func (a *App) CreateModProject(filePath string, name string, version string, author string, notes string, opsJSON string) *ModProjectResult {
	var ops []PatchOp
	if err := json.Unmarshal([]byte(opsJSON), &ops); err != nil {
		return &ModProjectResult{Error: "Invalid ops JSON: " + err.Error()}
	}
	if strings.TrimSpace(name) == "" {
		return &ModProjectResult{Error: "Project name required"}
	}
	targetHash, _ := fileSHA256(filePath)
	project := ModProject{
		Format:        modProjectFormat,
		Name:          name,
		Version:       version,
		Author:        author,
		Notes:         notes,
		TargetPath:    filePath,
		TargetSHA256:  targetHash,
		Created:       time.Now().UTC().Format(time.RFC3339),
		Ops:           ops,
		Fingerprint:   targetHash,
		ToolsRequired: []string{"moder-plus"},
	}
	dir, err := modProjectsDir()
	if err != nil {
		return &ModProjectResult{Error: err.Error()}
	}
	out := filepath.Join(dir, sanitizeName(name)+".mplusproj.json")
	data, err := json.MarshalIndent(project, "", "  ")
	if err != nil {
		return &ModProjectResult{Error: err.Error()}
	}
	if err := os.WriteFile(out, data, 0o600); err != nil {
		return &ModProjectResult{Error: "Failed to save project: " + err.Error()}
	}
	return &ModProjectResult{Success: true, Path: out, Message: "Mod project saved"}
}

// LoadModProject reads a .mplusproj.json
func (a *App) LoadModProject(projectPath string) *ModProject {
	data, err := os.ReadFile(projectPath)
	if err != nil {
		return nil
	}
	var project ModProject
	if err := json.Unmarshal(data, &project); err != nil {
		return nil
	}
	return &project
}

// ListModProjects lists saved .mplusproj.json files
func (a *App) ListModProjects() []string {
	dir, err := modProjectsDir()
	if err != nil {
		return []string{}
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return []string{}
	}
	out := make([]string, 0, len(entries))
	for _, entry := range entries {
		if !entry.IsDir() && strings.HasSuffix(entry.Name(), ".mplusproj.json") {
			out = append(out, entry.Name())
		}
	}
	return out
}

// ApplyModProject applies a project's ops to its target with verification + rollback
func (a *App) ApplyModProject(projectPath string) *ModProjectResult {
	project := a.LoadModProject(projectPath)
	if project == nil {
		return &ModProjectResult{Error: "Failed to load project"}
	}
	if project.TargetPath == "" {
		return &ModProjectResult{Error: "Project has no target"}
	}
	// Fingerprint gate: original must match recorded target hash
	currentHash, err := fileSHA256(project.TargetPath)
	if err != nil {
		return &ModProjectResult{Error: "Target not loadable: " + err.Error()}
	}
	if project.TargetSHA256 != "" && !strings.EqualFold(project.TargetSHA256, currentHash) {
		// Allow re-applying to an already-modified copy only if it matches; otherwise gate
		return &ModProjectResult{Error: "Fingerprint mismatch - target changed since project creation"}
	}
	opsJSON, _ := json.Marshal(project.Ops)
	result := a.ApplyPatchBatch(project.TargetPath, string(opsJSON))
	if !result.Success {
		return &ModProjectResult{Error: result.Message}
	}
	a.mcp.Log("ui", "apply_mod_project", project.Name, true)
	return &ModProjectResult{Success: true, Path: project.TargetPath, Message: "Mod applied"}
}

// RollbackModProject restores the target from backup
func (a *App) RollbackModProject(projectPath string) *ModProjectResult {
	project := a.LoadModProject(projectPath)
	if project == nil {
		return &ModProjectResult{Error: "Failed to load project"}
	}
	if err := a.Rollback(project.TargetPath); err.Error != "" {
		return &ModProjectResult{Error: err.Error}
	}
	return &ModProjectResult{Success: true, Path: project.TargetPath, Message: "Mod rolled back"}
}

func copyFileIntoZip(zw *zip.Writer, sourcePath string, destName string) error {
	in, err := os.Open(sourcePath)
	if err != nil {
		return err
	}
	defer in.Close()
	writer, err := zw.Create(destName)
	if err != nil {
		return err
	}
	_, err = io.Copy(writer, in)
	return err
}

// PackageMod packages a project + patched target into a zip mod package
func (a *App) PackageMod(projectPath string, outputZipPath string, includeTarget bool) *ModProjectResult {
	project := a.LoadModProject(projectPath)
	if project == nil {
		return &ModProjectResult{Error: "Failed to load project"}
	}
	data, err := os.ReadFile(projectPath)
	if err != nil {
		return &ModProjectResult{Error: err.Error()}
	}

	if err := os.MkdirAll(filepath.Dir(outputZipPath), 0o755); err != nil {
		return &ModProjectResult{Error: err.Error()}
	}
	out, err := os.Create(outputZipPath)
	if err != nil {
		return &ModProjectResult{Error: "Failed to create zip: " + err.Error()}
	}
	defer out.Close()
	zw := zip.NewWriter(out)

	// project manifest inside package
	if writer, err := zw.Create("project.mplusproj.json"); err == nil {
		_, _ = writer.Write(data)
	}
	// human readable readme
	if writer, err := zw.Create("README.txt"); err == nil {
		readme := fmt.Sprintf("Moder Plus Mod Package\nName: %s\nVersion: %s\nAuthor: %s\n\n%s\n\nTarget: %s\nOriginal SHA256: %s\n",
			project.Name, project.Version, project.Author, project.Notes, project.TargetPath, project.TargetSHA256)
		_, _ = writer.Write([]byte(readme))
	}
	// operations
	if opsJSON, err := json.MarshalIndent(project.Ops, "", "  "); err == nil {
		if writer, err := zw.Create("ops.json"); err == nil {
			_, _ = writer.Write(opsJSON)
		}
	}
	if includeTarget && project.TargetPath != "" {
		if _, err := os.Stat(project.TargetPath); err == nil {
			_ = copyFileIntoZip(zw, project.TargetPath, "target/"+filepath.Base(project.TargetPath))
		}
	}
	if err := zw.Close(); err != nil {
		return &ModProjectResult{Error: "Failed to finalize zip: " + err.Error()}
	}
	a.mcp.Log("ui", "package_mod", project.Name+" -> "+outputZipPath, true)
	return &ModProjectResult{Success: true, Path: outputZipPath, Message: "Mod package created"}
}
