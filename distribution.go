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
)

func sha256File(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return fmt.Sprintf("%x", h.Sum(nil)), nil
}

func copyIntoZip(zw *zip.Writer, sourcePath string, destName string) error {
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

// BuildDistribution creates a distributable release zip for a mod project
func (a *App) BuildDistribution(projectPath string, outputZipPath string, applyProject bool, includeOriginal bool) *ModProjectResult {
	project := a.LoadModProject(projectPath)
	if project == nil {
		return &ModProjectResult{Error: "Failed to load project"}
	}
	if project.TargetPath == "" {
		return &ModProjectResult{Error: "Project has no target"}
	}

	tmpDir, err := os.MkdirTemp("", "moderplus-dist-*")
	if err != nil {
		return &ModProjectResult{Error: err.Error()}
	}
	defer os.RemoveAll(tmpDir)

	targetName := filepath.Base(project.TargetPath)
	originalTarget := filepath.Join(tmpDir, targetName+".original")
	_ = copyFile(project.TargetPath, originalTarget)

	// Optionally apply the project to a working copy inside tmpDir
	patchedPath := filepath.Join(tmpDir, targetName)
	if err := copyFile(project.TargetPath, patchedPath); err != nil {
		return &ModProjectResult{Error: err.Error()}
	}
	if applyProject {
		opsJSON, _ := json.Marshal(project.Ops)
		_ = a.ApplyPatchBatch(patchedPath, string(opsJSON))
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

	// Patched target
	_ = copyIntoZip(zw, patchedPath, "mod/"+targetName)
	// Original
	if includeOriginal {
		_ = copyIntoZip(zw, originalTarget, "original/"+targetName+".original")
	}
	// Project + ops
	if data, err := os.ReadFile(projectPath); err == nil {
		if w, err := zw.Create("project.mplusproj.json"); err == nil {
			_, _ = w.Write(data)
		}
	}
	if opsJSON, err := json.MarshalIndent(project.Ops, "", "  "); err == nil {
		if w, err := zw.Create("ops.json"); err == nil {
			_, _ = w.Write(opsJSON)
		}
	}

	// README
	readme := fmt.Sprintf("Moder Plus Distribution\nName: %s\nVersion: %s\nAuthor: %s\n\n%s\n\nTarget: %s\nOriginal SHA256: %s\n",
		project.Name, project.Version, project.Author, project.Notes, project.TargetPath, project.TargetSHA256)
	if w, err := zw.Create("README.txt"); err == nil {
		_, _ = w.Write([]byte(readme))
	}

	// Checksums
	patchedHash, _ := sha256File(patchedPath)
	originalHash, _ := sha256File(originalTarget)
	checksums := strings.Builder{}
	checksums.WriteString("sha256  filename\n")
	fmt.Fprintf(&checksums, "%s  mod/%s\n", patchedHash, targetName)
	fmt.Fprintf(&checksums, "%s  original/%s.original\n", originalHash, targetName)
	if w, err := zw.Create("CHECKSUMS.txt"); err == nil {
		_, _ = w.Write([]byte(checksums.String()))
	}

	// Restore script
	restore := "@echo off\r\necho Restoring original " + targetName + " ...\r\n" +
		"copy /Y \"%~dp0original\\" + targetName + ".original\" \"%~dp0mod\\" + targetName + "\"\r\n" +
		"echo Done.\r\n"
	if w, err := zw.Create("restore.cmd"); err == nil {
		_, _ = w.Write([]byte(restore))
	}

	if err := zw.Close(); err != nil {
		return &ModProjectResult{Error: "Failed to finalize zip: " + err.Error()}
	}
	a.mcp.Log("ui", "build_distribution", project.Name+" -> "+outputZipPath, true)
	return &ModProjectResult{Success: true, Path: outputZipPath, Message: "Distribution package created"}
}

func copyFile(source, dest string) error {
	in, err := os.Open(source)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.Create(dest)
	if err != nil {
		return err
	}
	defer out.Close()
	if _, err := io.Copy(out, in); err != nil {
		return err
	}
	return nil
}
