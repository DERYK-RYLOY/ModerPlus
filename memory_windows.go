//go:build windows

package main

import (
	"encoding/hex"
	"fmt"
	"os"
	"sort"
	"strings"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

var procVirtualAllocEx = syscall.NewLazyDLL("kernel32.dll").NewProc("VirtualAllocEx")
var procVirtualFreeEx = syscall.NewLazyDLL("kernel32.dll").NewProc("VirtualFreeEx")

// ProcessInfo describes a running process
type ProcessInfo struct {
	PID       uint32 `json:"pid"`
	ParentPID uint32 `json:"parent_pid"`
	Name      string `json:"name"`
	Threads   uint32 `json:"threads"`
}

// ProcessList is the result of enumerating processes
type ProcessList struct {
	Success   bool          `json:"success"`
	Processes []ProcessInfo `json:"processes"`
	Error     string        `json:"error"`
}

// ModuleInfo describes a loaded module
type ModuleInfo struct {
	Name     string `json:"name"`
	Path     string `json:"path"`
	Base     string `json:"base_address"`
	BaseSize uint32 `json:"base_size"`
}

// ModuleList is the result of enumerating a process's modules
type ModuleList struct {
	Success bool         `json:"success"`
	Modules []ModuleInfo `json:"modules"`
	Error   string       `json:"error"`
}

// MemoryRegion describes one committed region
type MemoryRegion struct {
	Base           string `json:"base_address"`
	AllocationBase string `json:"allocation_base"`
	Size           uint64 `json:"size"`
	State          uint32 `json:"state"`
	Protect        uint32 `json:"protect"`
	Type           uint32 `json:"type"`
}

// RegionList is the result of a region query
type RegionList struct {
	Success bool           `json:"success"`
	Regions []MemoryRegion `json:"regions"`
	Error   string         `json:"error"`
}

// MemoryData is raw bytes read from a live process
type MemoryData struct {
	Success bool   `json:"success"`
	PID     uint32 `json:"pid"`
	Address string `json:"address"`
	Size    int    `json:"size"`
	DataHex string `json:"data_hex"`
	Error   string `json:"error"`
}

// MemoryWriteResult is the result of writing process memory
type MemoryWriteResult struct {
	Success bool   `json:"success"`
	Address string `json:"address"`
	Written int    `json:"written"`
	Error   string `json:"error"`
}

// MemoryScanMatch is one pattern match in live memory
type MemoryScanMatch struct {
	Address string `json:"address"`
	Bytes   string `json:"bytes"`
}

// MemoryScanResult holds live scan results
type MemoryScanResult struct {
	Success bool              `json:"success"`
	Matches []MemoryScanMatch `json:"matches"`
	Count   int               `json:"count"`
	Scanned uint64            `json:"scanned"`
	Error   string            `json:"error"`
}

const (
	processVMRead      = 0x0010
	processVMWrite     = 0x0020
	processVMOperation = 0x0008
	processQueryInfo   = 0x0400
)

func parseAddress(value string) (uintptr, error) {
	text := strings.TrimSpace(value)
	text = strings.TrimPrefix(text, "0x")
	text = strings.TrimPrefix(text, "0X")
	if text == "" {
		return 0, fmt.Errorf("empty address")
	}
	var parsed uint64
	_, err := fmt.Sscanf(text, "%x", &parsed)
	if err != nil {
		return 0, fmt.Errorf("invalid address %q", value)
	}
	return uintptr(parsed), nil
}

// ListProcesses enumerates running processes
func (a *App) ListProcesses() *ProcessList {
	snapshot, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return &ProcessList{Error: err.Error()}
	}
	defer windows.CloseHandle(snapshot)

	var entry windows.ProcessEntry32
	entry.Size = uint32(unsafe.Sizeof(entry))
	processes := make([]ProcessInfo, 0)
	if err := windows.Process32First(snapshot, &entry); err != nil {
		return &ProcessList{Error: err.Error()}
	}
	for {
		name := windows.UTF16ToString(entry.ExeFile[:])
		processes = append(processes, ProcessInfo{
			PID:       entry.ProcessID,
			ParentPID: entry.ParentProcessID,
			Name:      name,
			Threads:   entry.Threads,
		})
		if err := windows.Process32Next(snapshot, &entry); err != nil {
			break
		}
	}
	sort.Slice(processes, func(i, j int) bool { return processes[i].PID < processes[j].PID })
	return &ProcessList{Success: true, Processes: processes}
}

func openProcessForRead(pid uint32) (windows.Handle, error) {
	return windows.OpenProcess(processVMRead|processVMWrite|processVMOperation|processQueryInfo, false, pid)
}

// ListModules enumerates a process's loaded modules
func (a *App) ListModules(pid uint32) *ModuleList {
	snapshot, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPMODULE|windows.TH32CS_SNAPMODULE32, pid)
	if err != nil {
		return &ModuleList{Error: err.Error()}
	}
	defer windows.CloseHandle(snapshot)

	var entry windows.ModuleEntry32
	entry.Size = uint32(unsafe.Sizeof(entry))
	modules := make([]ModuleInfo, 0)
	if err := windows.Module32First(snapshot, &entry); err != nil {
		return &ModuleList{Error: err.Error()}
	}
	for {
		modules = append(modules, ModuleInfo{
			Name:     windows.UTF16ToString(entry.Module[:]),
			Path:     windows.UTF16ToString(entry.ExePath[:]),
			Base:     fmt.Sprintf("0x%x", entry.ModBaseAddr),
			BaseSize: entry.ModBaseSize,
		})
		if err := windows.Module32Next(snapshot, &entry); err != nil {
			break
		}
	}
	return &ModuleList{Success: true, Modules: modules}
}

// ListMemoryRegions enumerates committed memory regions of a process
func (a *App) ListMemoryRegions(pid uint32) *RegionList {
	handle, err := windows.OpenProcess(processVMRead|processQueryInfo, false, pid)
	if err != nil {
		return &RegionList{Error: err.Error()}
	}
	defer windows.CloseHandle(handle)

	regions := make([]MemoryRegion, 0)
	var address uintptr
	for {
		var mbi windows.MemoryBasicInformation
		err := windows.VirtualQueryEx(handle, address, &mbi, unsafe.Sizeof(mbi))
		if err != nil {
			break
		}
		if mbi.RegionSize == 0 {
			break
		}
		regions = append(regions, MemoryRegion{
			Base:           fmt.Sprintf("0x%x", uintptr(mbi.BaseAddress)),
			AllocationBase: fmt.Sprintf("0x%x", uintptr(mbi.AllocationBase)),
			Size:           uint64(mbi.RegionSize),
			State:          mbi.State,
			Protect:        mbi.Protect,
			Type:           mbi.Type,
		})
		next := uintptr(mbi.BaseAddress) + mbi.RegionSize
		if next <= address {
			break
		}
		address = next
	}
	return &RegionList{Success: true, Regions: regions}
}

// ReadMemory reads bytes from a live process
func (a *App) ReadMemory(pid uint32, addressValue string, size uint32) *MemoryData {
	address, err := parseAddress(addressValue)
	if err != nil {
		return &MemoryData{Error: err.Error()}
	}
	if size == 0 {
		size = 64
	}
	if size > 16*1024*1024 {
		return &MemoryData{Error: "size too large"}
	}
	handle, err := windows.OpenProcess(processVMRead, false, pid)
	if err != nil {
		return &MemoryData{Error: err.Error()}
	}
	defer windows.CloseHandle(handle)

	buffer := make([]byte, size)
	var read uintptr
	err = windows.ReadProcessMemory(handle, address, &buffer[0], uintptr(size), &read)
	if err != nil && read == 0 {
		return &MemoryData{Error: err.Error()}
	}
	n := int(read)
	if n < 0 {
		n = 0
	}
	if n > len(buffer) {
		n = len(buffer)
	}
	return &MemoryData{
		Success: true,
		PID:     pid,
		Address: fmt.Sprintf("0x%x", address),
		Size:    n,
		DataHex: hex.EncodeToString(buffer[:n]),
	}
}

// WriteMemory writes bytes to a live process
func (a *App) WriteMemory(pid uint32, addressValue string, dataHex string) *MemoryWriteResult {
	address, err := parseAddress(addressValue)
	if err != nil {
		return &MemoryWriteResult{Error: err.Error()}
	}
	clean := strings.ReplaceAll(strings.TrimSpace(dataHex), " ", "")
	data, err := hex.DecodeString(clean)
	if err != nil || len(data) == 0 {
		return &MemoryWriteResult{Error: "invalid hex data"}
	}
	handle, err := windows.OpenProcess(processVMWrite|processVMOperation, false, pid)
	if err != nil {
		return &MemoryWriteResult{Error: err.Error()}
	}
	defer windows.CloseHandle(handle)

	// Capture original bytes for UndoWrite
	captureUndo(pid, address, len(data))

	var written uintptr
	err = windows.WriteProcessMemory(handle, address, &data[0], uintptr(len(data)), &written)
	if err != nil {
		return &MemoryWriteResult{Error: err.Error()}
	}
	a.mcp.Log("ui", "write_memory", fmt.Sprintf("pid=%d @ 0x%x (%d bytes)", pid, address, len(data)), true)
	return &MemoryWriteResult{Success: true, Address: fmt.Sprintf("0x%x", address), Written: int(written)}
}

// ScanMemory searches committed readable regions for a wildcard byte pattern
func (a *App) ScanMemory(pid uint32, patternValue string, maxResults int) *MemoryScanResult {
	tokens, err := parsePattern(patternValue)
	if err != nil {
		return &MemoryScanResult{Error: err.Error()}
	}
	if maxResults < 1 {
		maxResults = 100
	}
	handle, err := windows.OpenProcess(processVMRead|processQueryInfo, false, pid)
	if err != nil {
		return &MemoryScanResult{Error: err.Error()}
	}
	defer windows.CloseHandle(handle)

	regions := a.ListMemoryRegions(pid)
	matches := make([]MemoryScanMatch, 0)
	var scanned uint64
	const chunk = 64 * 1024

	for _, region := range regions.Regions {
		// Only scan readable, committed, non-guard regions (MEM_COMMIT=0x1000, PAGE_READ*)
		if region.State != 0x1000 {
			continue
		}
		protect := region.Protect & 0xff
		if protect != 0x02 && protect != 0x04 && protect != 0x20 && protect != 0x40 && protect != 0x08 {
			continue
		}
		base, err := parseAddress(region.Base)
		if err != nil {
			continue
		}
		remaining := region.Size
		offset := uintptr(0)
		for remaining > 0 && len(matches) < maxResults {
			n := uintptr(chunk)
			if uint64(n) > remaining {
				n = uintptr(remaining)
			}
			buffer := make([]byte, int(n))
			var read uintptr
			err := windows.ReadProcessMemory(handle, base+offset, &buffer[0], n, &read)
			if err == nil && read > 0 {
				data := buffer[:int(read)]
				for i := 0; i+len(tokens) <= len(data); i++ {
					found := true
					for j, token := range tokens {
						if token >= 0 && int(data[i+j]) != token {
							found = false
							break
						}
					}
					if found {
						matches = append(matches, MemoryScanMatch{
							Address: fmt.Sprintf("0x%x", base+offset+uintptr(i)),
							Bytes:   hex.EncodeToString(data[i : i+len(tokens)]),
						})
						if len(matches) >= maxResults {
							break
						}
					}
				}
			}
			scanned += uint64(n)
			offset += n
			remaining -= uint64(n)
			if err != nil && read == 0 {
				break
			}
		}
	}
	return &MemoryScanResult{Success: true, Matches: matches, Count: len(matches), Scanned: scanned}
}

// ProtectMemory changes page protection at an address range
func (a *App) ProtectMemory(pid uint32, addressValue string, size uint32, protect uint32) *MemoryWriteResult {
	address, err := parseAddress(addressValue)
	if err != nil {
		return &MemoryWriteResult{Error: err.Error()}
	}
	handle, err := windows.OpenProcess(processVMOperation, false, pid)
	if err != nil {
		return &MemoryWriteResult{Error: err.Error()}
	}
	defer windows.CloseHandle(handle)
	var oldProtect uint32
	if err := windows.VirtualProtectEx(handle, address, uintptr(size), protect, &oldProtect); err != nil {
		return &MemoryWriteResult{Error: err.Error()}
	}
	return &MemoryWriteResult{Success: true, Address: fmt.Sprintf("0x%x", address), Written: int(size)}
}

// AllocMemory reserves memory in a target process
func (a *App) AllocMemory(pid uint32, size uint32) *MemoryData {
	handle, err := windows.OpenProcess(processVMOperation|processVMWrite, false, pid)
	if err != nil {
		return &MemoryData{Error: err.Error()}
	}
	defer windows.CloseHandle(handle)
	addr, _, errno := procVirtualAllocEx.Call(uintptr(handle), 0, uintptr(size), windows.MEM_COMMIT|windows.MEM_RESERVE, windows.PAGE_EXECUTE_READWRITE)
	if addr == 0 {
		return &MemoryData{Error: fmt.Sprintf("VirtualAllocEx failed: %v", errno)}
	}
	return &MemoryData{Success: true, PID: pid, Address: fmt.Sprintf("0x%x", addr), Size: int(size)}
}

// FreeMemory releases memory allocated in a target process
func (a *App) FreeMemory(pid uint32, addressValue string) *MemoryWriteResult {
	address, err := parseAddress(addressValue)
	if err != nil {
		return &MemoryWriteResult{Error: err.Error()}
	}
	handle, err := windows.OpenProcess(processVMOperation, false, pid)
	if err != nil {
		return &MemoryWriteResult{Error: err.Error()}
	}
	defer windows.CloseHandle(handle)
	if result, _, errno := procVirtualFreeEx.Call(uintptr(handle), address, 0, windows.MEM_RELEASE); result == 0 {
		return &MemoryWriteResult{Error: fmt.Sprintf("VirtualFreeEx failed: %v", errno)}
	}
	return &MemoryWriteResult{Success: true, Address: fmt.Sprintf("0x%x", address)}
}

// CurrentPID returns this process's PID
func (a *App) CurrentPID() uint32 {
	return uint32(os.Getpid())
}
