//go:build windows

package main

import (
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"strings"
	"sync"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	procCreateRemoteThread = syscall.NewLazyDLL("kernel32.dll").NewProc("CreateRemoteThread")
	procGetModuleHandleW   = syscall.NewLazyDLL("kernel32.dll").NewProc("GetModuleHandleW")
	procGetProcAddress     = syscall.NewLazyDLL("kernel32.dll").NewProc("GetProcAddress")
)

// PointerChainResult is the result of a pointer-chain read
type PointerChainResult struct {
	Success      bool     `json:"success"`
	Addresses    []string `json:"addresses"`
	FinalAddress string   `json:"final_address"`
	ValueHex     string   `json:"value_hex"`
	Error        string   `json:"error"`
}

// MemoryDiffResult lists byte differences between two snapshots
type MemoryDiffResult struct {
	Success     bool               `json:"success"`
	Differences []MemoryDifference `json:"differences"`
	Count       int                `json:"count"`
}

// MemoryDifference is one changed byte
type MemoryDifference struct {
	Offset int  `json:"offset"`
	Before byte `json:"before"`
	After  byte `json:"after"`
}

// InjectionResult is the result of DLL injection
type InjectionResult struct {
	Success bool   `json:"success"`
	Address string `json:"alloc_address"`
	Error   string `json:"error"`
}

// ResolveModuleOffset converts module+offset to a runtime address
func (a *App) ResolveModuleOffset(pid uint32, moduleName string, offsetValue string) *MemoryData {
	offset, err := parseAddress(offsetValue)
	if err != nil {
		return &MemoryData{Error: err.Error()}
	}
	modules := a.ListModules(pid)
	if !modules.Success {
		return &MemoryData{Error: modules.Error}
	}
	for _, module := range modules.Modules {
		if strings.EqualFold(module.Name, moduleName) || strings.EqualFold(module.Name+".dll", moduleName) {
			base, err := parseAddress(module.Base)
			if err != nil {
				return &MemoryData{Error: err.Error()}
			}
			return &MemoryData{Success: true, PID: pid, Address: fmt.Sprintf("0x%x", base+offset)}
		}
	}
	return &MemoryData{Error: "Module not found"}
}

func readPointer(pid uint32, address uintptr) (uintptr, bool) {
	handle, err := windows.OpenProcess(processVMRead, false, pid)
	if err != nil {
		return 0, false
	}
	defer windows.CloseHandle(handle)
	var buffer [8]byte
	var read uintptr
	if err := windows.ReadProcessMemory(handle, address, &buffer[0], 8, &read); err != nil {
		return 0, false
	}
	if read >= 8 {
		return uintptr(binary.LittleEndian.Uint64(buffer[:8])), true
	}
	if read >= 4 {
		return uintptr(binary.LittleEndian.Uint32(buffer[:4])), true
	}
	return 0, false
}

// ReadPointerChain follows a chain of pointers with offsets
func (a *App) ReadPointerChain(pid uint32, addressValue string, offsets []int64, finalSize uint32) *PointerChainResult {
	address, err := parseAddress(addressValue)
	if err != nil {
		return &PointerChainResult{Error: err.Error()}
	}
	addresses := []string{fmt.Sprintf("0x%x", address)}
	current := address
	for _, offset := range offsets {
		pointer, ok := readPointer(pid, current)
		if !ok {
			return &PointerChainResult{Error: fmt.Sprintf("cannot read pointer at 0x%x", current)}
		}
		current = uintptr(int64(pointer) + offset)
		addresses = append(addresses, fmt.Sprintf("0x%x", current))
	}
	if finalSize == 0 {
		finalSize = 8
	}
	read := a.ReadMemory(pid, fmt.Sprintf("0x%x", current), finalSize)
	if !read.Success {
		return &PointerChainResult{Error: read.Error}
	}
	return &PointerChainResult{
		Success:      true,
		Addresses:    addresses,
		FinalAddress: fmt.Sprintf("0x%x", current),
		ValueHex:     read.DataHex,
	}
}

// SnapshotMemory returns a raw hex snapshot of a region
func (a *App) SnapshotMemory(pid uint32, addressValue string, size uint32) *MemoryData {
	return a.ReadMemory(pid, addressValue, size)
}

// MemoryDiff compares two hex snapshots byte-for-byte
func (a *App) MemoryDiff(beforeHex string, afterHex string) *MemoryDiffResult {
	before, err := hex.DecodeString(strings.ReplaceAll(strings.TrimSpace(beforeHex), " ", ""))
	if err != nil {
		return &MemoryDiffResult{}
	}
	after, err := hex.DecodeString(strings.ReplaceAll(strings.TrimSpace(afterHex), " ", ""))
	if err != nil {
		return &MemoryDiffResult{}
	}
	limit := len(before)
	if len(after) < limit {
		limit = len(after)
	}
	diffs := make([]MemoryDifference, 0)
	for i := 0; i < limit; i++ {
		if before[i] != after[i] {
			diffs = append(diffs, MemoryDifference{Offset: i, Before: before[i], After: after[i]})
		}
	}
	for i := limit; i < len(before); i++ {
		diffs = append(diffs, MemoryDifference{Offset: i, Before: before[i], After: 0})
	}
	for i := limit; i < len(after); i++ {
		diffs = append(diffs, MemoryDifference{Offset: i, Before: 0, After: after[i]})
	}
	return &MemoryDiffResult{Success: true, Differences: diffs, Count: len(diffs)}
}

// memory undo tracking
var (
	memUndoMu      sync.Mutex
	memUndoPid     uint32
	memUndoAddress uintptr
	memUndoData    []byte
)

// UndoWrite restores the bytes captured before the last WriteMemory call
func (a *App) UndoWrite() *MemoryWriteResult {
	memUndoMu.Lock()
	pid, address, data := memUndoPid, memUndoAddress, memUndoData
	memUndoMu.Unlock()
	if data == nil {
		return &MemoryWriteResult{Error: "No memory write to undo"}
	}
	handle, err := windows.OpenProcess(processVMWrite|processVMOperation, false, pid)
	if err != nil {
		return &MemoryWriteResult{Error: err.Error()}
	}
	defer windows.CloseHandle(handle)
	var written uintptr
	if err := windows.WriteProcessMemory(handle, address, &data[0], uintptr(len(data)), &written); err != nil {
		return &MemoryWriteResult{Error: err.Error()}
	}
	return &MemoryWriteResult{Success: true, Address: fmt.Sprintf("0x%x", address), Written: int(written)}
}

func captureUndo(pid uint32, address uintptr, size int) {
	handle, err := windows.OpenProcess(processVMRead, false, pid)
	if err != nil {
		return
	}
	defer windows.CloseHandle(handle)
	buffer := make([]byte, size)
	var read uintptr
	if err := windows.ReadProcessMemory(handle, address, &buffer[0], uintptr(size), &read); err == nil && read == uintptr(size) {
		memUndoMu.Lock()
		memUndoPid = pid
		memUndoAddress = address
		memUndoData = append([]byte(nil), buffer...)
		memUndoMu.Unlock()
	}
}

// InjectDLL loads a DLL into a target process via CreateRemoteThread(LoadLibraryW)
func (a *App) InjectDLL(pid uint32, dllPath string) *InjectionResult {
	handle, err := windows.OpenProcess(0x1F0FFF, false, pid) // PROCESS_ALL_ACCESS
	if err != nil {
		return &InjectionResult{Error: err.Error()}
	}
	defer windows.CloseHandle(handle)

	utf16Path, err := windows.UTF16FromString(dllPath)
	if err != nil {
		return &InjectionResult{Error: err.Error()}
	}
	size := len(utf16Path) * 2

	allocAddr, _, errno := procVirtualAllocEx.Call(uintptr(handle), 0, uintptr(size), windows.MEM_COMMIT|windows.MEM_RESERVE, windows.PAGE_READWRITE)
	if allocAddr == 0 {
		return &InjectionResult{Error: fmt.Sprintf("VirtualAllocEx failed: %v", errno)}
	}
	var written uintptr
	if err := windows.WriteProcessMemory(handle, allocAddr, (*byte)(unsafe.Pointer(&utf16Path[0])), uintptr(size), &written); err != nil {
		return &InjectionResult{Error: err.Error()}
	}

	kernel32Name, _ := syscall.UTF16PtrFromString("kernel32.dll")
	kernel32, _, _ := procGetModuleHandleW.Call(uintptr(unsafe.Pointer(kernel32Name)))
	if kernel32 == 0 {
		return &InjectionResult{Error: "cannot locate kernel32.dll"}
	}
	loadLibraryName, _ := syscall.BytePtrFromString("LoadLibraryW")
	loadLibraryW, _, _ := procGetProcAddress.Call(kernel32, uintptr(unsafe.Pointer(loadLibraryName)))
	if loadLibraryW == 0 {
		return &InjectionResult{Error: "cannot locate LoadLibraryW"}
	}

	thread, _, _ := procCreateRemoteThread.Call(uintptr(handle), 0, 0, loadLibraryW, allocAddr, 0, 0)
	if thread == 0 {
		return &InjectionResult{Error: "CreateRemoteThread failed"}
	}
	windows.WaitForSingleObject(windows.Handle(thread), 0xFFFFFFFF)
	windows.CloseHandle(windows.Handle(thread))
	procVirtualFreeEx.Call(uintptr(handle), allocAddr, 0, windows.MEM_RELEASE)

	a.mcp.Log("ui", "inject_dll", fmt.Sprintf("pid=%d %s", pid, dllPath), true)
	return &InjectionResult{Success: true, Address: fmt.Sprintf("0x%x", allocAddr)}
}
