//go:build windows

package main

import (
	"encoding/hex"
	"fmt"
	"os"
	"testing"
	"unsafe"
)

func TestSelfMemoryReadWriteScan(t *testing.T) {
	app := NewApp()
	pid := uint32(os.Getpid())

	if pid != app.CurrentPID() {
		t.Fatalf("CurrentPID = %d, want %d", app.CurrentPID(), pid)
	}

	processes := app.ListProcesses()
	if !processes.Success || len(processes.Processes) == 0 {
		t.Fatalf("process list = %+v", processes)
	}

	buffer := make([]byte, 32)
	for i := range buffer {
		buffer[i] = 0x41
	}
	address := fmt.Sprintf("0x%x", uintptr(unsafe.Pointer(&buffer[0])))

	read := app.ReadMemory(pid, address, uint32(len(buffer)))
	if !read.Success {
		t.Fatalf("read self memory failed: %s", read.Error)
	}
	decoded, err := hex.DecodeString(read.DataHex)
	if err != nil || len(decoded) < len(buffer) {
		t.Fatalf("decoded = %x err=%v", decoded, err)
	}
	for _, b := range decoded[:len(buffer)] {
		if b != 0x41 {
			t.Fatalf("unexpected byte %x", b)
		}
	}

	write := app.WriteMemory(pid, address, "42424242")
	if !write.Success || write.Written != 4 {
		t.Fatalf("write self memory = %+v", write)
	}
	if buffer[0] != 0x42 || buffer[1] != 0x42 || buffer[2] != 0x42 || buffer[3] != 0x42 {
		t.Fatalf("write did not affect local buffer: %x", buffer[:4])
	}

	scan := app.ScanMemory(pid, "42 42 42 42", 10)
	if !scan.Success {
		t.Fatalf("scan failed: %s", scan.Error)
	}
}
