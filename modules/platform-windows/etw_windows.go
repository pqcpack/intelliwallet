//go:build windows

package platformwindows

import (
	"fmt"
	"sync/atomic"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	advapi32DLL      = windows.NewLazySystemDLL("advapi32.dll")
	procStartTraceW  = advapi32DLL.NewProc("StartTraceW")
	procControlTrace = advapi32DLL.NewProc("ControlTraceW")
)

const (
	etwSessionName         = "FSWatchAgentETWSession"
	eventTraceControlStop  = 1
	wnodeFlagTracedGUID    = 0x00020000
	eventTraceRealTimeMode = 0x00000100
)

type eventTraceProperties struct {
	Wnode               wnodeHeader
	BufferSize          uint32
	MinimumBuffers      uint32
	MaximumBuffers      uint32
	MaximumFileSize     uint32
	LogFileMode         uint32
	FlushTimer          uint32
	EnableFlags         uint32
	AgeLimit            int32
	NumberOfBuffers     uint32
	FreeBuffers         uint32
	EventsLost          uint32
	BuffersWritten      uint32
	LogBuffersLost      uint32
	RealTimeBuffersLost uint32
	LoggerThreadID      uintptr
	LogFileNameOffset   uint32
	LoggerNameOffset    uint32
}

type wnodeHeader struct {
	BufferSize        uint32
	ProviderID        uint32
	HistoricalContext uint64
	TimeStamp         int64
	Guid              windows.GUID
	ClientContext     uint32
	Flags             uint32
}

// ETWSessionController manages a real-time ETW trace session for supplementary
// Microsoft-Windows-SMBServer / Kernel-File session diagnostics when enabled.
type ETWSessionController struct {
	handle atomic.Uint64
}

// Start attempts to start a real-time ETW trace session; returns diagnostic error if unprivileged.
func (e *ETWSessionController) Start() error {
	if procStartTraceW.Find() != nil {
		return fmt.Errorf("advapi32 StartTraceW unavailable")
	}
	nameU16, err := windows.UTF16FromString(etwSessionName)
	if err != nil {
		return err
	}
	propSize := uint32(unsafe.Sizeof(eventTraceProperties{}))
	totalSize := propSize + uint32(len(nameU16)*2)
	buf := make([]byte, totalSize)

	props := (*eventTraceProperties)(unsafe.Pointer(&buf[0]))
	props.Wnode.BufferSize = totalSize
	props.Wnode.Flags = wnodeFlagTracedGUID
	props.Wnode.ClientContext = 1 // QPC
	props.LogFileMode = eventTraceRealTimeMode
	props.LoggerNameOffset = propSize
	copy(buf[propSize:], unsafe.Slice((*byte)(unsafe.Pointer(&nameU16[0])), len(nameU16)*2))

	var traceHandle uint64
	r1, _, _ := procStartTraceW.Call(
		uintptr(unsafe.Pointer(&traceHandle)),
		uintptr(unsafe.Pointer(&nameU16[0])),
		uintptr(unsafe.Pointer(&buf[0])),
	)
	if r1 != 0 && r1 != uintptr(windows.ERROR_ALREADY_EXISTS) {
		return fmt.Errorf("StartTraceW error=%d", r1)
	}
	e.handle.Store(traceHandle)
	return nil
}

// Stop stops the ETW trace session cleanly if active.
func (e *ETWSessionController) Stop() {
	h := e.handle.Swap(0)
	if h == 0 || procControlTrace.Find() != nil {
		return
	}
	nameU16, err := windows.UTF16FromString(etwSessionName)
	if err != nil {
		return
	}
	propSize := uint32(unsafe.Sizeof(eventTraceProperties{}))
	buf := make([]byte, propSize+uint32(len(nameU16)*2))
	props := (*eventTraceProperties)(unsafe.Pointer(&buf[0]))
	props.Wnode.BufferSize = uint32(len(buf))
	props.LoggerNameOffset = propSize
	_, _, _ = procControlTrace.Call(uintptr(h), uintptr(unsafe.Pointer(&nameU16[0])), uintptr(unsafe.Pointer(&buf[0])), eventTraceControlStop)
}
