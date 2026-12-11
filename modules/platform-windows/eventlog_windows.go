//go:build windows

package platformwindows

import (
	"context"
	"fmt"
	"net"
	"strconv"
	"sync"
	"time"
	"unsafe"

	"github.com/fswatch-agent/contracts"
	"golang.org/x/sys/windows"
)

var (
	wevtapiDLL       = windows.NewLazySystemDLL("wevtapi.dll")
	procEvtQuery     = wevtapiDLL.NewProc("EvtQuery")
	procEvtNext      = wevtapiDLL.NewProc("EvtNext")
	procEvtRender    = wevtapiDLL.NewProc("EvtRender")
	procEvtClose     = wevtapiDLL.NewProc("EvtClose")
	wtsapi32DLL      = windows.NewLazySystemDLL("wtsapi32.dll")
	procWTSEnumQuery = wtsapi32DLL.NewProc("WTSQuerySessionInformationW")
	procWTSFreeMem   = wtsapi32DLL.NewProc("WTSFreeMemory")
)

// WinProcessResolver enriches executable paths, PPID, start time, and SID names using Win32 APIs.
type WinProcessResolver struct {
	mu       sync.Mutex
	procInfo map[uint32]winProcCache
	sidCache map[string]string
}

type winProcCache struct {
	exe       string
	ppid      uint32
	startTime time.Time
	expiresAt time.Time
}

// NewWinProcessResolver initializes a bounded Win32 process/SID cache.
func NewWinProcessResolver() *WinProcessResolver {
	return &WinProcessResolver{
		procInfo: make(map[uint32]winProcCache),
		sidCache: make(map[string]string),
	}
}

// Enrich resolves process executable, PPID, creation time, and SID-to-account name.
func (r *WinProcessResolver) Enrich(ev *contracts.Event) {
	if ev == nil {
		return
	}
	if ev.Actor.Username == "" && ev.Actor.WindowsSID != "" {
		ev.Actor.Username = r.resolveSID(ev.Actor.WindowsSID)
	}
	if ev.Process.PID == 0 {
		return
	}
	info := r.lookupProcess(ev.Process.PID)
	if info.exe != "" {
		ev.Process.Executable = info.exe
	}
	if info.ppid != 0 {
		ev.Process.PPID = info.ppid
	}
	if !info.startTime.IsZero() {
		ev.Process.StartTime = info.startTime
	}
	if ev.Session.SessionID != "" && ev.Session.RemoteIP == "" {
		if sid, err := strconv.ParseUint(ev.Session.SessionID, 10, 32); err == nil && sid > 0 {
			if ip, isRDP := QueryWTSSessionClientIP(uint32(sid)); isRDP && ip != "" {
				ev.Session.Correlated = true
				ev.Session.Protocol = contracts.AuthRDP
				ev.Session.RemoteIP = ip
				ev.Actor.AuthType = contracts.AuthRDP
				ev.Actor.Type = contracts.ActorRemoteUser
			}
		}
	}
}

type wtsClientAddress struct {
	AddressFamily uint32
	Address       [20]byte
}

// QueryWTSSessionClientIP resolves RDP client IP via WTSQuerySessionInformationW when protocol=RDP.
func QueryWTSSessionClientIP(sessionID uint32) (ip string, isRDP bool) {
	if procWTSEnumQuery.Find() != nil {
		return "", false
	}
	// WTSClientProtocolType = 16 (2 = RDP)
	var protoPtr *uint16
	var protoBytes uint32
	r1, _, _ := procWTSEnumQuery.Call(0, uintptr(sessionID), 16, uintptr(unsafe.Pointer(&protoPtr)), uintptr(unsafe.Pointer(&protoBytes)))
	if r1 == 0 || protoPtr == nil {
		return "", false
	}
	protoType := *protoPtr
	procWTSFreeMem.Call(uintptr(unsafe.Pointer(protoPtr)))
	if protoType != 2 {
		return "", false
	}
	// WTSClientAddress = 14
	var ca *wtsClientAddress
	var addrBytes uint32
	r2, _, _ := procWTSEnumQuery.Call(0, uintptr(sessionID), 14, uintptr(unsafe.Pointer(&ca)), uintptr(unsafe.Pointer(&addrBytes)))
	if r2 == 0 || ca == nil {
		return "", true
	}
	defer procWTSFreeMem.Call(uintptr(unsafe.Pointer(ca)))
	if ca.AddressFamily == windows.AF_INET && addrBytes >= 8 {
		return net.IPv4(ca.Address[2], ca.Address[3], ca.Address[4], ca.Address[5]).String(), true
	}
	if ca.AddressFamily == windows.AF_INET6 && addrBytes >= 20 {
		return net.IP(ca.Address[2:18]).String(), true
	}
	return "", true
}

func (r *WinProcessResolver) resolveSID(sidStr string) string {
	r.mu.Lock()
	if name, ok := r.sidCache[sidStr]; ok {
		r.mu.Unlock()
		return name
	}
	r.mu.Unlock()

	sid, err := windows.StringToSid(sidStr)
	if err != nil {
		return ""
	}
	var nameLen, domLen, use uint32 = 256, 256, 0
	nameBuf := make([]uint16, nameLen)
	domBuf := make([]uint16, domLen)
	err = windows.LookupAccountSid(nil, sid, &nameBuf[0], &nameLen, &domBuf[0], &domLen, &use)
	if err != nil {
		return ""
	}
	name := windows.UTF16ToString(nameBuf[:nameLen])
	dom := windows.UTF16ToString(domBuf[:domLen])
	full := name
	if dom != "" {
		full = dom + `\` + name
	}
	r.mu.Lock()
	if len(r.sidCache) > 4096 {
		r.sidCache = make(map[string]string)
	}
	r.sidCache[sidStr] = full
	r.mu.Unlock()
	return full
}

func (r *WinProcessResolver) lookupProcess(pid uint32) winProcCache {
	now := time.Now()
	r.mu.Lock()
	if c, ok := r.procInfo[pid]; ok && c.expiresAt.After(now) {
		r.mu.Unlock()
		return c
	}
	r.mu.Unlock()

	out := winProcCache{expiresAt: now.Add(30 * time.Second)}
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err == nil {
		defer windows.CloseHandle(h)
		var buf [512]uint16
		sz := uint32(len(buf))
		if windows.QueryFullProcessImageName(h, 0, &buf[0], &sz) == nil && sz > 0 {
			out.exe = windows.UTF16ToString(buf[:sz])
		}
		var ct, et, kt, ut windows.Filetime
		if windows.GetProcessTimes(h, &ct, &et, &kt, &ut) == nil {
			ft := (int64(ct.HighDateTime) << 32) | int64(ct.LowDateTime)
			out.startTime = filetimeToTime(ft)
		}
		var pbi windows.PROCESS_BASIC_INFORMATION
		var retLen uint32
		if windows.NtQueryInformationProcess(h, windows.ProcessBasicInformation, unsafe.Pointer(&pbi), uint32(unsafe.Sizeof(pbi)), &retLen) == nil {
			out.ppid = uint32(pbi.InheritedFromUniqueProcessId)
		}
	}

	r.mu.Lock()
	if len(r.procInfo) > 4096 {
		r.procInfo = make(map[uint32]winProcCache)
	}
	r.procInfo[pid] = out
	r.mu.Unlock()
	return out
}

// DiscoverSystemVolumes enumerates A:\ through Z:\ DOS drives to NT device paths.
func DiscoverSystemVolumes() *VolumeMapper {
	vm := NewVolumeMapper(nil)
	var target [260]uint16
	for ch := byte('A'); ch <= 'Z'; ch++ {
		drive := string([]byte{ch, ':'})
		dPtr, err := windows.UTF16PtrFromString(drive)
		if err != nil {
			continue
		}
		n, err := windows.QueryDosDevice(dPtr, &target[0], uint32(len(target)))
		if err == nil && n > 0 {
			ntDev := windows.UTF16ToString(target[:n])
			if ntDev != "" {
				vm.Register(ntDev, drive)
			}
		}
	}
	return vm
}

// SecurityEventLogWatcher polls the Windows Security Event Log for logon/RDP/SMB events
// (4624, 4625, 5140, 5145, 4663, 4670) to enrich LogonID -> RemoteIP attribution.
type SecurityEventLogWatcher struct {
	cache     *AttributionCache
	lastQuery time.Time
}

// NewSecurityEventLogWatcher creates a Windows Security Event Log poller.
func NewSecurityEventLogWatcher(cache *AttributionCache) *SecurityEventLogWatcher {
	return &SecurityEventLogWatcher{
		cache:     cache,
		lastQuery: time.Now().UTC().Add(-5 * time.Minute),
	}
}

// Run periodically queries recent Security log events until ctx is cancelled.
func (w *SecurityEventLogWatcher) Run(ctx context.Context) {
	t := time.NewTicker(2 * time.Second)
	defer t.Stop()
	for {
		w.pollOnce()
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

func (w *SecurityEventLogWatcher) pollOnce() {
	if procEvtQuery.Find() != nil {
		return
	}
	since := w.lastQuery.UTC().Format("2006-01-02T15:04:05.000Z")
	query := fmt.Sprintf(`*[System[(EventID=4624 or EventID=4625 or EventID=5140 or EventID=5145 or EventID=4670) and TimeCreated[@SystemTime>='%s']]]`, since)
	chPtr, _ := windows.UTF16PtrFromString("Security")
	qPtr, _ := windows.UTF16PtrFromString(query)
	// EvtQueryChannelPath = 0x1
	hRes, _, _ := procEvtQuery.Call(0, uintptr(unsafe.Pointer(chPtr)), uintptr(unsafe.Pointer(qPtr)), 0x1)
	if hRes == 0 {
		return
	}
	defer procEvtClose.Call(hRes)

	var handles [32]uintptr
	var returned uint32
	for {
		r1, _, _ := procEvtNext.Call(hRes, uintptr(len(handles)), uintptr(unsafe.Pointer(&handles[0])), 500, 0, uintptr(unsafe.Pointer(&returned)))
		if r1 == 0 || returned == 0 {
			break
		}
		for i := uint32(0); i < returned; i++ {
			if xmlStr, ok := renderEventXML(handles[i]); ok {
				if rec, _, err := ParseWindowsSecurityEventXML(xmlStr); err == nil {
					w.cache.RecordLogon(rec)
					if rec.Timestamp.After(w.lastQuery) {
						w.lastQuery = rec.Timestamp
					}
				}
			}
			procEvtClose.Call(handles[i])
		}
	}
}

func renderEventXML(hEvent uintptr) (string, bool) {
	var buf [8192]uint16
	var used, propCount uint32
	// EvtRenderEventXml = 1
	r1, _, _ := procEvtRender.Call(0, hEvent, 1, uintptr(len(buf)*2), uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&used)), uintptr(unsafe.Pointer(&propCount)))
	if r1 == 0 {
		return "", false
	}
	chars := int(used / 2)
	if chars > len(buf) {
		chars = len(buf)
	}
	return windows.UTF16ToString(buf[:chars]), true
}
