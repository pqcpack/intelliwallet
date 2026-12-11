//go:build linux

package platformlinux

import (
	"fmt"
	"os"
	"os/user"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/fswatch-agent/contracts"
)

// ProcSessionResolver resolves Linux process executable, user, systemd service, and SSH origin
// with a bounded cache keyed by (pid, startTime) to prevent PID-reuse errors.
type ProcSessionResolver struct {
	mu       sync.Mutex
	uidCache map[uint32]string
	procInfo map[string]cachedProcInfo
	bootTime time.Time
}

type cachedProcInfo struct {
	exe       string
	ppid      uint32
	startTime time.Time
	service   string
	sshIP     string
	sshPort   uint16
	loginUID  string
	sessionID string
	expiresAt time.Time
}

// NewProcSessionResolver initializes a bounded resolver for Linux /proc and NSS metadata.
func NewProcSessionResolver() *ProcSessionResolver {
	return &ProcSessionResolver{
		uidCache: make(map[uint32]string),
		procInfo: make(map[string]cachedProcInfo),
		bootTime: detectLinuxBootTime(),
	}
}

// EnrichEvent populates username, executable, systemd service, and verified SSH remote session.
func (r *ProcSessionResolver) EnrichEvent(ev *contracts.Event) {
	if ev.Actor.Username == "" && ev.Actor.UID != nil {
		ev.Actor.Username = r.lookupUsername(*ev.Actor.UID)
	}
	if ev.Process.PID == 0 {
		return
	}

	info := r.lookupProc(ev.Process.PID)
	if info.exe != "" {
		ev.Process.Executable = info.exe
	}
	if ev.Process.PPID == 0 && info.ppid != 0 {
		ev.Process.PPID = info.ppid
	}
	if ev.Process.StartTime.IsZero() && !info.startTime.IsZero() {
		ev.Process.StartTime = info.startTime
	}
	if info.service != "" {
		ev.Actor.ServiceIdentity = info.service
		ev.Actor.AuthType = contracts.AuthService
		ev.Actor.Type = contracts.ActorServiceAccount
	}
	if info.loginUID != "" && ev.Session.LogonID == "" {
		ev.Session.LogonID = info.loginUID
	}
	if info.sessionID != "" && ev.Session.SessionID == "" {
		ev.Session.SessionID = info.sessionID
	}
	if info.sshIP != "" {
		ev.Session.Correlated = true
		ev.Session.Protocol = contracts.AuthSSH
		ev.Session.RemoteIP = info.sshIP
		ev.Session.RemotePort = info.sshPort
		ev.Session.LoginUsername = ev.Actor.Username
		ev.Actor.AuthType = contracts.AuthSSH
		ev.Actor.Type = contracts.ActorRemoteUser
	}
}

func (r *ProcSessionResolver) lookupUsername(uid uint32) string {
	r.mu.Lock()
	if name, ok := r.uidCache[uid]; ok {
		r.mu.Unlock()
		return name
	}
	r.mu.Unlock()

	name := strconv.FormatUint(uint64(uid), 10)
	if u, err := user.LookupId(name); err == nil && u.Username != "" {
		name = u.Username
	}
	r.mu.Lock()
	if len(r.uidCache) > 2048 {
		r.uidCache = make(map[uint32]string)
	}
	r.uidCache[uid] = name
	r.mu.Unlock()
	return name
}

func (r *ProcSessionResolver) lookupProc(pid uint32) cachedProcInfo {
	statRaw, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	var stat ProcStatFields
	var startTS time.Time
	if err == nil {
		if parsed, ok := ParseProcStat(string(statRaw)); ok {
			stat = parsed
			if !r.bootTime.IsZero() {
				startTS = r.bootTime.Add(time.Duration(parsed.StartTicks) * 10 * time.Millisecond)
			}
		}
	}

	cacheKey := fmt.Sprintf("%d:%d", pid, stat.StartTicks)
	now := time.Now()

	r.mu.Lock()
	if c, ok := r.procInfo[cacheKey]; ok && c.expiresAt.After(now) {
		r.mu.Unlock()
		return c
	}
	r.mu.Unlock()

	info := cachedProcInfo{
		ppid:      stat.PPID,
		startTime: startTS,
		expiresAt: now.Add(30 * time.Second),
	}
	if exe, err := os.Readlink(fmt.Sprintf("/proc/%d/exe", pid)); err == nil {
		info.exe = exe
	}
	if cg, err := os.ReadFile(fmt.Sprintf("/proc/%d/cgroup", pid)); err == nil {
		info.service = ParseSystemdService(string(cg))
	}
	if luid, err := os.ReadFile(fmt.Sprintf("/proc/%d/loginuid", pid)); err == nil {
		s := strings.TrimSpace(string(luid))
		if s != "" && s != "4294967295" {
			info.loginUID = s
		}
	}
	if sid, err := os.ReadFile(fmt.Sprintf("/proc/%d/sessionid", pid)); err == nil {
		s := strings.TrimSpace(string(sid))
		if s != "" && s != "4294967295" {
			info.sessionID = s
		}
	}
	if envRaw, err := os.ReadFile(fmt.Sprintf("/proc/%d/environ", pid)); err == nil {
		for _, kv := range strings.Split(string(envRaw), "\x00") {
			if strings.HasPrefix(kv, "SSH_CONNECTION=") {
				if ip, port, ok := ParseSSHConnection(strings.TrimPrefix(kv, "SSH_CONNECTION=")); ok {
					info.sshIP = ip
					info.sshPort = port
					break
				}
			}
		}
	}

	r.mu.Lock()
	if len(r.procInfo) > 4096 {
		r.procInfo = make(map[string]cachedProcInfo)
	}
	r.procInfo[cacheKey] = info
	r.mu.Unlock()
	return info
}

func detectLinuxBootTime() time.Time {
	raw, err := os.ReadFile("/proc/stat")
	if err != nil {
		return time.Time{}
	}
	for _, line := range strings.Split(string(raw), "\n") {
		if strings.HasPrefix(line, "btime ") {
			sec, err := strconv.ParseInt(strings.TrimSpace(strings.TrimPrefix(line, "btime ")), 10, 64)
			if err == nil {
				return time.Unix(sec, 0).UTC()
			}
		}
	}
	return time.Time{}
}
