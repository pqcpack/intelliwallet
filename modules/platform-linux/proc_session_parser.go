package platformlinux

import (
	"bytes"
	"encoding/binary"
	"net"
	"strconv"
	"strings"
	"time"
)

// ProcStatFields holds parsed fields from /proc/<pid>/stat.
type ProcStatFields struct {
	PPID       uint32
	StartTicks uint64
}

// ParseProcStat parses /proc/<pid>/stat handling process names containing spaces/parentheses.
func ParseProcStat(content string) (ProcStatFields, bool) {
	rparen := strings.LastIndexByte(content, ')')
	if rparen < 0 || rparen+2 >= len(content) {
		return ProcStatFields{}, false
	}
	fields := strings.Fields(content[rparen+2:])
	// fields[0]=state, [1]=ppid, ..., [19]=starttime (index 21 in full 0-based /proc/stat)
	if len(fields) < 20 {
		return ProcStatFields{}, false
	}
	ppid, err1 := strconv.ParseUint(fields[1], 10, 32)
	start, err2 := strconv.ParseUint(fields[19], 10, 64)
	if err1 != nil || err2 != nil {
		return ProcStatFields{}, false
	}
	return ProcStatFields{PPID: uint32(ppid), StartTicks: start}, true
}

// ParseSystemdService extracts a systemd unit name from /proc/<pid>/cgroup if running inside a service slice.
func ParseSystemdService(cgroupContent string) string {
	for _, line := range strings.Split(cgroupContent, "\n") {
		idx := strings.LastIndex(line, "/")
		if idx < 0 {
			continue
		}
		seg := strings.TrimSpace(line[idx+1:])
		if strings.HasSuffix(seg, ".service") {
			return seg
		}
	}
	return ""
}

// ParseSSHConnection parses an SSH_CONNECTION="<client_ip> <client_port> <srv_ip> <srv_port>" value.
func ParseSSHConnection(val string) (remoteIP string, remotePort uint16, ok bool) {
	fields := strings.Fields(strings.TrimSpace(val))
	if len(fields) < 2 {
		return "", 0, false
	}
	ip := net.ParseIP(fields[0])
	if ip == nil {
		return "", 0, false
	}
	p, err := strconv.ParseUint(fields[1], 10, 16)
	if err != nil {
		return ip.String(), 0, true
	}
	return ip.String(), uint16(p), true
}

// UTMPRecord represents relevant fields extracted from Linux utmp/wtmp 384-byte x86_64 records.
type UTMPRecord struct {
	Type     int32
	PID      uint32
	Line     string
	User     string
	Host     string
	RemoteIP string
	Time     time.Time
}

const utmpStructSize = 384

// ParseUTMPRecords decodes binary Linux utmp/wtmp entries (user_process type=7).
func ParseUTMPRecords(raw []byte) []UTMPRecord {
	var out []UTMPRecord
	for off := 0; off+utmpStructSize <= len(raw); off += utmpStructSize {
		rec := raw[off : off+utmpStructSize]
		utType := int32(binary.LittleEndian.Uint32(rec[0:4]))
		if utType != 7 { // USER_PROCESS
			continue
		}
		pid := binary.LittleEndian.Uint32(rec[4:8])
		line := cString(rec[8:40])
		user := cString(rec[44:76])
		host := cString(rec[76:332])
		sec := int64(binary.LittleEndian.Uint32(rec[340:344]))
		usec := int64(binary.LittleEndian.Uint32(rec[344:348]))

		var ipStr string
		addrV4 := net.IP(rec[348:352])
		addrV6 := net.IP(rec[348:364])
		if !bytes.Equal(rec[352:364], make([]byte, 12)) {
			ipStr = addrV6.String()
		} else if !addrV4.IsUnspecified() {
			ipStr = addrV4.String()
		}

		out = append(out, UTMPRecord{
			Type:     utType,
			PID:      pid,
			Line:     line,
			User:     user,
			Host:     host,
			RemoteIP: ipStr,
			Time:     time.Unix(sec, usec*1000).UTC(),
		})
	}
	return out
}
