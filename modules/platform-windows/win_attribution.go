package platformwindows

import (
	"encoding/xml"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/fswatch-agent/contracts"
)

// SecurityLogonRecord holds correlated Windows Security Event Log session data (4624/5140/5145).
type SecurityLogonRecord struct {
	EventID     int
	LogonID     string
	LogonType   int
	Username    string
	Domain      string
	UserSID     string
	RemoteIP    string
	RemotePort  uint16
	ShareName   string
	Workstation string
	ProcessName string
	Timestamp   time.Time
}

// AttributionCache correlates Minifilter SID/LogonID/SessionID/PID context against
// Security Event Log sessions (RDP, SMB, Interactive, Scheduled Task, Service).
// Crucial security invariant: SMB operations impersonate the remote client's LogonID/SID;
// this cache ensures SMB file activity is attributed to the SMB client user & IP, never SYSTEM.
type AttributionCache struct {
	mu      sync.RWMutex
	byLogon map[string]SecurityLogonRecord
	bySID   map[string]string
	ttl     time.Duration
}

// NewAttributionCache initializes a bounded correlation cache.
func NewAttributionCache(ttl time.Duration) *AttributionCache {
	if ttl <= 0 {
		ttl = 30 * time.Minute
	}
	return &AttributionCache{
		byLogon: make(map[string]SecurityLogonRecord),
		bySID:   make(map[string]string),
		ttl:     ttl,
	}
}

// RecordLogon stores a Security Event Log authentication/share session record keyed by normalized LogonID.
func (a *AttributionCache) RecordLogon(rec SecurityLogonRecord) {
	if rec.LogonID == "" {
		return
	}
	key := normalizeLUID(rec.LogonID)
	a.mu.Lock()
	defer a.mu.Unlock()
	if len(a.byLogon) > 16384 {
		a.byLogon = make(map[string]SecurityLogonRecord)
	}
	if prev, ok := a.byLogon[key]; ok {
		if rec.RemoteIP == "" {
			rec.RemoteIP = prev.RemoteIP
		}
		if rec.RemotePort == 0 {
			rec.RemotePort = prev.RemotePort
		}
		if rec.Username == "" {
			rec.Username = prev.Username
		}
		if rec.Domain == "" {
			rec.Domain = prev.Domain
		}
		if rec.LogonType == 0 {
			rec.LogonType = prev.LogonType
		}
	}
	a.byLogon[key] = rec
	if rec.UserSID != "" && rec.Username != "" {
		full := rec.Username
		if rec.Domain != "" && rec.Domain != "-" {
			full = rec.Domain + `\` + rec.Username
		}
		a.bySID[rec.UserSID] = full
	}
}

// EnrichEvent applies LogonID + Security Event Log session attribution (RDP/SMB/Service/ScheduledTask).
func (a *AttributionCache) EnrichEvent(ev *contracts.Event, wireFlags uint32) {
	if a == nil || ev == nil {
		return
	}
	key := normalizeLUID(ev.Session.LogonID)

	a.mu.RLock()
	rec, ok := a.byLogon[key]
	sidName := a.bySID[ev.Actor.WindowsSID]
	a.mu.RUnlock()

	if ev.Actor.Username == "" && sidName != "" {
		ev.Actor.Username = sidName
	}
	if ev.Actor.WindowsSID == "S-1-5-18" && wireFlags&winFlagImpersonating == 0 {
		ev.Actor.Username = `NT AUTHORITY\SYSTEM`
		ev.Actor.Type = contracts.ActorSystemProcess
		ev.Actor.AuthType = contracts.AuthSystem
	} else if ev.Actor.WindowsSID == "S-1-5-19" {
		ev.Actor.Username = `NT AUTHORITY\LOCAL SERVICE`
		ev.Actor.Type = contracts.ActorServiceAccount
		ev.Actor.AuthType = contracts.AuthService
	} else if ev.Actor.WindowsSID == "S-1-5-20" {
		ev.Actor.Username = `NT AUTHORITY\NETWORK SERVICE`
		ev.Actor.Type = contracts.ActorServiceAccount
		ev.Actor.AuthType = contracts.AuthService
	}

	if !ok {
		return
	}

	if rec.Username != "" && ev.Actor.Username == "" {
		if rec.Domain != "" && rec.Domain != "-" {
			ev.Actor.Username = rec.Domain + `\` + rec.Username
		} else {
			ev.Actor.Username = rec.Username
		}
	}

	switch {
	case rec.EventID == 5140 || rec.EventID == 5145 || (rec.LogonType == 3 && !strings.Contains(strings.ToLower(ev.Process.Executable), "wsmprovhost.exe")):
		// SMB / Network logon: attribute to remote user even if kernel thread runs under System PID 4.
		ev.Actor.AuthType = contracts.AuthSMB
		ev.Actor.Type = contracts.ActorRemoteUser
		ev.Session.Protocol = contracts.AuthSMB
		ev.Session.LoginUsername = ev.Actor.Username
		ev.Session.AuthTime = rec.Timestamp
		if ip := net.ParseIP(rec.RemoteIP); ip != nil {
			ev.Session.RemoteIP = ip.String()
			ev.Session.RemotePort = rec.RemotePort
			ev.Session.Correlated = true
		}
	case rec.LogonType == 8 || (rec.LogonType == 3 && strings.Contains(strings.ToLower(ev.Process.Executable), "wsmprovhost.exe")):
		ev.Actor.AuthType = contracts.AuthRemoteMgmt
		ev.Actor.Type = contracts.ActorRemoteUser
		ev.Session.Protocol = contracts.AuthRemoteMgmt
		ev.Session.LoginUsername = ev.Actor.Username
		ev.Session.AuthTime = rec.Timestamp
		if ip := net.ParseIP(rec.RemoteIP); ip != nil {
			ev.Session.RemoteIP = ip.String()
			ev.Session.RemotePort = rec.RemotePort
			ev.Session.Correlated = true
		}
	case rec.LogonType == 10:
		ev.Actor.AuthType = contracts.AuthRDP
		ev.Actor.Type = contracts.ActorRemoteUser
		ev.Session.Protocol = contracts.AuthRDP
		ev.Session.LoginUsername = ev.Actor.Username
		ev.Session.AuthTime = rec.Timestamp
		if ip := net.ParseIP(rec.RemoteIP); ip != nil {
			ev.Session.RemoteIP = ip.String()
			ev.Session.RemotePort = rec.RemotePort
			ev.Session.Correlated = true
		}
	case rec.LogonType == 5:
		ev.Actor.AuthType = contracts.AuthService
		ev.Actor.Type = contracts.ActorServiceAccount
		ev.Session.Protocol = contracts.AuthService
		if ev.Actor.ServiceIdentity == "" && ev.Process.Executable != "" {
			ev.Actor.ServiceIdentity = ev.Process.Executable
		}
	case rec.LogonType == 4:
		ev.Actor.AuthType = contracts.AuthScheduledTask
		ev.Actor.Type = contracts.ActorServiceAccount
		ev.Session.Protocol = contracts.AuthScheduledTask
		if ev.Actor.ServiceIdentity == "" {
			ev.Actor.ServiceIdentity = "TaskScheduler"
		}
	case rec.LogonType == 2 || rec.LogonType == 11:
		ev.Actor.AuthType = contracts.AuthInteractive
		ev.Actor.Type = contracts.ActorLocalUser
		ev.Session.Protocol = contracts.AuthInteractive
	}
}

type xmlEventEnvelope struct {
	System struct {
		EventID     int `xml:"EventID"`
		TimeCreated struct {
			SystemTime string `xml:"SystemTime,attr"`
		} `xml:"TimeCreated"`
	} `xml:"System"`
	EventData struct {
		Data []struct {
			Name  string `xml:"Name,attr"`
			Value string `xml:",chardata"`
		} `xml:"Data"`
	} `xml:"EventData"`
}

// ParseWindowsSecurityEventXML extracts LogonID, SID, Username, RemoteIP, Port, and ShareName
// from rendered Windows Security Event XML (4624, 4625, 4663, 4670, 5140, 5145).
func ParseWindowsSecurityEventXML(xmlText string) (SecurityLogonRecord, map[string]string, error) {
	var env xmlEventEnvelope
	if err := xml.Unmarshal([]byte(xmlText), &env); err != nil {
		return SecurityLogonRecord{}, nil, err
	}
	kv := make(map[string]string, len(env.EventData.Data))
	for _, d := range env.EventData.Data {
		kv[d.Name] = strings.TrimSpace(d.Value)
	}
	ts, _ := time.Parse(time.RFC3339Nano, env.System.TimeCreated.SystemTime)
	logonType, _ := strconv.Atoi(kv["LogonType"])
	port, _ := strconv.ParseUint(kv["IpPort"], 10, 16)

	logonID := kv["TargetLogonId"]
	if logonID == "" {
		logonID = kv["SubjectLogonId"]
	}
	user := kv["TargetUserName"]
	if user == "" {
		user = kv["SubjectUserName"]
	}
	domain := kv["TargetDomainName"]
	if domain == "" {
		domain = kv["SubjectDomainName"]
	}
	sid := kv["TargetUserSid"]
	if sid == "" {
		sid = kv["SubjectUserSid"]
	}
	ip := kv["IpAddress"]
	if ip == "-" || ip == "::1" || ip == "" {
		ip = ""
	}

	return SecurityLogonRecord{
		EventID:     env.System.EventID,
		LogonID:     normalizeLUID(logonID),
		LogonType:   logonType,
		Username:    user,
		Domain:      domain,
		UserSID:     sid,
		RemoteIP:    ip,
		RemotePort:  uint16(port),
		ShareName:   kv["ShareName"],
		Workstation: kv["WorkstationName"],
		ProcessName: kv["ProcessName"],
		Timestamp:   ts,
	}, kv, nil
}

// normalizeLUID accepts either "0x3e7", "0x0:000003e7", or "0x00000000000003e7" and returns lowercase canonical hex without leading zeros.
func normalizeLUID(raw string) string {
	s := strings.ToLower(strings.TrimSpace(raw))
	if s == "" {
		return ""
	}
	if strings.Contains(s, ":") {
		parts := strings.SplitN(strings.TrimPrefix(s, "0x"), ":", 2)
		if len(parts) == 2 {
			hi, err1 := strconv.ParseUint(parts[0], 16, 32)
			lo, err2 := strconv.ParseUint(parts[1], 16, 32)
			if err1 == nil && err2 == nil {
				return "0x" + strconv.FormatUint((hi<<32)|lo, 16)
			}
		}
	}
	val, err := strconv.ParseUint(strings.TrimPrefix(s, "0x"), 16, 64)
	if err != nil {
		return s
	}
	return "0x" + strconv.FormatUint(val, 16)
}
