package platformlinux

import (
	"bufio"
	"encoding/hex"
	"io"
	"path"
	"strconv"
	"strings"
	"time"

	"github.com/fswatch-agent/contracts"
)

// AuditGroup holds correlated records sharing one Linux audit serial msg=audit(ts:serial).
type AuditGroup struct {
	Serial     string
	Timestamp  time.Time
	SyscallNr  string
	Syscall    string
	Success    string
	ExitCode   int64
	PID        uint32
	PPID       uint32
	UID        uint32
	GID        uint32
	EUID       uint32
	EGID       uint32
	AUID       uint32
	SessionID  string
	Terminal   string
	Comm       string
	Exe        string
	CWD        string
	Paths      []string
	Addr       string
	Acct       string
	RecordType string
}

// AuditParser parses multi-line Linux Audit log streams (`audit.log`) into correlated events.
type AuditParser struct {
	groups      map[string]*AuditGroup
	order       []string
	sshSessions map[string]sshAuditEntry // key: auid/session or acct
}

type sshAuditEntry struct {
	Addr     string
	Terminal string
	User     string
	Time     time.Time
}

// NewAuditParser constructs a stateful multi-line audit record correlator.
func NewAuditParser() *AuditParser {
	return &AuditParser{
		groups:      make(map[string]*AuditGroup),
		sshSessions: make(map[string]sshAuditEntry),
	}
}

// ParseReader consumes lines from r and emits correlated filesystem or login events.
func (p *AuditParser) ParseReader(r io.Reader) ([]contracts.Event, error) {
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		p.FeedLine(sc.Text())
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	return p.Flush(), nil
}

// FeedLine ingests one raw line from /var/log/audit/audit.log.
func (p *AuditParser) FeedLine(line string) {
	fields := parseAuditFields(line)
	recType := fields["type"]
	serial, ts := parseAuditMsgHeader(fields["msg"])
	if serial == "" {
		return
	}

	if recType == "USER_LOGIN" || recType == "CRED_ACQ" || recType == "USER_AUTH" {
		addr := cleanAuditValue(fields["addr"])
		term := cleanAuditValue(fields["terminal"])
		acct := cleanAuditValue(fields["acct"])
		ses := cleanAuditValue(fields["ses"])
		if addr != "" && addr != "?" && addr != "127.0.0.1" && addr != "::1" {
			entry := sshAuditEntry{Addr: addr, Terminal: term, User: acct, Time: ts}
			if ses != "" && ses != "4294967295" {
				p.sshSessions["ses:"+ses] = entry
			}
			if acct != "" {
				p.sshSessions["acct:"+acct] = entry
			}
		}
		return
	}

	g, ok := p.groups[serial]
	if !ok {
		g = &AuditGroup{Serial: serial, Timestamp: ts}
		p.groups[serial] = g
		p.order = append(p.order, serial)
	}

	switch recType {
	case "SYSCALL":
		g.RecordType = "SYSCALL"
		g.SyscallNr = fields["syscall"]
		g.Syscall = normalizeSyscallName(fields["SYSCALL"], g.SyscallNr)
		g.Success = fields["success"]
		g.ExitCode, _ = strconv.ParseInt(fields["exit"], 10, 64)
		g.PID = uint32(parseUintOrZero(fields["pid"]))
		g.PPID = uint32(parseUintOrZero(fields["ppid"]))
		g.UID = uint32(parseUintOrZero(fields["uid"]))
		g.GID = uint32(parseUintOrZero(fields["gid"]))
		g.EUID = uint32(parseUintOrZero(fields["euid"]))
		g.EGID = uint32(parseUintOrZero(fields["egid"]))
		g.AUID = uint32(parseUintOrZero(fields["auid"]))
		g.SessionID = fields["ses"]
		g.Terminal = cleanAuditValue(fields["tty"])
		g.Comm = cleanAuditValue(fields["comm"])
		g.Exe = cleanAuditValue(fields["exe"])
		g.Acct = cleanAuditValue(fields["AUID"])
	case "CWD":
		g.CWD = cleanAuditValue(fields["cwd"])
	case "PATH":
		name := cleanAuditValue(fields["name"])
		if name != "" && name != "(null)" {
			g.Paths = append(g.Paths, name)
		}
	}
}

// Flush materializes all buffered audit groups into contracts.Event values.
func (p *AuditParser) Flush() []contracts.Event {
	var out []contracts.Event
	for _, serial := range p.order {
		g := p.groups[serial]
		if g == nil || g.Syscall == "" || len(g.Paths) == 0 {
			continue
		}
		ev := p.groupToEvent(g)
		out = append(out, ev)
	}
	p.groups = make(map[string]*AuditGroup)
	p.order = nil
	return out
}

func (p *AuditParser) groupToEvent(g *AuditGroup) contracts.Event {
	op := auditSyscallToOp(g.Syscall)
	curPath := resolveAuditPath(g.CWD, g.Paths[0])
	oldPath := ""
	newPath := ""
	if (op == contracts.OpFileRename || op == contracts.OpHardlinkCreate || op == contracts.OpSymlinkCreate) && len(g.Paths) >= 2 {
		oldPath = resolveAuditPath(g.CWD, g.Paths[0])
		newPath = resolveAuditPath(g.CWD, g.Paths[1])
		curPath = newPath
		if op == contracts.OpFileRename && path.Dir(oldPath) != path.Dir(newPath) {
			op = contracts.OpFileMove
		}
	}

	outcome := contracts.OutcomeCompleted
	var denial string
	var statusName string
	if strings.EqualFold(g.Success, "no") || g.ExitCode < 0 {
		out, st, reason := classifyErrno(g.ExitCode)
		outcome = out
		statusName = st.Name
		denial = reason
	} else if op == contracts.OpFileOpen || op == contracts.OpFileRead {
		outcome = contracts.OutcomeAllowed
		statusName = "OK"
	} else {
		statusName = "OK"
	}

	uid := g.UID
	gid := g.GID
	euid := g.EUID
	egid := g.EGID

	sess := contracts.SessionContext{
		SessionID: g.SessionID,
		LogonID:   strconv.FormatUint(uint64(g.AUID), 10),
		Terminal:  g.Terminal,
		Protocol:  contracts.AuthInteractive,
	}
	authType := contracts.AuthInteractive
	if entry, ok := p.sshSessions["ses:"+g.SessionID]; ok {
		sess.Correlated = true
		sess.Protocol = contracts.AuthSSH
		sess.RemoteIP = entry.Addr
		sess.LoginUsername = entry.User
		sess.AuthTime = entry.Time
		if entry.Terminal != "" {
			sess.Terminal = entry.Terminal
		}
		authType = contracts.AuthSSH
	}

	ts := g.Timestamp
	if ts.IsZero() {
		ts = time.Now().UTC()
	}
	resTS := ts

	return contracts.Event{
		CorrelationID: "audit-" + g.Serial,
		SourceBackend: "linux-audit",
		SourceEventID: g.Serial,
		EventPhase:    contracts.PhaseResult,
		Operation:     op,
		ObjectType:    contracts.ObjectFile,
		CurrentPath:   curPath,
		OldPath:       oldPath,
		NewPath:       newPath,
		Actor: contracts.Actor{
			Username:     g.Acct,
			UID:          &uid,
			GID:          &gid,
			EffectiveUID: &euid,
			EffectiveGID: &egid,
			AuthType:     authType,
		},
		Process: contracts.ProcessIdentity{
			PID:        g.PID,
			PPID:       g.PPID,
			Executable: g.Exe,
		},
		Session:   sess,
		Attempted: true,
		Outcome:   outcome,
		NativeStatus: contracts.NativeStatusInfo{
			System: "errno",
			Code:   g.ExitCode,
			Name:   statusName,
			Raw:    strconv.FormatInt(g.ExitCode, 10),
		},
		DenialReason:        denial,
		AttemptTimestamp:    ts,
		ResultTimestamp:     &resTS,
		CollectionTimestamp: time.Now().UTC(),
		ObservedDirectly:    true,
	}
}

func parseAuditFields(line string) map[string]string {
	m := make(map[string]string)
	i := 0
	n := len(line)
	for i < n {
		for i < n && line[i] == ' ' {
			i++
		}
		if i >= n {
			break
		}
		eq := strings.IndexByte(line[i:], '=')
		if eq < 0 {
			break
		}
		key := line[i : i+eq]
		valStart := i + eq + 1
		if valStart >= n {
			m[key] = ""
			break
		}
		if line[valStart] == '"' {
			end := strings.IndexByte(line[valStart+1:], '"')
			if end >= 0 {
				m[key] = line[valStart+1 : valStart+1+end]
				i = valStart + 1 + end + 1
				continue
			}
		}
		if line[valStart] == '\'' {
			end := strings.IndexByte(line[valStart+1:], '\'')
			if end >= 0 {
				inner := line[valStart+1 : valStart+1+end]
				if _, exists := m[key]; !exists {
					m[key] = inner
				}
				// Unpack inner key=value tokens from audit msg='...' envelopes (without overwriting outer msg/type).
				for k, v := range parseAuditFields(inner) {
					if _, exists := m[k]; !exists {
						m[k] = v
					}
				}
				i = valStart + 1 + end + 1
				continue
			}
		}
		if strings.HasPrefix(line[valStart:], "audit(") {
			end := strings.IndexByte(line[valStart:], ')')
			if end >= 0 {
				sp := strings.IndexByte(line[valStart+end:], ' ')
				if sp >= 0 {
					m[key] = line[valStart : valStart+end+sp]
					i = valStart + end + sp
				} else {
					m[key] = line[valStart:]
					i = n
				}
				continue
			}
		}
		sp := strings.IndexByte(line[valStart:], ' ')
		if sp < 0 {
			m[key] = line[valStart:]
			break
		}
		m[key] = line[valStart : valStart+sp]
		i = valStart + sp
	}
	return m
}

func parseAuditMsgHeader(msg string) (string, time.Time) {
	start := strings.Index(msg, "audit(")
	end := strings.Index(msg, ")")
	if start < 0 || end <= start+6 {
		return "", time.Time{}
	}
	inner := msg[start+6 : end]
	parts := strings.SplitN(inner, ":", 2)
	if len(parts) != 2 {
		return inner, time.Time{}
	}
	secFloat, err := strconv.ParseFloat(parts[0], 64)
	var ts time.Time
	if err == nil {
		sec := int64(secFloat)
		nsec := int64((secFloat - float64(sec)) * 1e9)
		ts = time.Unix(sec, nsec).UTC()
	}
	return parts[1], ts
}

func cleanAuditValue(v string) string {
	v = strings.Trim(v, `"`)
	if v == "" || v == "(none)" {
		return ""
	}
	if len(v) >= 4 && len(v)%2 == 0 && isHex(v) {
		if b, err := hex.DecodeString(v); err == nil {
			return strings.TrimRight(string(b), "\x00")
		}
	}
	return v
}

func isHex(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
			return false
		}
	}
	return true
}

func normalizeSyscallName(sym, nr string) string {
	if sym != "" {
		return strings.ToLower(sym)
	}
	switch nr {
	case "257", "2":
		return "openat"
	case "263", "87":
		return "unlinkat"
	case "316", "264", "82":
		return "renameat2"
	case "268", "90":
		return "fchmodat"
	case "260", "92":
		return "fchownat"
	case "59":
		return "execve"
	case "217", "78":
		return "getdents64"
	case "258", "83":
		return "mkdirat"
	case "84":
		return "rmdir"
	case "76", "77":
		return "truncate"
	default:
		return nr
	}
}

func auditSyscallToOp(sys string) contracts.Operation {
	switch sys {
	case "open", "openat", "openat2":
		return contracts.OpFileOpen
	case "execve", "execveat":
		return contracts.OpFileExecute
	case "getdents", "getdents64":
		return contracts.OpDirectoryList
	case "unlink", "unlinkat":
		return contracts.OpFileDelete
	case "rmdir":
		return contracts.OpDirectoryDelete
	case "mkdir", "mkdirat":
		return contracts.OpDirectoryCreate
	case "rename", "renameat", "renameat2":
		return contracts.OpFileRename
	case "chmod", "fchmod", "fchmodat":
		return contracts.OpPermissionChange
	case "chown", "fchown", "lchown", "fchownat":
		return contracts.OpOwnerChange
	case "setxattr", "lsetxattr", "fsetxattr", "removexattr":
		return contracts.OpExtendedAttributeChange
	case "symlink", "symlinkat":
		return contracts.OpSymlinkCreate
	case "link", "linkat":
		return contracts.OpHardlinkCreate
	case "truncate", "ftruncate":
		return contracts.OpFileTruncate
	default:
		return contracts.OpFileOpen
	}
}

func resolveAuditPath(cwd, target string) string {
	if strings.HasPrefix(target, "/") {
		return path.Clean(target)
	}
	if cwd == "" {
		return path.Clean(target)
	}
	return path.Clean(cwd + "/" + target)
}

func parseUintOrZero(s string) uint64 {
	v, _ := strconv.ParseUint(strings.TrimSpace(s), 10, 64)
	return v
}
