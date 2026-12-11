package platformdarwin

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/fswatch-agent/contracts"
)

const (
	esMaxPath     = 512
	esMaxSigning  = 128
	esMaxTeam     = 32
	esMaxCDHash   = 65
	esMaxRemoteIP = 64
	esMaxUser     = 64
	ESWireSize    = 2032

	esPhaseAttempt = 1
	esPhaseResult  = 2

	esOpAuthOpen     = 1
	esOpAuthCreate   = 2
	esOpAuthReadDir  = 3
	esOpAuthReadLink = 4
	esOpAuthRename   = 5
	esOpAuthUnlink   = 6
	esOpAuthSetACL   = 7
	esOpAuthTruncate = 8
	esOpAuthClone    = 9
	esOpAuthCopyFile = 10
	esOpAuthExec     = 11

	esOpNotifyOpen       = 101
	esOpNotifyCreate     = 102
	esOpNotifyReadDir    = 103
	esOpNotifyReadLink   = 104
	esOpNotifyRename     = 105
	esOpNotifyUnlink     = 106
	esOpNotifySetACL     = 107
	esOpNotifyTruncate   = 108
	esOpNotifyClone      = 109
	esOpNotifyCopyFile   = 110
	esOpNotifyExec       = 111
	esOpNotifySetMode    = 112
	esOpNotifySetOwner   = 113
	esOpNotifySetFlags   = 114
	esOpNotifySetExtAttr = 115
	esOpNotifyWrite      = 116
	esOpNotifyClose      = 117
	esOpNotifySSHLogin   = 201
	esOpNotifySSHLogout  = 202
	esOpNotifyAuth       = 203
)

// ESWireEvent mirrors packed FSWatchESWireEvent in sysext/ESBridge.h.
type ESWireEvent struct {
	SeqNum                uint64
	GlobalSeqNum          uint64
	TimestampSec          int64
	TimestampNsec         int64
	ProcStartSec          int64
	ProcStartNsec         int64
	DeadlineMach          uint64
	EventCode             uint32
	Phase                 uint32
	RequestedFlags        uint32
	Mode                  uint32
	PID                   uint32
	PPID                  uint32
	OriginalPPID          uint32
	PIDVersion            int32
	UID                   uint32
	EUID                  uint32
	GID                   uint32
	EGID                  uint32
	AuditUID              uint32
	SessionID             uint32
	ResponsiblePID        uint32
	ResponsiblePIDVersion int32
	CodesigningFlags      uint32
	IsPlatformBinary      uint8
	IsESClient            uint8
	HasRemoteIP           uint8
	Reserved              uint8
	DroppedCount          uint64
	Executable            [esMaxPath]byte
	Path                  [esMaxPath]byte
	NewPath               [esMaxPath]byte
	SigningID             [esMaxSigning]byte
	TeamID                [esMaxTeam]byte
	CDHash                [esMaxCDHash]byte
	RemoteIP              [esMaxRemoteIP]byte
	Username              [esMaxUser]byte
	TailPad               [7]byte
}

// DecodeESWireEvent parses one fixed-size Endpoint Security IPC packet.
func DecodeESWireEvent(raw []byte) (ESWireEvent, error) {
	var ev ESWireEvent
	if len(raw) < ESWireSize {
		return ev, fmt.Errorf("short ES wire packet: %d < %d", len(raw), ESWireSize)
	}
	if err := binary.Read(bytes.NewReader(raw[:ESWireSize]), binary.LittleEndian, &ev); err != nil {
		return ev, fmt.Errorf("decode ES wire event: %w", err)
	}
	return ev, nil
}

// DarwinCorrelator links Endpoint Security AUTH attempts with subsequent NOTIFY completions
// keyed by (PID, PIDVersion, Operation, Path) inside a short correlation window.
// Crucial macOS invariant: when VFS/MAC denies an operation AFTER ES returned ALLOW,
// Apple Endpoint Security emits NO NOTIFY event, so unmatched AUTH events remain recorded
// with Outcome=UNKNOWN and never fabricate success.
type DarwinCorrelator struct {
	mu      sync.Mutex
	pending map[string]string // key -> correlationID
	order   []string
	cap     int
}

// NewDarwinCorrelator creates a bounded AUTH/NOTIFY correlator.
func NewDarwinCorrelator(capacity int) *DarwinCorrelator {
	if capacity <= 0 {
		capacity = 8192
	}
	return &DarwinCorrelator{
		pending: make(map[string]string, capacity),
		cap:     capacity,
	}
}

// ToContractEvent converts an ESWireEvent into contracts.Event, pairing AUTH and NOTIFY events
// via CorrelationID and encoding audit token / signing / PID-version identity.
func (c *DarwinCorrelator) ToContractEvent(w ESWireEvent, sessions *SessionTracker) contracts.Event {
	op := mapESOp(w.EventCode)
	phase := contracts.PhaseAttempt
	outcome := contracts.OutcomePending
	var resultTS *time.Time
	ts := time.Unix(w.TimestampSec, w.TimestampNsec).UTC()
	if w.TimestampSec == 0 {
		ts = time.Now().UTC()
	}

	corrKey := fmt.Sprintf("%d:%d:%s:%s", w.PID, w.PIDVersion, op, cStr(w.Path[:]))
	corrID := fmt.Sprintf("es-%d-%d-%d", w.PID, w.PIDVersion, w.GlobalSeqNum)

	if w.Phase == esPhaseAttempt {
		c.mu.Lock()
		if len(c.order) >= c.cap {
			oldest := c.order[0]
			c.order = c.order[1:]
			delete(c.pending, oldest)
		}
		c.pending[corrKey] = corrID
		c.order = append(c.order, corrKey)
		c.mu.Unlock()
	} else {
		phase = contracts.PhaseResult
		rts := ts
		resultTS = &rts
		outcome = contracts.OutcomeCompleted
		if op == contracts.OpFileOpen || op == contracts.OpDirectoryList || op == contracts.OpMetadataRead {
			outcome = contracts.OutcomeAllowed
		}
		c.mu.Lock()
		if existing, ok := c.pending[corrKey]; ok {
			corrID = existing
			delete(c.pending, corrKey)
		}
		c.mu.Unlock()
	}

	uid := w.UID
	gid := w.GID
	euid := w.EUID
	egid := w.EGID
	uname := cStr(w.Username[:])

	procStart := time.Time{}
	if w.ProcStartSec > 0 {
		procStart = time.Unix(w.ProcStartSec, w.ProcStartNsec).UTC()
	}

	signingID := cStr(w.SigningID[:])
	teamID := cStr(w.TeamID[:])
	cdhash := cStr(w.CDHash[:])

	ev := contracts.Event{
		CorrelationID:   corrID,
		SourceBackend:   "darwin-endpoint-security",
		SourceEventID:   fmt.Sprintf("es:%d:%d", w.GlobalSeqNum, w.SeqNum),
		EventPhase:      phase,
		Operation:       op,
		ObjectType:      inferDarwinObjectType(op),
		CurrentPath:     cStr(w.Path[:]),
		NewPath:         cStr(w.NewPath[:]),
		RequestedAccess: decodeESFlags(w.RequestedFlags, op),
		Actor: contracts.Actor{
			Username:     uname,
			UID:          &uid,
			GID:          &gid,
			EffectiveUID: &euid,
			EffectiveGID: &egid,
			AuthType:     contracts.AuthInteractive,
		},
		Process: contracts.ProcessIdentity{
			PID:             w.PID,
			PPID:            w.PPID,
			StartTime:       procStart,
			Executable:      cStr(w.Executable[:]),
			SigningID:       signingID,
			TeamID:          teamID,
			Signed:          w.CodesigningFlags != 0 && signingID != "",
			SignatureStatus: fmt.Sprintf("flags=0x%x,platform=%d,cdhash=%s", w.CodesigningFlags, w.IsPlatformBinary, cdhash),
			AuditToken:      fmt.Sprintf("pid=%d,pidver=%d,auid=%d,asid=%d,resp_pid=%d", w.PID, w.PIDVersion, w.AuditUID, w.SessionID, w.ResponsiblePID),
			ProcessGUID:     fmt.Sprintf("%d:%d:%d", w.PID, w.PIDVersion, w.ProcStartSec),
		},
		Session: contracts.SessionContext{
			SessionID: fmt.Sprintf("%d", w.SessionID),
			LogonID:   fmt.Sprintf("%d", w.AuditUID),
			Protocol:  contracts.AuthInteractive,
		},
		Attempted: true,
		Outcome:   outcome,
		NativeStatus: contracts.NativeStatusInfo{
			System: "es_auth_result",
			Code:   0,
			Name:   esPhaseStatusName(w.Phase),
			Raw:    fmt.Sprintf("event=%d,phase=%d", w.EventCode, w.Phase),
		},
		AttemptTimestamp:    ts,
		ResultTimestamp:     resultTS,
		CollectionTimestamp: time.Now().UTC(),
		ObservedDirectly:    true,
	}
	if op == contracts.OpFileRename && ev.NewPath != "" {
		ev.OldPath = ev.CurrentPath
	}
	if w.Phase == esPhaseAttempt {
		ev.Notes = "monitor-only ES AUTH_ALLOW; awaiting NOTIFY or UNKNOWN if OS VFS/MAC denies"
	}
	if sessions != nil {
		sessions.EnrichEvent(&ev, w)
	}
	return ev
}

func mapESOp(code uint32) contracts.Operation {
	switch code {
	case esOpAuthOpen, esOpNotifyOpen:
		return contracts.OpFileOpen
	case esOpAuthCreate, esOpNotifyCreate:
		return contracts.OpFileCreate
	case esOpAuthReadDir, esOpNotifyReadDir:
		return contracts.OpDirectoryList
	case esOpAuthReadLink, esOpNotifyReadLink:
		return contracts.OpMetadataRead
	case esOpAuthRename, esOpNotifyRename:
		return contracts.OpFileRename
	case esOpAuthUnlink, esOpNotifyUnlink:
		return contracts.OpFileDelete
	case esOpAuthSetACL, esOpNotifySetACL:
		return contracts.OpACLChange
	case esOpAuthTruncate, esOpNotifyTruncate:
		return contracts.OpFileTruncate
	case esOpAuthClone, esOpNotifyClone, esOpAuthCopyFile, esOpNotifyCopyFile:
		return contracts.OpFileCopy
	case esOpAuthExec, esOpNotifyExec:
		return contracts.OpFileExecute
	case esOpNotifySetMode:
		return contracts.OpPermissionChange
	case esOpNotifySetOwner:
		return contracts.OpOwnerChange
	case esOpNotifySetFlags:
		return contracts.OpFileAttributeChange
	case esOpNotifySetExtAttr:
		return contracts.OpExtendedAttributeChange
	case esOpNotifyWrite:
		return contracts.OpFileWrite
	default:
		return contracts.OpFileOpen
	}
}

func inferDarwinObjectType(op contracts.Operation) contracts.ObjectType {
	if op == contracts.OpDirectoryList || op == contracts.OpDirectoryCreate || op == contracts.OpDirectoryDelete {
		return contracts.ObjectDirectory
	}
	return contracts.ObjectFile
}

func decodeESFlags(flags uint32, op contracts.Operation) []string {
	var out []string
	// fflag uses FREAD (0x1), FWRITE (0x2), O_CREAT (0x200), O_TRUNC (0x400) on macOS
	if flags&0x1 != 0 {
		out = append(out, "READ")
	}
	if flags&0x2 != 0 {
		out = append(out, "WRITE")
	}
	if flags&0x200 != 0 {
		out = append(out, "CREATE")
	}
	if flags&0x400 != 0 {
		out = append(out, "TRUNCATE")
	}
	if len(out) == 0 {
		out = append(out, string(op))
	}
	return out
}

func esPhaseStatusName(phase uint32) string {
	if phase == esPhaseAttempt {
		return "ES_AUTH_RESPONDED_ALLOW"
	}
	return "ES_NOTIFY_OBSERVED"
}

func cStr(buf []byte) string {
	idx := bytes.IndexByte(buf, 0)
	if idx >= 0 {
		buf = buf[:idx]
	}
	return strings.TrimSpace(string(buf))
}

const (
	ESPolicyMagic       uint32 = 0x46535750 // 'FSWP'
	ESMaxPolicyRoots    int    = 32
	ESSubOpen           uint32 = 0x00000001
	ESSubCreate         uint32 = 0x00000002
	ESSubReadDir        uint32 = 0x00000004
	ESSubRename         uint32 = 0x00000008
	ESSubUnlink         uint32 = 0x00000010
	ESSubSetACL         uint32 = 0x00000020
	ESSubTruncate       uint32 = 0x00000040
	ESSubCopyClone      uint32 = 0x00000080
	ESSubExec           uint32 = 0x00000100
	ESSubMetaSecurity   uint32 = 0x00000200
	ESSubWrite          uint32 = 0x00000400
	ESSubAll            uint32 = 0x000007FF
	ESPolicyPacketBytes int    = 16 + ESMaxPolicyRoots*esMaxPath
)

// BuildDarwinESPolicyPacket serializes FSWatchESPolicyUpdate matching ESBridge.h so
// the privileged macOS Go service pushes live root prefixes and ES subscriptions to the System Extension.
func BuildDarwinESPolicyPacket(roots []contracts.ProtectedRootConfig, version uint32) ([]byte, error) {
	if len(roots) > ESMaxPolicyRoots {
		return nil, fmt.Errorf("too many protected roots (%d > max %d)", len(roots), ESMaxPolicyRoots)
	}
	var mask uint32
	if len(roots) == 0 {
		mask = ESSubAll
	}
	for _, r := range roots {
		if r.Monitor == nil {
			mask |= ESSubAll
			continue
		}
		m := r.Monitor
		if m.OpenAttempt || m.ReadAttempt {
			mask |= ESSubOpen
		}
		if m.CreateAttempt {
			mask |= ESSubCreate | ESSubCopyClone
		}
		if m.ListAttempt || m.MetadataReadAttempt {
			mask |= ESSubReadDir
		}
		if m.RenameAttempt || m.MoveAttempt {
			mask |= ESSubRename
		}
		if m.DeleteAttempt {
			mask |= ESSubUnlink
		}
		if m.ACLAttempt {
			mask |= ESSubSetACL
		}
		if m.WriteAttempt {
			mask |= ESSubTruncate | ESSubWrite
		}
		if m.ExecuteAttempt {
			mask |= ESSubExec
		}
		if m.PermissionAttempt || m.OwnerAttempt || m.GroupAttempt || m.MetadataChangeAttempt {
			mask |= ESSubMetaSecurity
		}
	}

	pkt := make([]byte, ESPolicyPacketBytes)
	binary.LittleEndian.PutUint32(pkt[0:4], ESPolicyMagic)
	binary.LittleEndian.PutUint32(pkt[4:8], version)
	binary.LittleEndian.PutUint32(pkt[8:12], mask)
	binary.LittleEndian.PutUint32(pkt[12:16], uint32(len(roots)))
	for i, r := range roots {
		clean := strings.TrimSpace(r.Path)
		if clean == "" || !strings.HasPrefix(clean, "/") || len(clean) >= esMaxPath {
			return nil, fmt.Errorf("invalid macOS protected root %q", r.Path)
		}
		copy(pkt[16+i*esMaxPath:16+(i+1)*esMaxPath], clean)
	}
	return pkt, nil
}
