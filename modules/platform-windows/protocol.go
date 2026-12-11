package platformwindows

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"strings"
	"time"
	"unicode/utf16"

	"github.com/fswatch-agent/contracts"
)

const (
	wireMaxPathChars   = 512
	wireMaxVolumeChars = 64
	wireMaxSIDChars    = 96
	WireEventSize      = 1368

	winPhaseAttempt = 1
	winPhaseResult  = 2

	winOpCreate        = 1
	winOpRead          = 2
	winOpWrite         = 3
	winOpSetInfo       = 4
	winOpQueryInfo     = 5
	winOpQuerySecurity = 6
	winOpSetSecurity   = 7
	winOpDirControl    = 8

	winSubRename      = 1
	winSubDelete      = 2
	winSubLink        = 3
	winSubBasicInfo   = 4
	winSubEOFTruncate = 5
	winSubQueryDir    = 6
	winSubDACL        = 7
	winSubOwner       = 8
	winSubGroup       = 9

	winFlagImpersonating = 0x00000001
	winFlagIsDirectory   = 0x00000002
	winFlagIsReparse     = 0x00000004
	winFlagIsSymlink     = 0x00000008
	winFlagIsJunction    = 0x00000010
	winFlagHasADS        = 0x00000020
	winFlagUNCPath       = 0x00000040
)

// WireEvent mirrors packed _FSWATCH_WIRE_EVENT in driver/fswatch_minifilter.h.
type WireEvent struct {
	CorrelationID     uint64
	Timestamp100ns    int64
	FileIDLow         uint64
	FileIDHigh        uint64
	FileSize          uint64
	Information       uint64
	PID               uint32
	TID               uint32
	SessionID         uint32
	LogonIDLow        uint32
	LogonIDHigh       int32
	Operation         uint32
	SubOperation      uint32
	Phase             uint32
	DesiredAccess     uint32
	CreateDisposition uint32
	CreateOptions     uint32
	ShareAccess       uint32
	FileAttributes    uint32
	ReparseTag        uint32
	SecurityInfoMask  uint32
	NtStatus          int32
	Flags             uint32
	Reserved          uint32
	UserSID           [wireMaxSIDChars]byte
	VolumeID          [wireMaxVolumeChars]uint16
	FilePath          [wireMaxPathChars]uint16
}

// HealthReply mirrors _FSWATCH_HEALTH_REPLY from driver/fswatch_minifilter.h.
type HealthReply struct {
	EmittedEvents   uint64
	DroppedEvents   uint64
	QueueDepth      uint32
	QueueCapacity   uint32
	ClientConnected uint32
	ActiveInstances uint32
}

// DecodeWireEvent decodes a raw FilterGetMessage payload (skipping optional Filter Manager
// FILTER_MESSAGE_HEADER if caller slices straight to WireEvent).
func DecodeWireEvent(raw []byte) (WireEvent, error) {
	var ev WireEvent
	if len(raw) < WireEventSize {
		return ev, fmt.Errorf("short minifilter wire packet: %d bytes < %d", len(raw), WireEventSize)
	}
	if err := binary.Read(bytes.NewReader(raw[:WireEventSize]), binary.LittleEndian, &ev); err != nil {
		return ev, fmt.Errorf("decode minifilter wire event: %w", err)
	}
	return ev, nil
}

// ToContractEvent maps a Windows Minifilter WireEvent into the authoritative contracts.Event.
func (w WireEvent) ToContractEvent(volMap *VolumeMapper) contracts.Event {
	op := mapWinOperation(w.Operation, w.SubOperation, w.CreateDisposition, w.CreateOptions, w.DesiredAccess, w.Flags)
	phase := contracts.PhaseAttempt
	outcome := contracts.OutcomePending
	var resultTS *time.Time
	var nativeStatus contracts.NativeStatusInfo
	denial := ""

	ts := filetimeToTime(w.Timestamp100ns)
	if w.Phase == winPhaseResult {
		phase = contracts.PhaseResult
		rTS := ts
		resultTS = &rTS
		outcome, nativeStatus, denial = ClassifyNTSTATUS(w.NtStatus, op)
	}

	rawPath := utf16ZString(w.FilePath[:])
	volName := utf16ZString(w.VolumeID[:])
	sidStr := cStringBytes(w.UserSID[:])

	normPath, adsName, objType := ClassifyWindowsPath(rawPath, w.Flags, volMap)
	if objType == contracts.ObjectUnknown && w.Flags&winFlagIsDirectory != 0 {
		objType = contracts.ObjectDirectory
	}
	if op == contracts.OpDirectoryCreate || op == contracts.OpDirectoryDelete || op == contracts.OpDirectoryList {
		objType = contracts.ObjectDirectory
	}

	logonLUID := fmt.Sprintf("0x%x:%08x", uint32(w.LogonIDHigh), w.LogonIDLow)
	requested := DecodeDesiredAccess(w.DesiredAccess, w.CreateDisposition, w.SecurityInfoMask, op)

	ev := contracts.Event{
		CorrelationID:   fmt.Sprintf("win-%d", w.CorrelationID),
		SourceBackend:   "windows-minifilter",
		SourceEventID:   fmt.Sprintf("%d:%d", w.CorrelationID, w.Phase),
		EventPhase:      phase,
		Operation:       op,
		ObjectType:      objType,
		ObjectID:        fmt.Sprintf("%016x%016x", w.FileIDHigh, w.FileIDLow),
		VolumeID:        volName,
		CurrentPath:     normPath,
		RequestedAccess: requested,
		Actor: contracts.Actor{
			WindowsSID: sidStr,
			AuthType:   contracts.AuthInteractive,
		},
		Process: contracts.ProcessIdentity{
			PID: w.PID,
		},
		Session: contracts.SessionContext{
			SessionID: fmt.Sprintf("%d", w.SessionID),
			LogonID:   logonLUID,
			Protocol:  contracts.AuthInteractive,
		},
		Attempted:           true,
		Outcome:             outcome,
		NativeStatus:        nativeStatus,
		DenialReason:        denial,
		AttemptTimestamp:    ts,
		ResultTimestamp:     resultTS,
		CollectionTimestamp: time.Now().UTC(),
		ObservedDirectly:    true,
	}
	if adsName != "" {
		ev.Notes = "ADS=" + adsName
	}
	if w.Phase == winPhaseResult && (w.FileSize > 0 || w.FileAttributes != 0 || w.FileIDLow != 0) {
		ev.AfterMetadata = &contracts.FileMetadata{
			Size:       int64(w.FileSize),
			OwnerSID:   sidStr,
			Attributes: w.FileAttributes,
			FileIndex:  ev.ObjectID,
		}
	}
	return ev
}

// ClassifyNTSTATUS preserves native Windows NTSTATUS codes without dropping diagnostic context.
func ClassifyNTSTATUS(status int32, op contracts.Operation) (contracts.Outcome, contracts.NativeStatusInfo, string) {
	u := uint32(status)
	hexRaw := fmt.Sprintf("0x%08X", u)
	switch u {
	case 0x00000000, 0x00000103: // STATUS_SUCCESS / STATUS_PENDING
		out := contracts.OutcomeCompleted
		if op == contracts.OpFileOpen || op == contracts.OpFileRead || op == contracts.OpDirectoryList || op == contracts.OpMetadataRead {
			out = contracts.OutcomeAllowed
		}
		return out, contracts.NativeStatusInfo{System: "NTSTATUS", Code: int64(status), Name: "STATUS_SUCCESS", Raw: hexRaw}, ""
	case 0xC0000022:
		return contracts.OutcomeDenied, contracts.NativeStatusInfo{System: "NTSTATUS", Code: int64(status), Name: "STATUS_ACCESS_DENIED", Raw: hexRaw}, "access denied (STATUS_ACCESS_DENIED)"
	case 0xC0000061:
		return contracts.OutcomeDenied, contracts.NativeStatusInfo{System: "NTSTATUS", Code: int64(status), Name: "STATUS_PRIVILEGE_NOT_HELD", Raw: hexRaw}, "privilege not held (STATUS_PRIVILEGE_NOT_HELD)"
	case 0xC0000043:
		return contracts.OutcomeFailed, contracts.NativeStatusInfo{System: "NTSTATUS", Code: int64(status), Name: "STATUS_SHARING_VIOLATION", Raw: hexRaw}, "sharing violation (STATUS_SHARING_VIOLATION)"
	case 0xC0000121:
		return contracts.OutcomeDenied, contracts.NativeStatusInfo{System: "NTSTATUS", Code: int64(status), Name: "STATUS_CANNOT_DELETE", Raw: hexRaw}, "cannot delete (STATUS_CANNOT_DELETE)"
	case 0xC0000056:
		return contracts.OutcomeFailed, contracts.NativeStatusInfo{System: "NTSTATUS", Code: int64(status), Name: "STATUS_DELETE_PENDING", Raw: hexRaw}, "delete pending (STATUS_DELETE_PENDING)"
	case 0xC0000034:
		return contracts.OutcomeFailed, contracts.NativeStatusInfo{System: "NTSTATUS", Code: int64(status), Name: "STATUS_OBJECT_NAME_NOT_FOUND", Raw: hexRaw}, "object not found (STATUS_OBJECT_NAME_NOT_FOUND)"
	case 0xC000003A:
		return contracts.OutcomeFailed, contracts.NativeStatusInfo{System: "NTSTATUS", Code: int64(status), Name: "STATUS_OBJECT_PATH_NOT_FOUND", Raw: hexRaw}, "path not found (STATUS_OBJECT_PATH_NOT_FOUND)"
	case 0xC0000035:
		return contracts.OutcomeFailed, contracts.NativeStatusInfo{System: "NTSTATUS", Code: int64(status), Name: "STATUS_OBJECT_NAME_COLLISION", Raw: hexRaw}, "object already exists (STATUS_OBJECT_NAME_COLLISION)"
	case 0xC00000A2:
		return contracts.OutcomeDenied, contracts.NativeStatusInfo{System: "NTSTATUS", Code: int64(status), Name: "STATUS_MEDIA_WRITE_PROTECTED", Raw: hexRaw}, "write protected media"
	default:
		if status >= 0 {
			return contracts.OutcomeCompleted, contracts.NativeStatusInfo{System: "NTSTATUS", Code: int64(status), Name: "STATUS_SUCCESS_INFO", Raw: hexRaw}, ""
		}
		return contracts.OutcomeFailed, contracts.NativeStatusInfo{System: "NTSTATUS", Code: int64(status), Name: "NTSTATUS_" + hexRaw, Raw: hexRaw}, "ntstatus error " + hexRaw
	}
}

func mapWinOperation(op, sub, disp, opts, desired, flags uint32) contracts.Operation {
	switch op {
	case winOpCreate:
		// FILE_DIRECTORY_FILE = 0x00000001, FILE_DELETE_ON_CLOSE = 0x00001000
		if opts&0x00001000 != 0 {
			if flags&winFlagIsDirectory != 0 || opts&0x00000001 != 0 {
				return contracts.OpDirectoryDelete
			}
			return contracts.OpFileDelete
		}
		// FILE_CREATE=2, FILE_OVERWRITE_IF=5, FILE_SUPERSEDE=0
		if disp == 2 || disp == 5 || disp == 0 {
			if opts&0x00000001 != 0 || flags&winFlagIsDirectory != 0 {
				return contracts.OpDirectoryCreate
			}
			return contracts.OpFileCreate
		}
		if disp == 4 { // FILE_OVERWRITE
			return contracts.OpFileTruncate
		}
		if desired&0x00000020 != 0 { // FILE_EXECUTE
			return contracts.OpFileExecute
		}
		return contracts.OpFileOpen
	case winOpRead:
		return contracts.OpFileRead
	case winOpWrite:
		return contracts.OpFileWrite
	case winOpSetInfo:
		switch sub {
		case winSubRename:
			return contracts.OpFileRename
		case winSubDelete:
			if flags&winFlagIsDirectory != 0 {
				return contracts.OpDirectoryDelete
			}
			return contracts.OpFileDelete
		case winSubLink:
			return contracts.OpHardlinkCreate
		case winSubEOFTruncate:
			return contracts.OpFileTruncate
		case winSubBasicInfo:
			return contracts.OpFileAttributeChange
		default:
			return contracts.OpMetadataChange
		}
	case winOpQueryInfo:
		return contracts.OpMetadataRead
	case winOpQuerySecurity:
		return contracts.OpMetadataRead
	case winOpSetSecurity:
		switch sub {
		case winSubOwner:
			return contracts.OpOwnerChange
		case winSubGroup:
			return contracts.OpGroupChange
		default:
			return contracts.OpACLChange
		}
	case winOpDirControl:
		return contracts.OpDirectoryList
	default:
		return contracts.OpFileOpen
	}
}

// DecodeDesiredAccess converts Windows ACCESS_MASK + CreateDisposition + SecurityInformation into readable tags.
func DecodeDesiredAccess(mask, disp, secInfo uint32, op contracts.Operation) []string {
	var out []string
	if mask&0x00000001 != 0 {
		out = append(out, "FILE_READ_DATA")
	}
	if mask&0x00000002 != 0 {
		out = append(out, "FILE_WRITE_DATA")
	}
	if mask&0x00000004 != 0 {
		out = append(out, "FILE_APPEND_DATA")
	}
	if mask&0x00000020 != 0 {
		out = append(out, "FILE_EXECUTE")
	}
	if mask&0x00010000 != 0 {
		out = append(out, "DELETE")
	}
	if mask&0x00020000 != 0 {
		out = append(out, "READ_CONTROL")
	}
	if mask&0x00040000 != 0 {
		out = append(out, "WRITE_DAC")
	}
	if mask&0x00080000 != 0 {
		out = append(out, "WRITE_OWNER")
	}
	if mask&0x80000000 != 0 {
		out = append(out, "GENERIC_READ")
	}
	if mask&0x40000000 != 0 {
		out = append(out, "GENERIC_WRITE")
	}
	if mask&0x20000000 != 0 {
		out = append(out, "GENERIC_EXECUTE")
	}
	if mask&0x10000000 != 0 {
		out = append(out, "GENERIC_ALL")
	}
	switch disp {
	case 0:
		out = append(out, "DISP_SUPERSEDE")
	case 1:
		out = append(out, "DISP_OPEN")
	case 2:
		out = append(out, "DISP_CREATE")
	case 3:
		out = append(out, "DISP_OPEN_IF")
	case 4:
		out = append(out, "DISP_OVERWRITE")
	case 5:
		out = append(out, "DISP_OVERWRITE_IF")
	}
	if secInfo&0x01 != 0 {
		out = append(out, "OWNER_SECURITY_INFO")
	}
	if secInfo&0x02 != 0 {
		out = append(out, "GROUP_SECURITY_INFO")
	}
	if secInfo&0x04 != 0 {
		out = append(out, "DACL_SECURITY_INFO")
	}
	if secInfo&0x08 != 0 {
		out = append(out, "SACL_SECURITY_INFO")
	}
	if len(out) == 0 && op == contracts.OpDirectoryList {
		out = append(out, "FILE_LIST_DIRECTORY")
	}
	return out
}

func filetimeToTime(ft int64) time.Time {
	if ft <= 0 {
		return time.Now().UTC()
	}
	// Windows FILETIME epoch: Jan 1, 1601; Unix epoch offset = 11644473600 seconds.
	const epochDiff100ns = int64(11644473600) * 10_000_000
	unix100ns := ft - epochDiff100ns
	if unix100ns < 0 {
		return time.Now().UTC()
	}
	sec := unix100ns / 10_000_000
	nsec := (unix100ns % 10_000_000) * 100
	return time.Unix(sec, nsec).UTC()
}

func utf16ZString(buf []uint16) string {
	end := len(buf)
	for i, c := range buf {
		if c == 0 {
			end = i
			break
		}
	}
	return strings.TrimSpace(string(utf16.Decode(buf[:end])))
}

func cStringBytes(buf []byte) string {
	idx := bytes.IndexByte(buf, 0)
	if idx >= 0 {
		buf = buf[:idx]
	}
	return strings.TrimSpace(string(buf))
}

const (
	CmdSetPolicy       uint32 = 3
	MaxPolicyRoots     int    = 32
	MaxPolicyPathChars int    = 512

	PolicyOpCreate    uint32 = 0x00000001
	PolicyOpRead      uint32 = 0x00000002
	PolicyOpWrite     uint32 = 0x00000004
	PolicyOpSetInfo   uint32 = 0x00000008
	PolicyOpQueryInfo uint32 = 0x00000010
	PolicyOpQuerySec  uint32 = 0x00000020
	PolicyOpSetSec    uint32 = 0x00000040
	PolicyOpDirCtrl   uint32 = 0x00000080
	PolicyOpAll       uint32 = 0x000000FF
)

// BuildWindowsPolicyPacket serializes FSWATCH_POLICY_UPDATE (32,784 bytes) matching
// FSW_CMD_SET_POLICY in driver/fswatch_minifilter.h, mapping PathMonitorMask checkboxes to IRP callbacks.
func BuildWindowsPolicyPacket(roots []contracts.ProtectedRootConfig, version uint32) ([]byte, error) {
	if len(roots) > MaxPolicyRoots {
		return nil, fmt.Errorf("too many protected roots (%d > max %d)", len(roots), MaxPolicyRoots)
	}
	var mask uint32
	if len(roots) == 0 {
		mask = PolicyOpAll
	}
	for _, r := range roots {
		if r.Monitor == nil {
			mask |= PolicyOpAll
			continue
		}
		m := r.Monitor
		if m.OpenAttempt || m.CreateAttempt || m.ExecuteAttempt {
			mask |= PolicyOpCreate
		}
		if m.ReadAttempt {
			mask |= PolicyOpRead
		}
		if m.WriteAttempt {
			mask |= PolicyOpWrite
		}
		if m.DeleteAttempt || m.RenameAttempt || m.MoveAttempt || m.MetadataChangeAttempt || m.CreateAttempt {
			mask |= PolicyOpSetInfo
		}
		if m.MetadataReadAttempt {
			mask |= PolicyOpQueryInfo | PolicyOpQuerySec
		}
		if m.PermissionAttempt || m.OwnerAttempt || m.GroupAttempt || m.ACLAttempt {
			mask |= PolicyOpSetSec
		}
		if m.ListAttempt || m.TraverseAttempt {
			mask |= PolicyOpDirCtrl
		}
	}

	const headerSize = 16
	const strideBytes = MaxPolicyPathChars * 2
	pkt := make([]byte, headerSize+MaxPolicyRoots*strideBytes)
	binary.LittleEndian.PutUint32(pkt[0:4], CmdSetPolicy)
	binary.LittleEndian.PutUint32(pkt[4:8], version)
	binary.LittleEndian.PutUint32(pkt[8:12], mask)
	binary.LittleEndian.PutUint32(pkt[12:16], uint32(len(roots)))

	for i, r := range roots {
		clean := strings.TrimSpace(r.Path)
		if clean == "" {
			return nil, fmt.Errorf("empty protected root path at index %d", i)
		}
		enc := utf16.Encode([]rune(clean))
		if len(enc) >= MaxPolicyPathChars {
			return nil, fmt.Errorf("protected root %q exceeds %d UTF-16 chars", clean, MaxPolicyPathChars-1)
		}
		base := headerSize + i*strideBytes
		for j, u := range enc {
			binary.LittleEndian.PutUint16(pkt[base+j*2:base+j*2+2], u)
		}
	}
	return pkt, nil
}
