package platformlinux

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/fswatch-agent/contracts"
)

const (
	fswMaxPath = 256
	fswMaxComm = 16
	// Raw sizeof(struct fswatch_bpf_event) in fswatch_bpf_shared.h:
	// 5*u64 (40) + 15*u32/i32 (60) + 16 + 256 + 256 + 4 = 632 bytes
	ebpfEventRecordSize = 632
)

// EBPFEventRecord mirrors struct fswatch_bpf_event from ebpf/fswatch_bpf_shared.h.
type EBPFEventRecord struct {
	TimestampNs   uint64
	CorrelationID uint64
	ProcStartNs   uint64
	Inode         uint64
	Dev           uint64
	PID           uint32
	TGID          uint32
	PPID          uint32
	UID           uint32
	GID           uint32
	EUID          uint32
	EGID          uint32
	LoginUID      uint32
	SessionID     uint32
	OpCode        uint32
	Phase         uint32
	Flags         uint32
	Mode          uint32
	RetErrno      int32
	Reserved      uint32
	Comm          [fswMaxComm]byte
	Path          [fswMaxPath]byte
	NewPath       [fswMaxPath]byte
	TailPad       uint32
}

// DecodeEBPFRecord decodes a raw ringbuf sample into an EBPFEventRecord.
func DecodeEBPFRecord(raw []byte) (EBPFEventRecord, error) {
	var rec EBPFEventRecord
	if len(raw) < ebpfEventRecordSize {
		return rec, fmt.Errorf("short ebpf record: got %d bytes, want %d", len(raw), ebpfEventRecordSize)
	}
	if err := binary.Read(bytes.NewReader(raw[:ebpfEventRecordSize]), binary.LittleEndian, &rec); err != nil {
		return rec, fmt.Errorf("decode ebpf record: %w", err)
	}
	return rec, nil
}

// ToContractEvent converts an EBPFEventRecord into the shared contracts.Event model.
func (r EBPFEventRecord) ToContractEvent(wallNow time.Time, bootBase time.Time) contracts.Event {
	op := mapEBPFOp(r.OpCode, r.Flags)
	phase := contracts.PhaseAttempt
	outcome := contracts.OutcomePending
	var resultTS *time.Time
	var nativeStatus contracts.NativeStatusInfo
	denial := ""

	if r.Phase == 2 {
		phase = contracts.PhaseResult
		ts := wallNow
		resultTS = &ts
		if r.RetErrno >= 0 {
			outcome = contracts.OutcomeAllowed
			if op != contracts.OpFileOpen && op != contracts.OpFileRead {
				outcome = contracts.OutcomeCompleted
			}
			nativeStatus = contracts.NativeStatusInfo{System: "errno", Code: 0, Name: "OK", Raw: "0"}
		} else {
			outcome, nativeStatus, denial = classifyErrno(int64(r.RetErrno))
		}
	}

	attemptTS := wallNow
	if !bootBase.IsZero() && r.TimestampNs > 0 {
		attemptTS = bootBase.Add(time.Duration(r.TimestampNs))
	}
	var startTS time.Time
	if !bootBase.IsZero() && r.ProcStartNs > 0 {
		startTS = bootBase.Add(time.Duration(r.ProcStartNs))
	}

	uid := r.UID
	gid := r.GID
	euid := r.EUID
	egid := r.EGID
	pathStr := cString(r.Path[:])
	newPathStr := cString(r.NewPath[:])
	commStr := cString(r.Comm[:])

	objType := contracts.ObjectFile
	if op == contracts.OpDirectoryCreate || op == contracts.OpDirectoryDelete || op == contracts.OpDirectoryList || op == contracts.OpDirectoryTraverse {
		objType = contracts.ObjectDirectory
	} else if op == contracts.OpSymlinkCreate {
		objType = contracts.ObjectSymlink
	}

	ev := contracts.Event{
		CorrelationID:   fmt.Sprintf("ebpf-%d-%x", r.TGID, r.CorrelationID),
		SourceBackend:   "linux-ebpf",
		SourceEventID:   fmt.Sprintf("%d:%d", r.TGID, r.TimestampNs),
		EventPhase:      phase,
		Operation:       op,
		ObjectType:      objType,
		ObjectID:        fmt.Sprintf("ino:%d", r.Inode),
		VolumeID:        fmt.Sprintf("dev:%d", r.Dev),
		CurrentPath:     pathStr,
		NewPath:         newPathStr,
		RequestedAccess: decodeOpenFlags(r.Flags, op),
		Actor: contracts.Actor{
			UID:          &uid,
			GID:          &gid,
			EffectiveUID: &euid,
			EffectiveGID: &egid,
			AuthType:     contracts.AuthInteractive,
		},
		Process: contracts.ProcessIdentity{
			PID:        r.TGID,
			PPID:       r.PPID,
			StartTime:  startTS,
			Executable: commStr,
		},
		Session: contracts.SessionContext{
			SessionID: strconv.FormatUint(uint64(r.SessionID), 10),
			LogonID:   strconv.FormatUint(uint64(r.LoginUID), 10),
			Protocol:  contracts.AuthInteractive,
		},
		Attempted:           true,
		Outcome:             outcome,
		NativeStatus:        nativeStatus,
		DenialReason:        denial,
		AttemptTimestamp:    attemptTS,
		ResultTimestamp:     resultTS,
		CollectionTimestamp: wallNow,
		ObservedDirectly:    true,
	}
	if op == contracts.OpFileRename && newPathStr != "" {
		ev.OldPath = pathStr
	}
	if op == contracts.OpFileMove && newPathStr != "" {
		ev.OldPath = pathStr
	}
	if r.OpCode == 20 {
		ev.Notes = "writable shared mmap mapping observed; subsequent page writes/msync do not emit VFS write syscalls"
	}
	if r.Inode != 0 || r.Mode != 0 {
		ev.BeforeMetadata = &contracts.FileMetadata{
			Inode:    r.Inode,
			DeviceID: r.Dev,
			Mode:     r.Mode,
			OwnerUID: &uid,
			GroupGID: &gid,
		}
	}
	return ev
}

func mapEBPFOp(code uint32, flags uint32) contracts.Operation {
	switch code {
	case 1:
		if flags&0o100 != 0 { // O_CREAT
			return contracts.OpFileCreate
		}
		if flags&0o1000 != 0 { // O_TRUNC
			return contracts.OpFileTruncate
		}
		return contracts.OpFileOpen
	case 2:
		return contracts.OpFileCreate
	case 3:
		return contracts.OpDirectoryCreate
	case 4:
		return contracts.OpFileDelete
	case 5:
		return contracts.OpDirectoryDelete
	case 6:
		return contracts.OpFileRename
	case 7:
		return contracts.OpFileTruncate
	case 8:
		return contracts.OpDirectoryList
	case 9:
		return contracts.OpFileExecute
	case 10:
		return contracts.OpPermissionChange
	case 11:
		return contracts.OpOwnerChange
	case 12:
		return contracts.OpExtendedAttributeChange
	case 13:
		return contracts.OpSymlinkCreate
	case 14:
		return contracts.OpHardlinkCreate
	case 15:
		return contracts.OpFileWrite
	case 16:
		return contracts.OpFileRead
	case 17:
		return contracts.OpDirectoryTraverse
	case 18:
		return contracts.OpACLChange
	case 19:
		return contracts.OpFileMove
	case 20:
		return contracts.OpFileWrite
	default:
		return contracts.OpFileOpen
	}
}

func classifyErrno(code int64) (contracts.Outcome, contracts.NativeStatusInfo, string) {
	abs := code
	if abs < 0 {
		abs = -abs
	}
	switch abs {
	case 1: // EPERM
		return contracts.OutcomeDenied, contracts.NativeStatusInfo{System: "errno", Code: code, Name: "EPERM", Raw: strconv.FormatInt(code, 10)}, "operation not permitted (EPERM)"
	case 13: // EACCES
		return contracts.OutcomeDenied, contracts.NativeStatusInfo{System: "errno", Code: code, Name: "EACCES", Raw: strconv.FormatInt(code, 10)}, "permission denied (EACCES)"
	case 30: // EROFS
		return contracts.OutcomeDenied, contracts.NativeStatusInfo{System: "errno", Code: code, Name: "EROFS", Raw: strconv.FormatInt(code, 10)}, "read-only filesystem (EROFS)"
	case 2: // ENOENT
		return contracts.OutcomeFailed, contracts.NativeStatusInfo{System: "errno", Code: code, Name: "ENOENT", Raw: strconv.FormatInt(code, 10)}, "no such file or directory (ENOENT)"
	case 17: // EEXIST
		return contracts.OutcomeFailed, contracts.NativeStatusInfo{System: "errno", Code: code, Name: "EEXIST", Raw: strconv.FormatInt(code, 10)}, "file exists (EEXIST)"
	case 16: // EBUSY
		return contracts.OutcomeFailed, contracts.NativeStatusInfo{System: "errno", Code: code, Name: "EBUSY", Raw: strconv.FormatInt(code, 10)}, "resource busy (EBUSY)"
	default:
		return contracts.OutcomeFailed, contracts.NativeStatusInfo{System: "errno", Code: code, Name: fmt.Sprintf("ERRNO_%d", abs), Raw: strconv.FormatInt(code, 10)}, fmt.Sprintf("syscall failed errno=%d", abs)
	}
}

func decodeOpenFlags(flags uint32, op contracts.Operation) []string {
	var out []string
	switch flags & 0x3 {
	case 0:
		out = append(out, "READ")
	case 1:
		out = append(out, "WRITE")
	case 2:
		out = append(out, "READ", "WRITE")
	}
	if flags&0o100 != 0 {
		out = append(out, "CREATE")
	}
	if flags&0o1000 != 0 {
		out = append(out, "TRUNCATE")
	}
	if flags&0o2000 != 0 {
		out = append(out, "APPEND")
	}
	if op == contracts.OpFileExecute {
		out = append(out, "EXECUTE")
	} else if op == contracts.OpDirectoryList {
		out = append(out, "LIST")
	}
	return out
}

func cString(buf []byte) string {
	idx := bytes.IndexByte(buf, 0)
	if idx >= 0 {
		buf = buf[:idx]
	}
	return strings.TrimSpace(string(buf))
}
