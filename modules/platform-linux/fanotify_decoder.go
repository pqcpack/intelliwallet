package platformlinux

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"time"

	"github.com/fswatch-agent/contracts"
)

const (
	fanotifyMetaSize = 24
	fanAccess        = 0x00000001
	fanModify        = 0x00000002
	fanCloseWrite    = 0x00000008
	fanCloseNoWrite  = 0x00000010
	fanOpen          = 0x00000020
	fanMovedFrom     = 0x00000040
	fanMovedTo       = 0x00000080
	fanCreate        = 0x00000100
	fanDelete        = 0x00000200
	fanDeleteSelf    = 0x00000400
	fanMoveSelf      = 0x00000800
	fanOpenExec      = 0x00001000
	fanQOverflow     = 0x00004000
	fanOpenPerm      = 0x00010000
	fanAccessPerm    = 0x00020000
	fanOpenExecPerm  = 0x00040000
	fanOnDir         = 0x40000000
	fanEventInfoFID  = 1
	fanEventInfoDFID = 2
	fanAllowResponse = 0x01
)

// FanotifyEventMeta mirrors struct fanotify_event_metadata from <linux/fanotify.h>.
type FanotifyEventMeta struct {
	EventLen    uint32
	Vers        uint8
	Reserved    uint8
	MetadataLen uint16
	Mask        uint64
	FD          int32
	PID         int32
}

// DecodedFanotifyFrame pairs a parsed metadata header with any trailing info records.
type DecodedFanotifyFrame struct {
	Meta         FanotifyEventMeta
	RequiresPerm bool
	Overflow     bool
	InfoPayload  []byte
}

// DecodeFanotifyBuffer parses a batch of fanotify_event_metadata records safely without overflowing bounds.
func DecodeFanotifyBuffer(buf []byte) ([]DecodedFanotifyFrame, error) {
	var frames []DecodedFanotifyFrame
	off := 0
	for off < len(buf) {
		if len(buf)-off < fanotifyMetaSize {
			return frames, fmt.Errorf("truncated fanotify metadata at offset %d", off)
		}
		var m FanotifyEventMeta
		if err := binary.Read(bytes.NewReader(buf[off:off+fanotifyMetaSize]), binary.LittleEndian, &m); err != nil {
			return frames, err
		}
		if m.EventLen < fanotifyMetaSize || off+int(m.EventLen) > len(buf) {
			return frames, fmt.Errorf("invalid fanotify event_len=%d at offset %d", m.EventLen, off)
		}
		var payload []byte
		if int(m.MetadataLen) < int(m.EventLen) && int(m.MetadataLen) >= fanotifyMetaSize {
			payload = append([]byte(nil), buf[off+int(m.MetadataLen):off+int(m.EventLen)]...)
		}
		frames = append(frames, DecodedFanotifyFrame{
			Meta:         m,
			RequiresPerm: m.Mask&(fanOpenPerm|fanAccessPerm|fanOpenExecPerm) != 0,
			Overflow:     m.Mask&fanQOverflow != 0,
			InfoPayload:  payload,
		})
		off += int(m.EventLen)
	}
	return frames, nil
}

// FanotifyFrameToEvent maps a decoded fanotify frame into a contracts.Event.
func FanotifyFrameToEvent(frame DecodedFanotifyFrame, resolvedPath string, now time.Time) contracts.Event {
	op := mapFanotifyOp(frame.Meta.Mask)
	phase := contracts.PhaseResult
	outcome := contracts.OutcomeCompleted
	if frame.RequiresPerm {
		phase = contracts.PhaseAttempt
		// Monitor-only: fanotify returns FAN_ALLOW, so OS DAC/MAC may still deny afterwards.
		outcome = contracts.OutcomePending
	}
	objType := contracts.ObjectFile
	if frame.Meta.Mask&fanOnDir != 0 {
		objType = contracts.ObjectDirectory
	}
	return contracts.Event{
		CorrelationID:   fmt.Sprintf("fan-%d-%d-%x", frame.Meta.PID, now.UnixNano(), frame.Meta.Mask),
		SourceBackend:   "linux-fanotify",
		SourceEventID:   fmt.Sprintf("fan:%d:%x", frame.Meta.PID, frame.Meta.Mask),
		EventPhase:      phase,
		Operation:       op,
		ObjectType:      objType,
		CurrentPath:     resolvedPath,
		RequestedAccess: fanotifyAccessStrings(frame.Meta.Mask),
		Process: contracts.ProcessIdentity{
			PID: uint32(frame.Meta.PID),
		},
		Attempted:           true,
		Outcome:             outcome,
		NativeStatus:        contracts.NativeStatusInfo{System: "errno", Code: 0, Name: "FAN_NOTIFY"},
		AttemptTimestamp:    now,
		CollectionTimestamp: now,
		ObservedDirectly:    true,
	}
}

func mapFanotifyOp(mask uint64) contracts.Operation {
	switch {
	case mask&(fanOpenExec|fanOpenExecPerm) != 0:
		return contracts.OpFileExecute
	case mask&fanCreate != 0:
		if mask&fanOnDir != 0 {
			return contracts.OpDirectoryCreate
		}
		return contracts.OpFileCreate
	case mask&(fanDelete|fanDeleteSelf) != 0:
		if mask&fanOnDir != 0 {
			return contracts.OpDirectoryDelete
		}
		return contracts.OpFileDelete
	case mask&(fanMovedFrom|fanMovedTo|fanMoveSelf) != 0:
		return contracts.OpFileRename
	case mask&(fanModify|fanCloseWrite) != 0:
		return contracts.OpFileWrite
	case mask&(fanAccess|fanAccessPerm) != 0:
		if mask&fanOnDir != 0 {
			return contracts.OpDirectoryList
		}
		return contracts.OpFileRead
	default:
		return contracts.OpFileOpen
	}
}

func fanotifyAccessStrings(mask uint64) []string {
	var out []string
	if mask&(fanOpen|fanOpenPerm) != 0 {
		out = append(out, "OPEN")
	}
	if mask&(fanAccess|fanAccessPerm) != 0 {
		out = append(out, "READ")
	}
	if mask&(fanModify|fanCloseWrite) != 0 {
		out = append(out, "WRITE")
	}
	if mask&(fanOpenExec|fanOpenExecPerm) != 0 {
		out = append(out, "EXECUTE")
	}
	return out
}
