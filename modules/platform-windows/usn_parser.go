package platformwindows

import (
	"encoding/binary"
	"fmt"
	"time"
	"unicode/utf16"

	"github.com/fswatch-agent/contracts"
)

const (
	usnReasonDataOverwrite      = 0x00000001
	usnReasonDataExtend         = 0x00000002
	usnReasonDataTruncation     = 0x00000004
	usnReasonFileCreate         = 0x00000100
	usnReasonFileDelete         = 0x00000200
	usnReasonSecurityChange     = 0x00000800
	usnReasonRenameOldName      = 0x00001000
	usnReasonRenameNewName      = 0x00002000
	usnReasonBasicInfoChange    = 0x00008000
	usnReasonHardLinkChange     = 0x00010000
	usnReasonReparsePointChange = 0x00100000
	usnReasonStreamChange       = 0x00200000
	usnAttrDirectory            = 0x00000010
)

// USNRecord captures parsed fields from Windows USN_RECORD_V2 returned by FSCTL_READ_USN_JOURNAL.
type USNRecord struct {
	RecordLength   uint32
	MajorVersion   uint16
	MinorVersion   uint16
	FileRefNumber  uint64
	ParentRefNum   uint64
	USN            uint64
	Timestamp      time.Time
	Reason         uint32
	SourceInfo     uint32
	SecurityID     uint32
	FileAttributes uint32
	FileName       string
}

// ParseUSNJournalBuffer parses raw FSCTL_READ_USN_JOURNAL output (starting with 8-byte next USN)
// into USNRecord entries for gap reconciliation.
func ParseUSNJournalBuffer(buf []byte) (nextUSN uint64, records []USNRecord, err error) {
	if len(buf) < 8 {
		return 0, nil, fmt.Errorf("short USN buffer: %d bytes", len(buf))
	}
	nextUSN = binary.LittleEndian.Uint64(buf[0:8])
	off := 8
	for off+60 <= len(buf) {
		recLen := int(binary.LittleEndian.Uint32(buf[off : off+4]))
		if recLen < 60 || off+recLen > len(buf) {
			break
		}
		maj := binary.LittleEndian.Uint16(buf[off+4 : off+6])
		min := binary.LittleEndian.Uint16(buf[off+6 : off+8])
		if maj != 2 {
			off += recLen
			continue
		}
		fileRef := binary.LittleEndian.Uint64(buf[off+8 : off+16])
		parentRef := binary.LittleEndian.Uint64(buf[off+16 : off+24])
		usn := binary.LittleEndian.Uint64(buf[off+24 : off+32])
		ft := int64(binary.LittleEndian.Uint64(buf[off+32 : off+40]))
		reason := binary.LittleEndian.Uint32(buf[off+40 : off+44])
		srcInfo := binary.LittleEndian.Uint32(buf[off+44 : off+48])
		secID := binary.LittleEndian.Uint32(buf[off+48 : off+52])
		attrs := binary.LittleEndian.Uint32(buf[off+52 : off+56])
		nameLen := int(binary.LittleEndian.Uint16(buf[off+56 : off+58]))
		nameOff := int(binary.LittleEndian.Uint16(buf[off+58 : off+60]))

		var name string
		if nameLen > 0 && nameOff >= 60 && off+nameOff+nameLen <= off+recLen {
			rawName := buf[off+nameOff : off+nameOff+nameLen]
			u16 := make([]uint16, len(rawName)/2)
			for i := range u16 {
				u16[i] = binary.LittleEndian.Uint16(rawName[i*2 : i*2+2])
			}
			name = string(utf16.Decode(u16))
		}
		records = append(records, USNRecord{
			RecordLength:   uint32(recLen),
			MajorVersion:   maj,
			MinorVersion:   min,
			FileRefNumber:  fileRef,
			ParentRefNum:   parentRef,
			USN:            usn,
			Timestamp:      filetimeToTime(ft),
			Reason:         reason,
			SourceInfo:     srcInfo,
			SecurityID:     secID,
			FileAttributes: attrs,
			FileName:       name,
		})
		off += recLen
	}
	return nextUSN, records, nil
}

// ToReconciliationEvent converts a USNRecord into a PhaseReconciliation contracts.Event.
func (u USNRecord) ToReconciliationEvent(rootPath, volumeID string) contracts.Event {
	op := usnReasonToOp(u.Reason, u.FileAttributes)
	objType := contracts.ObjectFile
	if u.FileAttributes&usnAttrDirectory != 0 {
		objType = contracts.ObjectDirectory
	}
	resTS := u.Timestamp
	return contracts.Event{
		CorrelationID:       fmt.Sprintf("usn-%s-%d", volumeID, u.USN),
		SourceBackend:       "windows-usn-journal",
		SourceEventID:       fmt.Sprintf("usn:%d", u.USN),
		EventPhase:          contracts.PhaseReconciliation,
		Operation:           op,
		ObjectType:          objType,
		ObjectID:            fmt.Sprintf("%016x", u.FileRefNumber),
		VolumeID:            volumeID,
		CurrentPath:         rootPath + "/" + u.FileName,
		Attempted:           true,
		Outcome:             contracts.OutcomeCompleted,
		NativeStatus:        contracts.NativeStatusInfo{System: "NTSTATUS", Code: 0, Name: "USN_RECONCILED"},
		AttemptTimestamp:    u.Timestamp,
		ResultTimestamp:     &resTS,
		CollectionTimestamp: time.Now().UTC(),
		ObservedDirectly:    false,
		AfterMetadata: &contracts.FileMetadata{
			Attributes: u.FileAttributes,
			FileIndex:  fmt.Sprintf("%016x", u.FileRefNumber),
			USN:        u.USN,
		},
	}
}

func usnReasonToOp(reason, attrs uint32) contracts.Operation {
	isDir := attrs&usnAttrDirectory != 0
	switch {
	case reason&usnReasonFileDelete != 0:
		if isDir {
			return contracts.OpDirectoryDelete
		}
		return contracts.OpFileDelete
	case reason&usnReasonFileCreate != 0:
		if isDir {
			return contracts.OpDirectoryCreate
		}
		return contracts.OpFileCreate
	case reason&(usnReasonRenameNewName|usnReasonRenameOldName) != 0:
		return contracts.OpFileRename
	case reason&usnReasonSecurityChange != 0:
		return contracts.OpACLChange
	case reason&usnReasonDataTruncation != 0:
		return contracts.OpFileTruncate
	case reason&(usnReasonDataOverwrite|usnReasonDataExtend) != 0:
		return contracts.OpFileWrite
	case reason&usnReasonHardLinkChange != 0:
		return contracts.OpHardlinkCreate
	case reason&usnReasonBasicInfoChange != 0:
		return contracts.OpFileAttributeChange
	default:
		return contracts.OpMetadataChange
	}
}
