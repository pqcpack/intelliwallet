//go:build windows

package platformwindows

import (
	"context"
	"encoding/binary"
	"path/filepath"
	"strings"

	"github.com/fswatch-agent/contracts"
	"golang.org/x/sys/windows"
)

const fsctlReadUSNJournal = 0x000900bb

type readUSNJournalDataV0 struct {
	StartUSN          uint64
	ReasonMask        uint32
	ReturnOnlyOnClose uint32
	Timeout           uint64
	BytesToWaitFor    uint64
	UsnJournalID      uint64
}

// ReconcileUSNVolume opens the NTFS volume handle and reads USN Journal records for gap recovery.
func ReconcileUSNVolume(ctx context.Context, rootPath string, out chan<- contracts.Event) (int, error) {
	vol := filepath.VolumeName(rootPath)
	if vol == "" || !strings.HasSuffix(vol, ":") {
		return 0, nil
	}
	devPath := `\\.\` + vol
	pPtr, err := windows.UTF16PtrFromString(devPath)
	if err != nil {
		return 0, err
	}
	h, err := windows.CreateFile(pPtr, windows.GENERIC_READ, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE, nil, windows.OPEN_EXISTING, 0, 0)
	if err != nil {
		return 0, err
	}
	defer windows.CloseHandle(h)

	in := readUSNJournalDataV0{
		ReasonMask: 0xFFFFFFFF,
	}
	var inBuf [40]byte
	binary.LittleEndian.PutUint64(inBuf[0:8], in.StartUSN)
	binary.LittleEndian.PutUint32(inBuf[8:12], in.ReasonMask)

	outBuf := make([]byte, 65536)
	var bytesRet uint32
	if err := windows.DeviceIoControl(h, fsctlReadUSNJournal, &inBuf[0], uint32(len(inBuf)), &outBuf[0], uint32(len(outBuf)), &bytesRet, nil); err != nil {
		return 0, err
	}
	_, recs, err := ParseUSNJournalBuffer(outBuf[:bytesRet])
	if err != nil {
		return 0, err
	}
	sent := 0
	for _, r := range recs {
		if ctx.Err() != nil {
			break
		}
		ev := r.ToReconciliationEvent(strings.ReplaceAll(rootPath, `\`, `/`), vol)
		select {
		case out <- ev:
			sent++
		default:
		}
	}
	return sent, nil
}
