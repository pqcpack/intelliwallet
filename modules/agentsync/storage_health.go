package agentsync

import (
	"fmt"
	"os"
	"path/filepath"

	"github.com/fswatch-agent/contracts"
)

// Default local storage thresholds (overridable in Config).
const (
	DefaultMinFreeBytes uint64 = 512 << 20 // below this, storage is DEGRADED (critically low)
)

// StorageHealthFor measures the agent SQLite footprint and free disk space and classifies it.
// Critically low space or an exceeded local quota is reported as DEGRADED; it is never hidden.
func StorageHealthFor(dbPath string, minFree uint64, maxDB int64) contracts.StorageHealth {
	h := contracts.StorageHealth{State: contracts.HealthHealthy, DBPath: dbPath, MinFreeBytes: minFree, MaxDBBytes: maxDB}
	for _, suffix := range []string{"", "-wal", "-shm"} {
		if st, err := os.Stat(dbPath + suffix); err == nil {
			h.DBBytes += st.Size()
		}
	}
	free, total, err := diskSpace(filepath.Dir(dbPath))
	if err != nil {
		h.State = contracts.HealthDegraded
		h.Message = "free disk space unavailable: " + err.Error()
		return h
	}
	h.FreeBytes, h.TotalBytes = free, total
	if minFree > 0 && free < minFree {
		h.State = contracts.HealthDegraded
		h.Message = fmt.Sprintf("critically low disk space: %d bytes free (minimum %d)", free, minFree)
	}
	if maxDB > 0 && h.DBBytes > maxDB {
		h.State = contracts.HealthDegraded
		h.Message = fmt.Sprintf("local event store %d bytes exceeds quota %d bytes; unsynchronized events are retained", h.DBBytes, maxDB)
	}
	return h
}
