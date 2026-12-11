package core

import (
	"encoding/json"
	"net/http"
	"net/http/pprof"
	"runtime"
	"sync/atomic"
	"time"
)

// Metrics stores lock-free performance and event-loss counters.
type Metrics struct {
	EventsReceived    atomic.Uint64
	AttemptsObserved  atomic.Uint64
	ResultsCorrelated atomic.Uint64
	OutcomesDenied    atomic.Uint64
	OutcomesUnknown   atomic.Uint64
	EventsDeduped     atomic.Uint64
	EventsFilteredOut atomic.Uint64
	EventsPersisted   atomic.Uint64
	IngestDropped     atomic.Uint64
	DBDropped         atomic.Uint64
	// DBWriteFailed counts events that reached the writer but could not be persisted (for example
	// a full disk); like queue drops they open a monitoring gap with an event-loss record.
	DBWriteFailed     atomic.Uint64
	AlertDropped      atomic.Uint64
	AlertsGenerated   atomic.Uint64
	AlertsDelivered   atomic.Uint64
	AlertsFailed      atomic.Uint64
	AlertsRateLimited atomic.Uint64
	// AlertsSuppressed counts alerts merged into an administrator-suppressed alert.
	AlertsSuppressed atomic.Uint64
	// AlertsMerged counts evidence merges from deduplication / per-rule rate limiting.
	AlertsMerged atomic.Uint64
	// AlertPersistFailed counts alerts that could not be written to SQLite.
	AlertPersistFailed atomic.Uint64
	DBWriteLatencyNs   atomic.Uint64
	AlertLatencyNs     atomic.Uint64
	StartedAt          time.Time
}

// NewMetrics initializes an atomic metrics registry.
func NewMetrics() *Metrics {
	return &Metrics{StartedAt: time.Now().UTC()}
}

// Snapshot returns a serializable metrics & Go runtime resource snapshot.
type Snapshot struct {
	UptimeSeconds     float64 `json:"uptime_seconds"`
	Goroutines        int     `json:"goroutines"`
	HeapAllocBytes    uint64  `json:"heap_alloc_bytes"`
	HeapSysBytes      uint64  `json:"heap_sys_bytes"`
	EventsReceived    uint64  `json:"events_received"`
	AttemptsObserved  uint64  `json:"attempts_observed"`
	ResultsCorrelated uint64  `json:"results_correlated"`
	OutcomesDenied    uint64  `json:"outcomes_denied"`
	OutcomesUnknown   uint64  `json:"outcomes_unknown"`
	EventsDeduped     uint64  `json:"events_deduped"`
	EventsFilteredOut uint64  `json:"events_filtered_out"`
	EventsPersisted   uint64  `json:"events_persisted"`
	IngestDropped     uint64  `json:"ingest_dropped"`
	DBDropped         uint64  `json:"db_dropped"`
	DBWriteFailed     uint64  `json:"db_write_failed"`
	AlertDropped      uint64  `json:"alert_dropped"`
	AlertsGenerated   uint64  `json:"alerts_generated"`
	AlertsDelivered   uint64  `json:"alerts_delivered"`
	AlertsFailed      uint64  `json:"alerts_failed"`
	AlertsRateLimited uint64  `json:"alerts_rate_limited"`
	AlertsSuppressed  uint64  `json:"alerts_suppressed"`
	AlertsMerged      uint64  `json:"alerts_merged"`
	AlertPersistFail  uint64  `json:"alert_persist_failed"`
	LastDBBatchMs     float64 `json:"last_db_batch_ms"`
	LastAlertMs       float64 `json:"last_alert_ms"`
}

// Snapshot captures current counters and runtime memory/goroutine usage.
func (m *Metrics) Snapshot() Snapshot {
	var mem runtime.MemStats
	runtime.ReadMemStats(&mem)
	return Snapshot{
		UptimeSeconds:     time.Since(m.StartedAt).Seconds(),
		Goroutines:        runtime.NumGoroutine(),
		HeapAllocBytes:    mem.HeapAlloc,
		HeapSysBytes:      mem.HeapSys,
		EventsReceived:    m.EventsReceived.Load(),
		AttemptsObserved:  m.AttemptsObserved.Load(),
		ResultsCorrelated: m.ResultsCorrelated.Load(),
		OutcomesDenied:    m.OutcomesDenied.Load(),
		OutcomesUnknown:   m.OutcomesUnknown.Load(),
		EventsDeduped:     m.EventsDeduped.Load(),
		EventsFilteredOut: m.EventsFilteredOut.Load(),
		EventsPersisted:   m.EventsPersisted.Load(),
		IngestDropped:     m.IngestDropped.Load(),
		DBDropped:         m.DBDropped.Load(),
		DBWriteFailed:     m.DBWriteFailed.Load(),
		AlertDropped:      m.AlertDropped.Load(),
		AlertsGenerated:   m.AlertsGenerated.Load(),
		AlertsDelivered:   m.AlertsDelivered.Load(),
		AlertsFailed:      m.AlertsFailed.Load(),
		AlertsRateLimited: m.AlertsRateLimited.Load(),
		AlertsSuppressed:  m.AlertsSuppressed.Load(),
		AlertsMerged:      m.AlertsMerged.Load(),
		AlertPersistFail:  m.AlertPersistFailed.Load(),
		LastDBBatchMs:     float64(m.DBWriteLatencyNs.Load()) / 1e6,
		LastAlertMs:       float64(m.AlertLatencyNs.Load()) / 1e6,
	}
}

// NewObservabilityMux exposes /metrics and optional /debug/pprof handlers for loopback diagnostics.
func NewObservabilityMux(m *Metrics, enablePprof bool) *http.ServeMux {
	mux := http.NewServeMux()
	mux.HandleFunc("/metrics", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(m.Snapshot())
	})
	if enablePprof {
		mux.HandleFunc("/debug/pprof/", pprof.Index)
		mux.HandleFunc("/debug/pprof/cmdline", pprof.Cmdline)
		mux.HandleFunc("/debug/pprof/profile", pprof.Profile)
		mux.HandleFunc("/debug/pprof/symbol", pprof.Symbol)
		mux.HandleFunc("/debug/pprof/trace", pprof.Trace)
	}
	return mux
}
