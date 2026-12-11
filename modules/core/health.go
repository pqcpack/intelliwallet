package core

import (
	"context"
	"fmt"
	"sync"
	"time"

	"github.com/fswatch-agent/contracts"
	"github.com/google/uuid"
)

// HealthMonitor tracks OS collector health, queue drops, and explicit coverage gaps.
// It guarantees the agent never reports HEALTHY during overflow, disconnect, or active gaps.
type HealthMonitor struct {
	mu             sync.Mutex
	activeGap      *contracts.MonitoringGap
	cleanDropTicks int
	lastNative     uint64
	lastIngest     uint64
	lastDBDrops    uint64
	lastWriteFails uint64
	lastState      contracts.HealthStatus
	store          *Store
	dispatcher     *AlertDispatcher
	roots          []contracts.ProtectedRootConfig
	reconcileNow   bool
}

// NewHealthMonitor creates a coverage-gap and health state tracker.
func NewHealthMonitor(store *Store, dispatcher *AlertDispatcher, roots []contracts.ProtectedRootConfig, reconcileOnRecovery bool) *HealthMonitor {
	return &HealthMonitor{
		store:        store,
		dispatcher:   dispatcher,
		roots:        roots,
		reconcileNow: reconcileOnRecovery,
		lastState: contracts.HealthStatus{
			State:           contracts.HealthStopped,
			LastHeartbeatAt: time.Now().UTC(),
		},
	}
}

// Evaluate inspects collector health and core queue drops, opening/closing gaps and triggering
// reconciliation and admin alerts when coverage is lost or restored.
func (h *HealthMonitor) Evaluate(ctx context.Context, src contracts.EventSource, m *Metrics, ingestCh chan<- contracts.Event) contracts.HealthStatus {
	now := time.Now().UTC()
	srcHealth := src.Health()
	ingestDrops := m.IngestDropped.Load()
	dbDrops := m.DBDropped.Load()
	writeFails := m.DBWriteFailed.Load()
	totalDropped := srcHealth.DroppedEvents + ingestDrops + dbDrops + writeFails

	h.mu.Lock()
	nativeDelta := uint64(0)
	if srcHealth.NativeLostEvents > h.lastNative {
		nativeDelta = srcHealth.NativeLostEvents - h.lastNative
		h.lastNative = srcHealth.NativeLostEvents
	}
	dropDelta := uint64(0)
	if ingestDrops > h.lastIngest {
		dropDelta += ingestDrops - h.lastIngest
		h.lastIngest = ingestDrops
	}
	if dbDrops > h.lastDBDrops {
		dropDelta += dbDrops - h.lastDBDrops
		h.lastDBDrops = dbDrops
	}
	writeDelta := uint64(0)
	if writeFails > h.lastWriteFails {
		writeDelta = writeFails - h.lastWriteFails
		h.lastWriteFails = writeFails
		dropDelta += writeDelta
	}

	incomplete := !srcHealth.Connected ||
		srcHealth.State == contracts.HealthDisconnected ||
		srcHealth.State == contracts.HealthGapDetected ||
		srcHealth.State == contracts.HealthDegraded ||
		srcHealth.ActiveGap ||
		nativeDelta > 0 ||
		dropDelta > 0

	if incomplete {
		h.cleanDropTicks = 0
	} else if h.activeGap != nil && h.cleanDropTicks < 2 {
		// Keep gap open through a stabilization window before marking coverage restored.
		h.cleanDropTicks++
		incomplete = true
	}

	var alertToSend *contracts.Alert
	var gapToPersist *contracts.MonitoringGap
	var reconcileSince *time.Time

	if incomplete {
		reason := srcHealth.Message
		if reason == "" {
			if !srcHealth.Connected {
				reason = "native event collector disconnected"
			} else if writeDelta > 0 {
				reason = fmt.Sprintf("event loss detected (native=%d, queue=%d, storage_write_failed=%d)", nativeDelta, dropDelta-writeDelta, writeDelta)
			} else if nativeDelta > 0 || dropDelta > 0 {
				reason = fmt.Sprintf("event loss detected (native=%d, queue=%d)", nativeDelta, dropDelta)
			} else {
				reason = "collector reported degraded state: " + string(srcHealth.State)
			}
		}

		if h.activeGap == nil {
			gap := &contracts.MonitoringGap{
				GapID:         uuid.NewString(),
				Backend:       src.Name(),
				Reason:        reason,
				StartedAt:     now,
				EstimatedLost: nativeDelta + dropDelta,
			}
			h.activeGap = gap
			copyGap := *gap
			gapToPersist = &copyGap
			alertToSend = &contracts.Alert{
				AlertID:   uuid.NewString(),
				RuleName:  "monitoring-coverage-gap",
				Severity:  contracts.SeverityCritical,
				CreatedAt: now,
				EventIDs:  []string{},
				Summary:   fmt.Sprintf("Monitoring gap started on %s: %s", src.Name(), reason),
				Path:      "*",
				Operation: contracts.OpMetadataRead,
				Outcome:   contracts.OutcomeUnknown,
				Actor:     "fswatch-agent",
			}
		} else {
			h.activeGap.EstimatedLost += nativeDelta + dropDelta
			copyGap := *h.activeGap
			gapToPersist = &copyGap
		}

		state := srcHealth.State
		if state == contracts.HealthHealthy || state == "" {
			state = contracts.HealthGapDetected
		}
		if !srcHealth.Connected {
			state = contracts.HealthDisconnected
		}
		combined := contracts.HealthStatus{
			State:            state,
			Backend:          src.Name(),
			Message:          reason,
			Connected:        srcHealth.Connected,
			QueueDepth:       srcHealth.QueueDepth,
			QueueCapacity:    srcHealth.QueueCapacity,
			DroppedEvents:    totalDropped,
			NativeLostEvents: srcHealth.NativeLostEvents,
			LastEventAt:      srcHealth.LastEventAt,
			LastHeartbeatAt:  now,
			ActiveGap:        true,
		}
		h.lastState = combined
		h.mu.Unlock()

		if gapToPersist != nil && h.store != nil {
			_ = h.store.UpsertMonitoringGap(ctx, *gapToPersist)
		}
		if alertToSend != nil && h.dispatcher != nil {
			h.dispatcher.Dispatch(ctx, *alertToSend)
		}
		if h.store != nil {
			_ = h.store.SaveHealthSnapshot(ctx, combined)
		}
		return combined
	}

	// Source is now healthy & connected. Close any open gap and run reconciliation.
	var closedGap *contracts.MonitoringGap
	if h.activeGap != nil {
		since := h.activeGap.StartedAt
		reconcileSince = &since
		ended := now
		h.activeGap.EndedAt = &ended
		copyGap := *h.activeGap
		closedGap = &copyGap
		h.activeGap = nil
	}

	healthy := contracts.HealthStatus{
		State:            contracts.HealthHealthy,
		Backend:          src.Name(),
		Message:          srcHealth.Message,
		Connected:        true,
		QueueDepth:       srcHealth.QueueDepth,
		QueueCapacity:    srcHealth.QueueCapacity,
		DroppedEvents:    totalDropped,
		NativeLostEvents: srcHealth.NativeLostEvents,
		LastEventAt:      srcHealth.LastEventAt,
		LastHeartbeatAt:  now,
		ActiveGap:        false,
	}
	h.lastState = healthy
	h.mu.Unlock()

	if closedGap != nil {
		if h.reconcileNow && reconcileSince != nil {
			if rec, ok := src.(contracts.Reconciler); ok {
				count, err := rec.Reconcile(ctx, *reconcileSince, h.roots, ingestCh)
				if err == nil {
					closedGap.Reconciled = true
					closedGap.ReconciliationNotes = fmt.Sprintf("reconciled %d events since %s", count, reconcileSince.Format(time.RFC3339))
				} else {
					closedGap.ReconciliationNotes = fmt.Sprintf("reconciliation error: %v", err)
				}
			} else {
				closedGap.ReconciliationNotes = "collector does not implement Reconciler"
			}
		}
		if h.store != nil {
			_ = h.store.UpsertMonitoringGap(ctx, *closedGap)
		}
		if h.dispatcher != nil {
			h.dispatcher.Dispatch(ctx, contracts.Alert{
				AlertID:   uuid.NewString(),
				RuleName:  "monitoring-coverage-restored",
				Severity:  contracts.SeverityInfo,
				CreatedAt: now,
				EventIDs:  []string{},
				Summary:   fmt.Sprintf("Monitoring gap closed on %s (%s)", src.Name(), closedGap.ReconciliationNotes),
				Path:      "*",
				Operation: contracts.OpMetadataRead,
				Outcome:   contracts.OutcomeCompleted,
				Actor:     "fswatch-agent",
			})
		}
	}

	if h.store != nil {
		_ = h.store.SaveHealthSnapshot(ctx, healthy)
	}
	return healthy
}

// Current returns the last evaluated health status.
func (h *HealthMonitor) Current() contracts.HealthStatus {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.lastState
}

// HasUnreportedLoss reports whether live drop/native counters have advanced beyond last Evaluate.
func (h *HealthMonitor) HasUnreportedLoss(srcHealth contracts.HealthStatus, ingestDrops, dbDrops uint64) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.activeGap != nil ||
		srcHealth.NativeLostEvents > h.lastNative ||
		ingestDrops > h.lastIngest ||
		dbDrops > h.lastDBDrops
}
