package core

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/fswatch-agent/contracts"
)

// Age-based retention must never delete events a consumer (server sync) has not acknowledged.
func TestRetentionHoldKeepsUndeliveredEvents(t *testing.T) {
	ctx := context.Background()
	s, _ := openTestStore(t)
	old := time.Now().UTC().Add(-40 * 24 * time.Hour)
	var evs []contracts.Event
	for _, id := range []string{"r1", "r2", "r3", "r4"} {
		evs = append(evs, scEvent(id, old, nil))
	}
	evs = append(evs, scEvent("fresh", time.Now().UTC(), nil))
	if err := s.InsertEventBatch(ctx, evs); err != nil {
		t.Fatal(err)
	}
	rows, err := s.QueryEventRows(ctx, EventFilter{Limit: 10})
	if err != nil || len(rows) != 5 {
		t.Fatalf("rows: %v %d", err, len(rows))
	}
	seq := map[string]int64{}
	for _, r := range rows {
		seq[r.Event.EventID] = r.SeqID
	}
	cutoff := time.Now().UTC().Add(-30 * 24 * time.Hour)

	if err := s.SetRetentionHold(ctx, "sync", seq["r2"]); err != nil {
		t.Fatal(err)
	}
	if err := s.SetRetentionHold(ctx, "", 1); err == nil {
		t.Fatal("empty holder accepted")
	}
	n, err := s.PruneOlderThan(ctx, cutoff)
	if err != nil || n != 2 {
		t.Fatalf("prune with hold: deleted %d, err %v (want r1, r2 only)", n, err)
	}
	held, holder, err := s.RetentionHeldBack(ctx, cutoff)
	if err != nil || held != 2 || holder != "sync" {
		t.Fatalf("held back: %d %q %v", held, holder, err)
	}
	// A second, lower hold wins (the lowest consumer bounds retention).
	if err := s.SetRetentionHold(ctx, "other", 0); err != nil {
		t.Fatal(err)
	}
	_ = s.SetRetentionHold(ctx, "sync", seq["r4"])
	if n, _ := s.PruneOlderThan(ctx, cutoff); n != 0 {
		t.Fatalf("lowest hold must win, deleted %d", n)
	}
	_ = s.ReleaseRetentionHold(ctx, "other")
	if n, _ := s.PruneOlderThan(ctx, cutoff); n != 2 {
		t.Fatalf("after release: deleted %d, want 2", n)
	}
	if held, _, _ := s.RetentionHeldBack(ctx, cutoff); held != 0 {
		t.Fatalf("nothing should remain held, got %d", held)
	}
	if got, _ := s.QueryEventRows(ctx, EventFilter{Limit: 10}); len(got) != 1 || got[0].Event.EventID != "fresh" {
		t.Fatalf("fresh event must survive: %+v", got)
	}
	// Without any hold, retention is purely age-based (unchanged behaviour).
	_ = s.ReleaseRetentionHold(ctx, "sync")
	if held, holder, err := s.RetentionHeldBack(ctx, cutoff); err != nil || held != 0 || holder != "" {
		t.Fatalf("no hold: %d %q %v", held, holder, err)
	}
}

func TestQueryEventRowsWithMetadataBatch(t *testing.T) {
	ctx := context.Background()
	s, _ := openTestStore(t)
	now := time.Now().UTC()
	evs := []contracts.Event{
		scEvent("m1", now, func(e *contracts.Event) {
			e.BeforeMetadata = &contracts.FileMetadata{Size: 10, Permissions: "0644", OwnerUID: u32p(1001)}
			e.AfterMetadata = &contracts.FileMetadata{Size: 42, Permissions: "0600", OwnerUID: u32p(0)}
		}),
		scEvent("m2", now, nil),
	}
	if err := s.InsertEventBatch(ctx, evs); err != nil {
		t.Fatal(err)
	}
	plain, _ := s.QueryEventRows(ctx, EventFilter{Limit: 10})
	for _, r := range plain {
		if r.Event.BeforeMetadata != nil || r.Event.AfterMetadata != nil {
			t.Fatal("metadata must be opt-in")
		}
	}
	rows, err := s.QueryEventRows(ctx, EventFilter{Limit: 10, WithMetadata: true})
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range rows {
		switch r.Event.EventID {
		case "m1":
			b, a := r.Event.BeforeMetadata, r.Event.AfterMetadata
			if b == nil || a == nil || b.Size != 10 || a.Size != 42 || a.Permissions != "0600" || a.OwnerUID == nil || *a.OwnerUID != 0 {
				t.Fatalf("m1 metadata: before %+v after %+v", b, a)
			}
		case "m2":
			if r.Event.BeforeMetadata != nil || r.Event.AfterMetadata != nil {
				t.Fatal("m2 has no metadata; none may be invented")
			}
		}
	}
}

// Events that reach the writer but cannot be persisted are recorded as an event-loss gap.
func TestStorageWriteFailuresOpenLossGap(t *testing.T) {
	ctx := context.Background()
	s, _ := openTestStore(t)
	src := &mockSource{}
	_ = src.Start(ctx, nil, nil)
	m := &Metrics{}
	h := NewHealthMonitor(s, nil, nil, false)
	if st := h.Evaluate(ctx, src, m, nil); st.State != contracts.HealthHealthy {
		t.Fatalf("baseline: %s", st.State)
	}
	m.DBWriteFailed.Add(5)
	st := h.Evaluate(ctx, src, m, nil)
	if !st.ActiveGap || st.State != contracts.HealthGapDetected || st.DroppedEvents != 5 {
		t.Fatalf("write failure must open a gap: %+v", st)
	}
	gaps, err := s.QueryMonitoringGaps(ctx)
	if err != nil || len(gaps) != 1 {
		t.Fatalf("gaps: %v %d", err, len(gaps))
	}
	if gaps[0].EstimatedLost != 5 || !strings.Contains(gaps[0].Reason, "storage_write_failed=5") {
		t.Fatalf("loss record: %+v", gaps[0])
	}
}
