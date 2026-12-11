package core

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"sort"
	"sync"
	"testing"
	"time"

	"github.com/fswatch-agent/contracts"
)

func openTestStore(t testing.TB) (*Store, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "sc.db")
	s, err := OpenStore(contracts.StorageConfig{Driver: "sqlite", Path: path, WALMode: true, MaxOpenConnections: 4})
	if err != nil {
		t.Fatalf("OpenStore: %v", err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s, path
}

func u32p(v uint32) *uint32 { return &v }

// scEvent builds a realistic stored event; mut adjusts it per scenario.
func scEvent(id string, ts time.Time, mut func(*contracts.Event)) contracts.Event {
	ev := contracts.Event{
		EventID: id, CorrelationID: "corr-" + id, AgentID: "agent-1", HostID: "host-a", OS: "linux",
		SourceBackend: "fanotify", EventPhase: contracts.PhaseResult, Operation: contracts.OpFileWrite,
		ObjectType: contracts.ObjectFile, CurrentPath: "/srv/data/report.txt",
		Actor:   contracts.Actor{Type: contracts.ActorLocalUser, Username: "bob", UID: u32p(1001), GID: u32p(1001), AuthType: contracts.AuthInteractive},
		Process: contracts.ProcessIdentity{PID: 4100, PPID: 1, Executable: "/usr/bin/vim"},
		Session: contracts.SessionContext{SessionID: "tty1", Protocol: contracts.AuthInteractive},
		Outcome: contracts.OutcomeCompleted, AttemptTimestamp: ts, CollectionTimestamp: ts, IngestionTimestamp: ts,
		AttributionConfidence: contracts.ConfidenceHigh, ObservedDirectly: true,
	}
	if mut != nil {
		mut(&ev)
	}
	return ev
}

func eventIDs(rows []EventRow) []string {
	out := make([]string, 0, len(rows))
	for _, r := range rows {
		out = append(out, r.Event.EventID)
	}
	sort.Strings(out)
	return out
}

func sameIDs(t *testing.T, label string, got []string, want ...string) {
	t.Helper()
	sort.Strings(want)
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("%s: got %v, want %v", label, got, want)
	}
}

// seedFilterCorpus stores a mixed corpus covering the user, process, remote, system and
// filesystem dimensions of the shared filter engine.
func seedFilterCorpus(t *testing.T, s *Store, now time.Time) {
	t.Helper()
	evs := []contracts.Event{
		// Denied remote SSH READ attempt on /etc/ssh by alice from IPv4 203.0.113.7.
		scEvent("ssh-denied", now.Add(-2*time.Hour), func(e *contracts.Event) {
			e.EventPhase, e.Operation, e.Outcome, e.CurrentPath = contracts.PhaseAttempt, contracts.OpFileRead, contracts.OutcomeDenied, "/etc/ssh/sshd_config"
			e.Actor = contracts.Actor{Type: contracts.ActorRemoteUser, Username: "alice", UID: u32p(1002), AuthType: contracts.AuthSSH}
			e.Process = contracts.ProcessIdentity{PID: 5100, PPID: 5000, Executable: "/usr/bin/cat"}
			e.Session = contracts.SessionContext{SessionID: "ssh-42", Protocol: contracts.AuthSSH, RemoteIP: "203.0.113.7", RemotePort: 51544, LoginUsername: "alice", Correlated: true}
		}),
		// RDP modification from IPv6 on Windows by carol.
		scEvent("rdp-write", now.Add(-3*time.Hour), func(e *contracts.Event) {
			e.HostID, e.OS, e.SourceBackend, e.CurrentPath = "win-01", "windows", "etw", "C:/Users/Shared/budget.xlsx"
			e.Actor = contracts.Actor{Type: contracts.ActorRemoteUser, Username: "carol", WindowsSID: "S-1-5-21-1-2-3-1104", AuthType: contracts.AuthRDP}
			e.Process = contracts.ProcessIdentity{PID: 800, PPID: 700, Executable: "C:/Program Files/Office/excel.exe"}
			e.Session = contracts.SessionContext{SessionID: "rdp-2", Protocol: contracts.AuthRDP, RemoteIP: "2001:db8::25", Correlated: true}
		}),
		// Windows service changing ownership of a system directory, 3 days ago.
		scEvent("svc-owner", now.Add(-72*time.Hour), func(e *contracts.Event) {
			e.HostID, e.OS, e.SourceBackend, e.Operation, e.CurrentPath = "win-01", "windows", "etw", contracts.OpOwnerChange, "C:/Windows/System32/drivers/etc/hosts"
			e.Actor = contracts.Actor{Type: contracts.ActorServiceAccount, Username: "SYSTEM", ServiceIdentity: "UpdateSvc", AuthType: contracts.AuthService}
			e.Process = contracts.ProcessIdentity{PID: 912, PPID: 600, Executable: "C:/Windows/System32/svchost.exe"}
			e.Session = contracts.SessionContext{Protocol: contracts.AuthService}
		}),
		// Local write with LIKE metacharacters in the path.
		scEvent("local-like", now.Add(-10*time.Minute), func(e *contracts.Event) {
			e.CurrentPath = "/srv/data/100%_done.txt"
		}),
		// Local write that a naive LIKE '%100%_%' would also match.
		scEvent("local-plain", now.Add(-20*time.Minute), func(e *contracts.Event) {
			e.CurrentPath = "/srv/data/1000x.txt"
		}),
		// Old event outside a 24h window.
		scEvent("old", now.Add(-40*24*time.Hour), nil),
	}
	if err := s.InsertEventBatch(context.Background(), evs); err != nil {
		t.Fatalf("InsertEventBatch: %v", err)
	}
}

func TestFilterEngineCombinedAndOrIPAndEscaping(t *testing.T) {
	s, _ := openTestStore(t)
	ctx := context.Background()
	now := time.Now().UTC()
	seedFilterCorpus(t, s, now)
	q := func(f contracts.QueryFilter) []string {
		t.Helper()
		if err := ValidateQueryFilter(f); err != nil {
			t.Fatalf("ValidateQueryFilter: %v", err)
		}
		rows, err := s.QueryEventsByFilter(ctx, f)
		if err != nil {
			t.Fatalf("QueryEventsByFilter(%+v): %v", f, err)
		}
		return eventIDs(rows)
	}

	// Spec example 1: denied READ attempts under /etc/ssh by remote SSH users within 24h.
	sameIDs(t, "denied ssh reads", q(contracts.QueryFilter{
		PathPrefix: "/etc/ssh", ActorTypes: []contracts.ActorType{contracts.ActorRemoteUser},
		Protocols: []contracts.AuthType{contracts.AuthSSH}, Outcomes: []contracts.Outcome{contracts.OutcomeDenied},
		Operations: []contracts.Operation{contracts.OpFileRead}, EventPhase: contracts.PhaseAttempt, TimePreset: "24h",
	}), "ssh-denied")

	// Spec example 2: ownership/permission changes by Windows services in the previous 7 days on
	// system directories, regardless of outcome.
	sameIDs(t, "service ownership changes", q(contracts.QueryFilter{
		ActorTypes: []contracts.ActorType{contracts.ActorServiceAccount}, OS: "windows", TimePreset: "7d",
		Operations: []contracts.Operation{contracts.OpOwnerChange, contracts.OpPermissionChange}, EventCategory: "system_file",
	}), "svc-owner")

	// OR logic widens predicates but never the time bounds.
	sameIDs(t, "OR user/process", q(contracts.QueryFilter{Logic: "OR", Username: "alice", ProcessName: "excel"}), "rdp-write", "ssh-denied")
	sameIDs(t, "OR within 1h", q(contracts.QueryFilter{Logic: "OR", Username: "alice", ProcessName: "vim", TimePreset: "1h"}), "local-like", "local-plain")

	// IPv4 / IPv6 exact, CIDR and version filters.
	sameIDs(t, "ipv4 exact", q(contracts.QueryFilter{RemoteIP: "203.0.113.7"}), "ssh-denied")
	sameIDs(t, "ipv4 cidr", q(contracts.QueryFilter{RemoteIP: "203.0.113.0/24"}), "ssh-denied")
	sameIDs(t, "ipv6 exact non-canonical", q(contracts.QueryFilter{RemoteIP: "2001:0db8:0:0::25"}), "rdp-write")
	sameIDs(t, "ipv6 cidr", q(contracts.QueryFilter{RemoteIP: "2001:db8::/32"}), "rdp-write")
	sameIDs(t, "ip version 6", q(contracts.QueryFilter{IPVersion: "ipv6"}), "rdp-write")
	sameIDs(t, "ip version 4", q(contracts.QueryFilter{IPVersion: "ipv4"}), "ssh-denied")
	sameIDs(t, "cidr miss", q(contracts.QueryFilter{RemoteIP: "198.51.100.0/24"}))

	// Host / OS / SID / service / backend.
	sameIDs(t, "host+os", q(contracts.QueryFilter{HostID: "WIN-01", OS: "windows", TimePreset: "30d"}), "rdp-write", "svc-owner")
	sameIDs(t, "windows sid", q(contracts.QueryFilter{WindowsSID: "S-1-5-21-1-2-3-1104"}), "rdp-write")
	sameIDs(t, "service", q(contracts.QueryFilter{ServiceName: "updatesvc"}), "svc-owner")
	sameIDs(t, "uid", q(contracts.QueryFilter{UID: "1002"}), "ssh-denied")
	sameIDs(t, "non-numeric pid matches nothing", q(contracts.QueryFilter{PID: "abc"}))

	// LIKE metacharacters in user input are literal.
	sameIDs(t, "like escaping", q(contracts.QueryFilter{PathContains: "100%_"}), "local-like")

	// SQL injection attempts are data, not SQL.
	sameIDs(t, "injection", q(contracts.QueryFilter{Username: "' OR 1=1 --"}))

	// Custom absolute range.
	since, until := now.Add(-150*time.Minute), now.Add(-90*time.Minute)
	sameIDs(t, "custom range", q(contracts.QueryFilter{TimePreset: "custom", Since: &since, Until: &until}), "ssh-denied")

	// Search spans path, user, process and IDs.
	sameIDs(t, "search", q(contracts.QueryFilter{Search: "sshd_config"}), "ssh-denied")

	// File content hashes are not collected: the filter is rejected rather than silently empty.
	if err := ValidateQueryFilter(contracts.QueryFilter{FileHash: "abc"}); !errors.Is(err, ErrFileHashNotCollected) {
		t.Fatalf("file_hash must be rejected, got %v", err)
	}
}

func TestAccessAttemptsResultCorrelation(t *testing.T) {
	s, _ := openTestStore(t)
	ctx := context.Background()
	now := time.Now().UTC()
	evs := []contracts.Event{
		scEvent("att-1", now.Add(-time.Minute), func(e *contracts.Event) {
			e.EventPhase, e.Operation, e.Outcome, e.CorrelationID = contracts.PhaseAttempt, contracts.OpFileOpen, contracts.OutcomePending, "c-1"
		}),
		scEvent("res-1", now.Add(-50*time.Second), func(e *contracts.Event) {
			e.EventPhase, e.Operation, e.Outcome, e.CorrelationID = contracts.PhaseResult, contracts.OpFileOpen, contracts.OutcomeDenied, "c-1"
		}),
		scEvent("att-2", now.Add(-30*time.Second), func(e *contracts.Event) {
			e.EventPhase, e.Operation, e.Outcome, e.CorrelationID = contracts.PhaseAttempt, contracts.OpFileExecute, contracts.OutcomePending, "c-2"
		}),
	}
	if err := s.InsertEventBatch(ctx, evs); err != nil {
		t.Fatal(err)
	}
	// OR logic must not widen the attempts view to RESULT events.
	rows, err := s.QueryAccessAttempts(ctx, contracts.QueryFilter{Logic: "OR", Username: "bob", ProcessName: "nomatch"})
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 2 {
		t.Fatalf("expected 2 attempts, got %d", len(rows))
	}
	byID := map[string]contracts.AccessAttemptView{}
	for _, r := range rows {
		byID[r.Attempt.EventID] = r
	}
	if r := byID["att-1"]; !r.ResultObserved || r.ResultOutcome != contracts.OutcomeDenied || r.ResultEventID != "res-1" {
		t.Fatalf("att-1 must correlate to denied result, got %+v", r)
	}
	if r := byID["att-2"]; r.ResultObserved || r.ResultStatus != "NO RESULT OBSERVED" {
		t.Fatalf("att-2 has no result and must not be assumed successful, got %+v", r)
	}
}

func TestAlertWorkflowTransitionsConcurrencyAndPersistence(t *testing.T) {
	s, path := openTestStore(t)
	ctx := context.Background()
	now := time.Now().UTC()
	ev := scEvent("wf-ev", now, func(e *contracts.Event) { e.Outcome = contracts.OutcomeDenied })
	if err := s.InsertEventBatch(ctx, []contracts.Event{ev}); err != nil {
		t.Fatal(err)
	}
	alert := contracts.Alert{AlertID: "al-1", RuleName: "Denied access", Severity: contracts.SeverityHigh, CreatedAt: now,
		EventIDs: []string{"wf-ev"}, GroupedCount: 1, Path: ev.CurrentPath, Operation: ev.Operation, Outcome: ev.Outcome, Actor: "bob", HostID: "host-a", OS: "linux"}
	if err := s.SaveAlert(ctx, alert); err != nil {
		t.Fatal(err)
	}

	// Concurrent administrators acknowledging the same alert: exactly one wins.
	var wg sync.WaitGroup
	var mu sync.Mutex
	wins, conflicts := 0, 0
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			_, err := s.TransitionAlertStatus(ctx, "al-1", contracts.AlertStatusAcknowledged, fmt.Sprintf("admin%d", i), "", "", 0)
			mu.Lock()
			defer mu.Unlock()
			switch {
			case err == nil:
				wins++
			case errors.Is(err, ErrInvalidTransition):
				conflicts++
			default:
				t.Errorf("unexpected error: %v", err)
			}
		}(i)
	}
	wg.Wait()
	if wins != 1 || conflicts != 7 {
		t.Fatalf("expected 1 winner and 7 conflicts, got %d/%d", wins, conflicts)
	}

	steps := []struct {
		to   contracts.AlertStatus
		ok   bool
		note string
	}{
		{contracts.AlertStatusInvestigating, true, "looking"},
		{contracts.AlertStatusReopened, false, ""}, // INVESTIGATING -> REOPENED is not allowed
		{contracts.AlertStatusResolved, true, "fixed"},
		{contracts.AlertStatusAcknowledged, false, ""},
		{contracts.AlertStatusReopened, true, ""},
		{contracts.AlertStatusSuppressed, true, ""},
	}
	for _, st := range steps {
		_, err := s.TransitionAlertStatus(ctx, "al-1", st.to, "admin", "reason", st.note, 30*time.Minute)
		if (err == nil) != st.ok {
			t.Fatalf("transition to %s: ok=%v err=%v", st.to, st.ok, err)
		}
	}
	if _, err := s.AssignAlert(ctx, "al-1", "operator1", "admin", "please check"); err != nil {
		t.Fatalf("assign: %v", err)
	}
	if _, err := s.AddAlertNote(ctx, "al-1", "operator1", "checked the host"); err != nil {
		t.Fatalf("note: %v", err)
	}
	// Suppression absorbs a repeated alert's evidence without a new alert.
	repeat := alert
	repeat.AlertID, repeat.EventIDs = "al-2", []string{"wf-ev-2"}
	if id, ok := s.FindActiveSuppression(ctx, repeat); !ok || id != "al-1" {
		t.Fatalf("active suppression not found: %q %v", id, ok)
	}
	if merged, err := s.MergeAlertEvents(ctx, "al-1", repeat.EventIDs, 1); err != nil || !merged {
		t.Fatalf("merge into suppressed alert: %v %v", merged, err)
	}

	// Restart: reopen the database; history, notes and source events survive.
	_ = s.Close()
	s2, err := OpenStore(contracts.StorageConfig{Driver: "sqlite", Path: path, WALMode: true, MaxOpenConnections: 2})
	if err != nil {
		t.Fatal(err)
	}
	defer s2.Close()
	d, err := s2.GetAlertDetail(ctx, "al-1")
	if err != nil {
		t.Fatal(err)
	}
	if d.Alert.Status != contracts.AlertStatusSuppressed || d.Alert.ReopenedCount != 1 || d.Alert.AssignedTo != "operator1" || d.Alert.GroupedCount != 2 {
		t.Fatalf("unexpected alert state after restart: %+v", d.Alert)
	}
	var toStates []string
	for _, h := range d.History {
		toStates = append(toStates, string(h.ToStatus))
	}
	want := []string{"NEW", "ACKNOWLEDGED", "INVESTIGATING", "RESOLVED", "REOPENED", "SUPPRESSED"}
	for _, w := range want {
		found := false
		for _, g := range toStates {
			if g == w {
				found = true
			}
		}
		if !found {
			t.Fatalf("history missing %s: %v", w, toStates)
		}
	}
	if len(d.Notes) < 3 {
		t.Fatalf("expected transition notes plus explicit note, got %d", len(d.Notes))
	}
	if _, err := s2.GetEventByID(ctx, "wf-ev"); err != nil {
		t.Fatalf("source event must survive resolution: %v", err)
	}
	hist, err := s2.QueryAlertHistory(ctx, contracts.QueryFilter{AlertStatuses: []contracts.AlertStatus{contracts.AlertStatusResolved}})
	if err != nil || len(hist) != 1 || hist[0].AlertID != "al-1" {
		t.Fatalf("alert history filter by status: %v %+v", err, hist)
	}
}

func TestPolicyEngineRulesExclusionsDetectionsDedupAndRateLimit(t *testing.T) {
	now := time.Now().UTC()
	root := contracts.ProtectedRootConfig{Path: "/", Recursive: true}
	rules := []contracts.AlertRuleConfig{
		{RuleID: "r-denied", Name: "Denied", Enabled: true, Severity: contracts.SeverityHigh,
			Outcomes: []contracts.Outcome{contracts.OutcomeDenied}, ExcludedUsers: []string{"backup"},
			ExclusionPaths: []string{"/tmp"}, DedupWindowSec: 300, GroupWindowSec: 1},
		{RuleID: "r-exec", Name: "Exec replace", Enabled: true, Severity: contracts.SeverityCritical, Detection: contracts.DetectExecutableReplacement, GroupWindowSec: 1},
		{RuleID: "r-tamper", Name: "Tamper", Enabled: true, Severity: contracts.SeverityCritical, Detection: contracts.DetectMonitoringTamper, GroupWindowSec: 1},
		{RuleID: "r-bulk", Name: "Bulk", Enabled: true, Severity: contracts.SeverityHigh, Operations: []contracts.Operation{contracts.OpFileDelete},
			FrequencyThreshold: 3, FrequencyWindow: contracts.Duration{Duration: time.Minute}, RateLimitPerMin: 1, GroupWindowSec: 1},
	}
	p := NewPolicyEngine(contracts.AlertingConfig{Enabled: true, Rules: rules}, root)
	p.SetTamperPaths([]string{"/var/lib/fswatch"}, 999)

	denied := func(id, user, path string) contracts.Event {
		return scEvent(id, now, func(e *contracts.Event) {
			e.Outcome, e.Operation, e.CurrentPath, e.Actor.Username = contracts.OutcomeDenied, contracts.OpFileRead, path, user
		})
	}
	p.Evaluate(denied("d1", "bob", "/srv/a"), root, now)
	p.Evaluate(denied("d2", "backup", "/srv/a"), root, now) // excluded user
	p.Evaluate(denied("d3", "bob", "/tmp/x"), root, now)    // excluded path
	p.Evaluate(scEvent("x1", now, func(e *contracts.Event) {
		e.Operation, e.CurrentPath = contracts.OpFileWrite, "/usr/bin/sudo"
	}), root, now)
	p.Evaluate(scEvent("t1", now, func(e *contracts.Event) {
		e.Operation, e.CurrentPath = contracts.OpFileDelete, "/var/lib/fswatch/activity.db"
	}), root, now)
	p.Evaluate(scEvent("t-self", now, func(e *contracts.Event) {
		e.Operation, e.CurrentPath, e.Process.PID = contracts.OpFileWrite, "/var/lib/fswatch/activity.db-wal", 999
	}), root, now)

	alerts := p.FlushDue(now.Add(2*time.Second), false)
	byRule := map[string]contracts.Alert{}
	for _, a := range alerts {
		byRule[a.RuleID] = a
	}
	if a, ok := byRule["r-denied"]; !ok || a.GroupedCount != 1 || a.EventIDs[0] != "d1" {
		t.Fatalf("denied rule must alert once for d1 only (exclusions honoured): %+v", alerts)
	}
	if _, ok := byRule["r-exec"]; !ok {
		t.Fatalf("executable replacement on /usr/bin/sudo must alert: %+v", alerts)
	}
	if a, ok := byRule["r-tamper"]; !ok || a.EventIDs[0] != "t1" || a.GroupedCount != 1 {
		t.Fatalf("tamper must alert for t1 only, never the agent's own writes: %+v", byRule["r-tamper"])
	}

	// Dedup: the same denied pattern inside the dedup window merges into the emitted alert.
	later := now.Add(10 * time.Second)
	p.Evaluate(denied("d4", "bob", "/srv/a"), root, later)
	if extra := p.FlushDue(later.Add(2*time.Second), false); len(extra) != 0 {
		t.Fatalf("dedup must not raise a new alert, got %+v", extra)
	}
	merges := p.TakeMerges()
	if len(merges) != 1 || merges[0].AlertID != byRule["r-denied"].AlertID || merges[0].EventIDs[0] != "d4" {
		t.Fatalf("expected d4 merged into the deduplicated alert, got %+v", merges)
	}

	// Threshold + rate limit: 3 deletes in a minute trigger; a second burst within the minute is
	// rate limited (1/min) and attached to the first alert instead of creating another.
	t0 := now.Add(30 * time.Second)
	for i := 0; i < 3; i++ {
		p.Evaluate(scEvent(fmt.Sprintf("del-%d", i), t0, func(e *contracts.Event) {
			e.Operation, e.CurrentPath = contracts.OpFileDelete, fmt.Sprintf("/srv/f%d", i)
		}), root, t0)
	}
	bulk := p.FlushDue(t0.Add(2*time.Second), false)
	if len(bulk) != 1 || bulk[0].RuleID != "r-bulk" {
		t.Fatalf("expected one bulk alert, got %+v", bulk)
	}
	t1 := t0.Add(5 * time.Second)
	for i := 3; i < 6; i++ {
		p.Evaluate(scEvent(fmt.Sprintf("del-%d", i), t1, func(e *contracts.Event) {
			e.Operation, e.CurrentPath, e.Actor.Username = contracts.OpFileDelete, fmt.Sprintf("/srv/g%d", i), "mallory"
		}), root, t1)
	}
	if again := p.FlushDue(t1.Add(2*time.Second), false); len(again) != 0 {
		t.Fatalf("rate limit must suppress a second bulk alert within a minute, got %+v", again)
	}
	found := false
	for _, m := range p.TakeMerges() {
		if m.AlertID == bulk[0].AlertID && m.Count > 0 {
			found = true
		}
	}
	if !found {
		t.Fatal("rate-limited evidence must be attached to the previous alert")
	}
}

func TestSystemChangesMergeSources(t *testing.T) {
	s, _ := openTestStore(t)
	ctx := context.Background()
	now := time.Now().UTC()
	if err := s.InsertEventBatch(ctx, []contracts.Event{
		scEvent("sys-1", now.Add(-time.Minute), func(e *contracts.Event) {
			e.Operation, e.CurrentPath = contracts.OpFileWrite, "/etc/passwd"
		}),
		scEvent("user-1", now.Add(-time.Minute), func(e *contracts.Event) { e.CurrentPath = "/home/bob/notes.txt" }),
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.RecordAgentLifecycle(ctx, contracts.AgentLifecycleRecord{Action: "SERVICE_START", HostID: "host-a", OS: "linux", Backend: "fanotify", Detail: "started"}); err != nil {
		t.Fatal(err)
	}
	recs, err := s.QuerySystemChanges(ctx, contracts.QueryFilter{TimePreset: "1h"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	kinds := map[contracts.SystemChangeKind][]string{}
	for _, r := range recs {
		kinds[r.Kind] = append(kinds[r.Kind], r.SourceRef)
	}
	if len(kinds[contracts.SystemChangeFileEvent]) != 1 || kinds[contracts.SystemChangeFileEvent][0] != "sys-1" {
		t.Fatalf("only the system file change belongs to System Changes: %+v", kinds)
	}
	if len(kinds[contracts.SystemChangeAgentLifecycle]) != 1 {
		t.Fatalf("agent lifecycle record missing: %+v", kinds)
	}
	only, err := s.QuerySystemChanges(ctx, contracts.QueryFilter{TimePreset: "1h"}, []contracts.SystemChangeKind{contracts.SystemChangeAgentLifecycle})
	if err != nil || len(only) != 1 || only[0].Kind != contracts.SystemChangeAgentLifecycle {
		t.Fatalf("kind filter: %v %+v", err, only)
	}
}

func TestSavedFilterOwnershipAndSharing(t *testing.T) {
	s, _ := openTestStore(t)
	ctx := context.Background()
	mine, err := s.CreateSavedFilter(ctx, contracts.SavedFilter{Name: "my ssh", Scope: "events", Shared: true,
		Filter: contracts.QueryFilter{Protocols: []contracts.AuthType{contracts.AuthSSH}}}, "viewer1", false)
	if err != nil {
		t.Fatal(err)
	}
	if mine.Shared {
		t.Fatal("non-administrators cannot share filters")
	}
	if _, err := s.GetSavedFilter(ctx, mine.FilterID, "viewer2", false); !errors.Is(err, ErrNotFound) {
		t.Fatalf("private filter must be invisible to other users, got %v", err)
	}
	if _, err := s.UpdateSavedFilter(ctx, contracts.SavedFilter{FilterID: mine.FilterID, Name: "x", Scope: "events"}, "viewer2", false); err == nil {
		t.Fatal("other users must not modify a private filter")
	}
	list, err := s.ListSavedFilters(ctx, "viewer2")
	if err != nil {
		t.Fatal(err)
	}
	predefined := 0
	for _, f := range list {
		if f.FilterID == mine.FilterID {
			t.Fatal("private filter leaked into another user's list")
		}
		if f.IsPredefined {
			predefined++
			if err := s.DeleteSavedFilter(ctx, f.FilterID, "admin", true); !errors.Is(err, ErrForbidden) {
				t.Fatalf("predefined filters are immutable, got %v", err)
			}
		}
	}
	if predefined != 11 {
		t.Fatalf("expected 11 predefined filters, got %d", predefined)
	}
	shared, err := s.CreateSavedFilter(ctx, contracts.SavedFilter{Name: "team", Scope: "alerts", Shared: true}, "admin", true)
	if err != nil || !shared.Shared {
		t.Fatalf("administrators may share: %v %+v", err, shared)
	}
	if _, err := s.GetSavedFilter(ctx, shared.FilterID, "viewer2", false); err != nil {
		t.Fatalf("shared filter visible to everyone: %v", err)
	}
}

// BenchmarkFilteredQueryLargeHistory measures combined-filter paging over a large event history.
func BenchmarkFilteredQueryLargeHistory(b *testing.B) {
	s, _ := openTestStore(b)
	ctx := context.Background()
	now := time.Now().UTC()
	const total = 50000
	batch := make([]contracts.Event, 0, 1000)
	for i := 0; i < total; i++ {
		i := i
		batch = append(batch, scEvent(fmt.Sprintf("bench-%d", i), now.Add(-time.Duration(i)*time.Second), func(e *contracts.Event) {
			e.CurrentPath = fmt.Sprintf("/srv/data/d%d/f%d.txt", i%50, i)
			e.Actor.Username = fmt.Sprintf("user%d", i%20)
			if i%7 == 0 {
				e.Outcome = contracts.OutcomeDenied
				e.Session = contracts.SessionContext{Protocol: contracts.AuthSSH, RemoteIP: fmt.Sprintf("203.0.113.%d", i%200), Correlated: true}
			}
		}))
		if len(batch) == cap(batch) {
			if err := s.InsertEventBatch(ctx, batch); err != nil {
				b.Fatal(err)
			}
			batch = batch[:0]
		}
	}
	f := contracts.QueryFilter{Outcomes: []contracts.Outcome{contracts.OutcomeDenied}, RemoteIP: "203.0.113.0/24",
		Username: "user3", Directory: "/srv/data", TimePreset: "24h", Limit: 100, Desc: true}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		rows, err := s.QueryEventsByFilter(ctx, f)
		if err != nil || len(rows) == 0 {
			b.Fatalf("query: %v rows=%d", err, len(rows))
		}
	}
}

func TestEngineSQLiteRulesReloadEnrichmentAndLifecycle(t *testing.T) {
	tmp := t.TempDir()
	cfg := contracts.DefaultConfig()
	cfg.Agent.AgentID = "sc-agent"
	cfg.Monitoring.ProtectedPaths = []contracts.ProtectedRootConfig{{ID: "p", Path: "/protected", Recursive: true}}
	cfg.Storage.Path = filepath.Join(tmp, "engine.db")
	cfg.Storage.BatchSize = 2
	cfg.Storage.FlushInterval = contracts.Duration{Duration: 30 * time.Millisecond}
	cfg.Monitoring.HealthHeartbeatInterval = contracts.Duration{Duration: 50 * time.Millisecond}
	cfg.Monitoring.AttemptCorrelationWindow = contracts.Duration{Duration: 80 * time.Millisecond}
	cfg.Alerts.Enabled = true
	cfg.Alerts.GroupWindow = contracts.Duration{Duration: 20 * time.Millisecond}
	cfg.Alerts.Rules = nil

	eng, err := NewEngine(cfg, &mockSource{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- eng.Run(ctx) }()

	store := eng.Store()
	rule, err := store.SaveAlertRule(ctx, contracts.ConfigurableAlertRule{AlertRuleConfig: contracts.AlertRuleConfig{
		Name: "Protected key access", Enabled: true, Severity: contracts.SeverityCritical,
		PathPrefixes: []string{"/protected/keys"}, Outcomes: []contracts.Outcome{contracts.OutcomeDenied, contracts.OutcomeUnknown},
		GroupWindowSec: 1,
	}}, "admin")
	if err != nil {
		t.Fatal(err)
	}
	if n, err := eng.ReloadAlertRules(ctx); err != nil || n == 0 {
		t.Fatalf("ReloadAlertRules: %d %v", n, err)
	}

	now := time.Now().UTC()
	// Denied attempt + result.
	eng.SubmitEvent(scEvent("k-att", now, func(e *contracts.Event) {
		e.EventPhase, e.Operation, e.Outcome, e.CorrelationID, e.CurrentPath = contracts.PhaseAttempt, contracts.OpFileOpen, contracts.OutcomePending, "kc-1", "/protected/keys/id_rsa"
		e.HostID, e.OS = "", ""
	}))
	eng.SubmitEvent(scEvent("k-res", now, func(e *contracts.Event) {
		e.EventPhase, e.Operation, e.Outcome, e.CorrelationID, e.CurrentPath = contracts.PhaseResult, contracts.OpFileOpen, contracts.OutcomeDenied, "kc-1", "/protected/keys/id_rsa"
		e.HostID, e.OS = "", ""
	}))
	// Attempt whose result never arrives: finalized as UNKNOWN and still evaluated.
	eng.SubmitEvent(scEvent("k-lonely", now, func(e *contracts.Event) {
		e.EventPhase, e.Operation, e.Outcome, e.CorrelationID, e.CurrentPath = contracts.PhaseAttempt, contracts.OpFileRead, contracts.OutcomePending, "kc-2", "/protected/keys/backup.pem"
		e.HostID, e.OS = "", ""
	}))

	var alerts []contracts.AlertWorkflowItem
	deadline := time.Now().Add(8 * time.Second)
	for time.Now().Before(deadline) {
		alerts, _ = store.QueryAlertsByFilter(ctx, contracts.QueryFilter{RuleName: "Protected key access"})
		if len(alerts) >= 2 {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if len(alerts) < 2 {
		t.Fatalf("expected alerts for the denied result and the unknown-outcome attempt, got %+v", alerts)
	}
	outcomes := map[contracts.Outcome]bool{}
	for _, a := range alerts {
		if a.RuleID != rule.RuleID || a.Severity != contracts.SeverityCritical || a.Status != contracts.AlertStatusNew || a.HostID == "" {
			t.Fatalf("alert not linked to its SQLite rule or missing host: %+v", a)
		}
		outcomes[a.Outcome] = true
	}
	if !outcomes[contracts.OutcomeDenied] || !outcomes[contracts.OutcomeUnknown] {
		t.Fatalf("expected DENIED and UNKNOWN alerts, got %v", outcomes)
	}

	stored, err := store.GetEventByID(ctx, "k-res")
	if err != nil {
		t.Fatal(err)
	}
	if stored.ProtectedRoot != "/protected" || stored.Severity == "" {
		t.Fatalf("event enrichment missing: root=%q severity=%q", stored.ProtectedRoot, stored.Severity)
	}
	if runtimeGOOS == "linux" && stored.KernelVersion == "" {
		t.Fatal("kernel version should be recorded on Linux")
	}

	cancel()
	if err := <-done; err != nil {
		t.Fatalf("engine run: %v", err)
	}
	s2, err := OpenStore(contracts.StorageConfig{Driver: "sqlite", Path: cfg.Storage.Path, WALMode: true, MaxOpenConnections: 2})
	if err != nil {
		t.Fatal(err)
	}
	defer s2.Close()
	recs, err := s2.QuerySystemChanges(context.Background(), contracts.QueryFilter{TimePreset: "1h"}, []contracts.SystemChangeKind{contracts.SystemChangeAgentLifecycle})
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for _, r := range recs {
		seen[r.Category] = true
	}
	for _, want := range []string{"service_start", "rules_reload", "service_stop"} {
		if !seen[want] {
			t.Fatalf("lifecycle %s not recorded: %v", want, seen)
		}
	}
}
