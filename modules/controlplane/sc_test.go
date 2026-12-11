package controlplane

import (
	"bufio"
	"bytes"
	"context"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/fswatch-agent/contracts"
	"github.com/fswatch-agent/core"
)

func scU32(v uint32) *uint32 { return &v }

func scEv(id string, ts time.Time, mut func(*contracts.Event)) contracts.Event {
	ev := contracts.Event{
		EventID: id, CorrelationID: "corr-" + id, AgentID: "agent-1", HostID: "host-a", OS: "linux",
		SourceBackend: "fanotify", EventPhase: contracts.PhaseResult, Operation: contracts.OpFileWrite,
		ObjectType: contracts.ObjectFile, CurrentPath: "/srv/data/report.txt",
		Actor:   contracts.Actor{Type: contracts.ActorLocalUser, Username: "bob", UID: scU32(1001), AuthType: contracts.AuthInteractive},
		Process: contracts.ProcessIdentity{PID: 4100, PPID: 1, Executable: "/usr/bin/vim", CommandLine: "vim --password=hunter2 report.txt"},
		Session: contracts.SessionContext{SessionID: "tty1", Protocol: contracts.AuthInteractive},
		Outcome: contracts.OutcomeCompleted, AttemptTimestamp: ts, CollectionTimestamp: ts, IngestionTimestamp: ts,
		AttributionConfidence: contracts.ConfidenceHigh, ObservedDirectly: true,
	}
	if mut != nil {
		mut(&ev)
	}
	return ev
}

type scFixture struct {
	srv  *Server
	ts   *httptest.Server
	now  time.Time
	adm  *http.Client
	admT string
	op   *http.Client
	opT  string
	vw   *http.Client
	vwT  string
}

// newSCFixture starts the full harness (service engine over IPC + control plane) and seeds a
// realistic event/alert corpus directly into the shared SQLite database.
func newSCFixture(t *testing.T) *scFixture {
	t.Helper()
	srv, _, _, _, _, _ := setupControlPlaneHarness(t)
	ts := httptest.NewServer(srv.Router())
	t.Cleanup(ts.Close)
	f := &scFixture{srv: srv, ts: ts, now: time.Now().UTC()}
	f.adm, f.admT = apiLogin(t, ts, "secadmin", "SuperStrongAdminPass!123")
	f.op, f.opT = apiLogin(t, ts, "secoperator", "OperatorPass!123")
	f.vw, f.vwT = apiLogin(t, ts, "secviewer", "ViewerPass!123")

	now := f.now
	events := []contracts.Event{
		scEv("ssh-denied", now.Add(-2*time.Hour), func(e *contracts.Event) {
			e.EventPhase, e.Operation, e.Outcome, e.CurrentPath = contracts.PhaseAttempt, contracts.OpFileRead, contracts.OutcomeDenied, "/etc/ssh/sshd_config"
			e.Actor = contracts.Actor{Type: contracts.ActorRemoteUser, Username: "alice", UID: scU32(1002), AuthType: contracts.AuthSSH}
			e.Process = contracts.ProcessIdentity{PID: 5100, PPID: 5000, Executable: "/usr/bin/cat"}
			e.Session = contracts.SessionContext{SessionID: "ssh-42", Protocol: contracts.AuthSSH, RemoteIP: "203.0.113.7", RemotePort: 51544, LoginUsername: "alice", Correlated: true}
		}),
		scEv("rdp-write", now.Add(-3*time.Hour), func(e *contracts.Event) {
			e.HostID, e.OS, e.SourceBackend, e.CurrentPath = "win-01", "windows", "etw", "C:/Users/Shared/budget.xlsx"
			e.Actor = contracts.Actor{Type: contracts.ActorRemoteUser, Username: "carol", WindowsSID: "S-1-5-21-1-2-3-1104", AuthType: contracts.AuthRDP}
			e.Process = contracts.ProcessIdentity{PID: 800, PPID: 700, Executable: "C:/Program Files/Office/excel.exe"}
			e.Session = contracts.SessionContext{SessionID: "rdp-2", Protocol: contracts.AuthRDP, RemoteIP: "2001:db8::25", Correlated: true}
		}),
		scEv("svc-owner", now.Add(-30*time.Hour), func(e *contracts.Event) {
			e.HostID, e.OS, e.Operation, e.CurrentPath = "win-01", "windows", contracts.OpOwnerChange, "C:/Windows/System32/drivers/etc/hosts"
			e.Actor = contracts.Actor{Type: contracts.ActorServiceAccount, Username: "SYSTEM", ServiceIdentity: "UpdateSvc", AuthType: contracts.AuthService}
			e.Process = contracts.ProcessIdentity{PID: 912, Executable: "C:/Windows/System32/svchost.exe"}
			e.Session = contracts.SessionContext{Protocol: contracts.AuthService}
		}),
		scEv("xss", now.Add(-time.Minute), func(e *contracts.Event) {
			e.CurrentPath = `/srv/data/<script>alert(1)</script>.txt`
		}),
		scEv("formula", now.Add(-2*time.Minute), func(e *contracts.Event) {
			e.CurrentPath = "=HYPERLINK(\"http://evil\")"
		}),
	}
	if err := srv.store.InsertEventBatch(context.Background(), events); err != nil {
		t.Fatalf("seed events: %v", err)
	}
	alerts := []contracts.Alert{
		{AlertID: "al-crit", RuleName: "Denied SSH key access", Severity: contracts.SeverityCritical, CreatedAt: now.Add(-2 * time.Hour),
			CorrelationID: "corr-ssh-denied", EventIDs: []string{"ssh-denied"}, GroupedCount: 1, Summary: "denied read of sshd_config",
			Path: "/etc/ssh/sshd_config", Operation: contracts.OpFileRead, Outcome: contracts.OutcomeDenied, Actor: "alice",
			RemoteIP: "203.0.113.7", HostID: "host-a", OS: "linux"},
		{AlertID: "al-high", RuleName: "Unexpected remote modification", Severity: contracts.SeverityHigh, CreatedAt: now.Add(-3 * time.Hour),
			EventIDs: []string{"rdp-write"}, GroupedCount: 1, Summary: "rdp write", Path: "C:/Users/Shared/budget.xlsx",
			Operation: contracts.OpFileWrite, Outcome: contracts.OutcomeCompleted, Actor: "carol", RemoteIP: "2001:db8::25", HostID: "win-01", OS: "windows"},
	}
	for _, a := range alerts {
		if err := srv.store.SaveAlert(context.Background(), a); err != nil {
			t.Fatalf("seed alert: %v", err)
		}
	}
	return f
}

func (f *scFixture) get(t *testing.T, cli *http.Client, path string) (*http.Response, []byte) {
	t.Helper()
	return doJSONReq(t, cli, http.MethodGet, f.ts.URL+path, "", "", nil)
}

func decodeIDs(t *testing.T, raw []byte) []string {
	t.Helper()
	var evs []contracts.Event
	if err := json.Unmarshal(raw, &evs); err != nil {
		t.Fatalf("decode events: %v: %s", err, raw)
	}
	var ids []string
	for _, e := range evs {
		ids = append(ids, e.EventID)
	}
	return ids
}

func TestSecurityCenterPagesRBACAndRendering(t *testing.T) {
	f := newSCFixture(t)
	pages := []struct {
		path, marker string
		viewerOK     bool
	}{
		{"/alerts", "Security Alerts", true},
		{"/alerts/al-crit", "Evidence", true},
		{"/activity", "Live Activity Monitor", true},
		{"/attempts", "Access Attempts", true},
		{"/system-changes", "System Changes", true},
		{"/alert-history", "Alert History", true},
		{"/sessions", "Remote Access Sessions", false},
		{"/principals", "User &amp; Application Activity", false},
		{"/alert-rules", "Alert Rules", false},
	}
	for _, p := range pages {
		for _, who := range []struct {
			name string
			cli  *http.Client
			ok   bool
		}{{"admin", f.adm, true}, {"operator", f.op, true}, {"viewer", f.vw, p.viewerOK}} {
			resp, body := f.get(t, who.cli, p.path)
			if !who.ok {
				if resp.StatusCode != http.StatusForbidden {
					t.Fatalf("%s %s: expected 403, got %d", who.name, p.path, resp.StatusCode)
				}
				continue
			}
			if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), p.marker) {
				t.Fatalf("%s %s: status %d, marker %q missing", who.name, p.path, resp.StatusCode, p.marker)
			}
			if strings.Contains(string(body), "<script>alert(1)") {
				t.Fatalf("%s %s: unescaped XSS payload rendered", who.name, p.path)
			}
		}
	}

	// Activity page renders the stored, escaped payload and redacts command lines for viewers.
	_, body := f.get(t, f.vw, "/activity")
	if !strings.Contains(string(body), "&lt;script&gt;alert(1)&lt;/script&gt;") {
		t.Fatal("expected escaped path in activity table")
	}
	resp, raw := f.get(t, f.vw, "/api/v1/events/xss")
	if resp.StatusCode != 200 || strings.Contains(string(raw), "hunter2") || !strings.Contains(string(raw), "redacted") {
		t.Fatalf("viewer must not see command lines: %s", raw)
	}
	_, raw = f.get(t, f.op, "/api/v1/events/xss")
	if !strings.Contains(string(raw), "hunter2") {
		t.Fatal("operators see full command lines")
	}

	// Alert detail distinguishes unavailable from not-applicable evidence and never invents a result.
	_, body = f.get(t, f.adm, "/alerts/al-crit")
	for _, want := range []string{"NO RESULT OBSERVED", "not applicable", "ev-unavailable", "203.0.113.7", "operation is not a rename"} {
		if !strings.Contains(string(body), want) {
			t.Fatalf("alert detail missing %q", want)
		}
	}
	if resp, _ := f.get(t, f.adm, "/alerts/does-not-exist"); resp.StatusCode != http.StatusNotFound {
		t.Fatalf("unknown alert detail: %d", resp.StatusCode)
	}
	// Invalid filters render a 400 with the error instead of silently showing everything.
	resp, body = f.get(t, f.adm, "/activity?pid=abc")
	if resp.StatusCode != http.StatusBadRequest || !strings.Contains(string(body), "pid must be") {
		t.Fatalf("invalid page filter: %d", resp.StatusCode)
	}
}

func TestSecurityCenterFilterAPIAndValidation(t *testing.T) {
	f := newSCFixture(t)
	q := func(params string) []string {
		t.Helper()
		resp, raw := f.get(t, f.vw, "/api/v1/events?"+params)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("GET events?%s: %d %s", params, resp.StatusCode, raw)
		}
		return decodeIDs(t, raw)
	}
	eq := func(label string, got []string, want ...string) {
		t.Helper()
		// Lists are ordered by ingestion sequence; compare as sets.
		sort.Strings(got)
		sort.Strings(want)
		if strings.Join(got, ",") != strings.Join(want, ",") {
			t.Fatalf("%s: got %v want %v", label, got, want)
		}
	}
	eq("spec example", q("path_prefix=/etc/ssh&actor_types=REMOTE_USER&protocols=SSH&outcomes=DENIED&operations=FILE_READ&event_phase=ATTEMPT&time_preset=24h"), "ssh-denied")
	eq("OR", q("logic=OR&username=alice&service_name=UpdateSvc&time_preset=7d"), "ssh-denied", "svc-owner")
	eq("ipv4 cidr", q("remote_ip=203.0.113.0/24"), "ssh-denied")
	eq("ipv6 cidr", q("remote_ip=2001:db8::/32"), "rdp-write")
	eq("ip version", q("ip_version=ipv6"), "rdp-write")
	eq("host+os", q("host=win-01&os=windows&time_preset=7d"), "rdp-write", "svc-owner")
	eq("process", q("process_name=excel"), "rdp-write")
	eq("service", q("service=updatesvc"), "svc-owner")
	eq("auth service via protocol", q("protocols=RDP"), "rdp-write")
	eq("legacy severity is at-or-above", q("severity=HIGH&remote_ip=203.0.113.7"), "ssh-denied")
	eq("injection is data", q("username="+url.QueryEscape("' OR 1=1 --")))

	// Custom range entered in the browser's timezone (datetime-local) maps to the same instants.
	loc, _ := time.LoadLocation("Asia/Kolkata")
	since := f.now.Add(-150 * time.Minute).In(loc).Format("2006-01-02T15:04")
	until := f.now.Add(-90 * time.Minute).In(loc).Format("2006-01-02T15:04")
	eq("custom tz range", q("time_preset=custom&timezone=Asia/Kolkata&since="+since+"&until="+until), "ssh-denied")

	// Pagination headers with look-ahead.
	resp, raw := f.get(t, f.vw, "/api/v1/events?limit=1")
	if resp.Header.Get("X-Has-More") != "true" || resp.Header.Get("X-Next-Offset") != "1" || len(decodeIDs(t, raw)) != 1 {
		t.Fatalf("pagination headers: %v", resp.Header)
	}

	for _, bad := range []string{"pid=abc", "operations=NOT_AN_OP", "time_preset=3w", "logic=XOR", "file_hash=abcd", "timezone=Mars/Base", "remote_port=70000", "since=yesterday-ish"} {
		if resp, _ := f.get(t, f.vw, "/api/v1/events?"+bad); resp.StatusCode != http.StatusBadRequest {
			t.Fatalf("expected 400 for %q, got %d", bad, resp.StatusCode)
		}
	}

	// Alerts list filters (alert-native and event-derived) and RBAC on investigation views.
	resp, raw = f.get(t, f.vw, "/api/v1/alerts?severities=CRITICAL")
	var alerts []contracts.AlertWorkflowItem
	if err := json.Unmarshal(raw, &alerts); err != nil || resp.StatusCode != 200 || len(alerts) != 1 || alerts[0].AlertID != "al-crit" {
		t.Fatalf("alert severity filter: %d %s", resp.StatusCode, raw)
	}
	_, raw = f.get(t, f.vw, "/api/v1/alerts?protocols=RDP")
	if err := json.Unmarshal(raw, &alerts); err != nil || len(alerts) != 1 || alerts[0].AlertID != "al-high" {
		t.Fatalf("event-derived alert filter: %s", raw)
	}
	_, raw = f.get(t, f.vw, "/api/v1/alerts/summary?time_preset=24h")
	var sum contracts.SecurityAlertsSummary
	if err := json.Unmarshal(raw, &sum); err != nil || sum.TotalAlerts != 2 || sum.CriticalAlerts != 1 || sum.NewAlerts != 2 {
		t.Fatalf("summary: %s", raw)
	}
	for _, p := range []string{"/api/v1/remote-sessions", "/api/v1/users/activity", "/api/v1/applications/activity"} {
		if resp, _ := f.get(t, f.vw, p); resp.StatusCode != http.StatusForbidden {
			t.Fatalf("viewer %s: expected 403, got %d", p, resp.StatusCode)
		}
		if resp, raw := f.get(t, f.op, p+"?time_preset=7d"); resp.StatusCode != http.StatusOK {
			t.Fatalf("operator %s: %d %s", p, resp.StatusCode, raw)
		}
	}
	// Remote session attribution is evidence-based.
	_, raw = f.get(t, f.op, "/api/v1/remote-sessions?protocols=SSH")
	var sessions []contracts.RemoteSessionSummary
	if err := json.Unmarshal(raw, &sessions); err != nil || len(sessions) != 1 || sessions[0].RemoteIP != "203.0.113.7" || sessions[0].EndSource != "not_observed" {
		t.Fatalf("remote sessions: %s", raw)
	}
	resp, raw = f.get(t, f.vw, "/api/v1/access-attempts")
	var attempts []contracts.AccessAttemptView
	if err := json.Unmarshal(raw, &attempts); err != nil || resp.StatusCode != 200 || len(attempts) != 1 || attempts[0].ResultStatus != "NO RESULT OBSERVED" {
		t.Fatalf("access attempts: %s", raw)
	}
	resp, raw = f.get(t, f.vw, "/api/v1/system-changes?time_preset=7d")
	if resp.StatusCode != 200 || !strings.Contains(string(raw), "svc-owner") {
		t.Fatalf("system changes: %d %s", resp.StatusCode, raw)
	}
	if resp, _ := f.get(t, f.vw, "/api/v1/system-changes?kinds=BOGUS"); resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("bad kinds: %d", resp.StatusCode)
	}
}

func TestSecurityCenterAlertWorkflowAPI(t *testing.T) {
	f := newSCFixture(t)
	post := func(cli *http.Client, tok, path string, body any) (*http.Response, []byte) {
		t.Helper()
		return doJSONReq(t, cli, http.MethodPost, f.ts.URL+path, tok, "", body)
	}
	// RBAC: viewers cannot change alerts, even by calling the API directly.
	if resp, _ := post(f.vw, f.vwT, "/api/v1/alerts/al-crit/acknowledge", map[string]string{}); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("viewer acknowledge: %d", resp.StatusCode)
	}
	// CSRF required.
	if resp, _ := post(f.op, "", "/api/v1/alerts/al-crit/acknowledge", map[string]string{}); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("missing CSRF: %d", resp.StatusCode)
	}

	// Concurrent administrators: exactly one acknowledgement wins, the other gets 409.
	var wg sync.WaitGroup
	codes := make([]int, 2)
	for i, c := range []struct {
		cli *http.Client
		tok string
	}{{f.adm, f.admT}, {f.op, f.opT}} {
		wg.Add(1)
		go func(i int, cli *http.Client, tok string) {
			defer wg.Done()
			resp, _ := post(cli, tok, "/api/v1/alerts/al-crit/acknowledge", map[string]string{"note": "seen"})
			codes[i] = resp.StatusCode
		}(i, c.cli, c.tok)
	}
	wg.Wait()
	if !((codes[0] == 200 && codes[1] == 409) || (codes[0] == 409 && codes[1] == 200)) {
		t.Fatalf("concurrent acknowledge codes: %v", codes)
	}

	if resp, raw := post(f.op, f.opT, "/api/v1/alerts/al-crit/assign", map[string]string{"assignee": "nobody"}); resp.StatusCode != 400 {
		t.Fatalf("assign to unknown user: %d %s", resp.StatusCode, raw)
	}
	if resp, raw := post(f.op, f.opT, "/api/v1/alerts/al-crit/assign", map[string]string{"assignee": "secoperator"}); resp.StatusCode != 200 {
		t.Fatalf("assign: %d %s", resp.StatusCode, raw)
	}
	if resp, raw := post(f.op, f.opT, "/api/v1/alerts/al-crit/investigate", nil); resp.StatusCode != 200 {
		t.Fatalf("investigate: %d %s", resp.StatusCode, raw)
	}
	if resp, raw := post(f.op, f.opT, "/api/v1/alerts/al-crit/notes", map[string]string{"body": "attacker IP blocked at firewall"}); resp.StatusCode != 201 {
		t.Fatalf("note: %d %s", resp.StatusCode, raw)
	}
	if resp, raw := post(f.op, f.opT, "/api/v1/alerts/al-crit/resolve", map[string]string{"reason": "contained"}); resp.StatusCode != 200 {
		t.Fatalf("resolve: %d %s", resp.StatusCode, raw)
	}
	if resp, _ := post(f.op, f.opT, "/api/v1/alerts/al-crit/reopen", map[string]string{}); resp.StatusCode != 400 {
		t.Fatalf("reopen without reason must be rejected: %d", resp.StatusCode)
	}
	if resp, raw := post(f.op, f.opT, "/api/v1/alerts/al-crit/reopen", map[string]string{"reason": "recurred"}); resp.StatusCode != 200 {
		t.Fatalf("reopen: %d %s", resp.StatusCode, raw)
	}
	if resp, _ := post(f.op, f.opT, "/api/v1/alerts/al-crit/suppress", map[string]any{"duration_minutes": 30}); resp.StatusCode != 400 {
		t.Fatalf("suppress without reason must be rejected: %d", resp.StatusCode)
	}
	if resp, raw := post(f.op, f.opT, "/api/v1/alerts/al-crit/suppress", map[string]any{"duration_minutes": 30, "reason": "maintenance"}); resp.StatusCode != 200 {
		t.Fatalf("suppress: %d %s", resp.StatusCode, raw)
	}
	if resp, _ := post(f.op, f.opT, "/api/v1/alerts/missing/acknowledge", nil); resp.StatusCode != 404 {
		t.Fatalf("missing alert: %d", resp.StatusCode)
	}

	// Detail: viewers see the workflow state but not investigation notes.
	_, raw := f.get(t, f.vw, "/api/v1/alerts/al-crit")
	var vd alertDetailResponse
	if err := json.Unmarshal(raw, &vd); err != nil || !vd.NotesRedacted || len(vd.Notes) != 0 || vd.Alert.Status != contracts.AlertStatusSuppressed {
		t.Fatalf("viewer detail: %s", raw)
	}
	_, raw = f.get(t, f.op, "/api/v1/alerts/al-crit")
	var od alertDetailResponse
	if err := json.Unmarshal(raw, &od); err != nil || od.NotesRedacted || len(od.Notes) < 2 || od.Alert.AssignedTo != "secoperator" || len(od.History) < 6 {
		t.Fatalf("operator detail: %s", raw)
	}
	// Source events are never deleted by the workflow.
	if resp, _ := f.get(t, f.vw, "/api/v1/events/ssh-denied"); resp.StatusCode != 200 {
		t.Fatal("source event deleted")
	}
	// Alert history API and administrative audit trail.
	_, raw = f.get(t, f.vw, "/api/v1/alerts/history?alert_statuses=RESOLVED")
	if !strings.Contains(string(raw), "al-crit") {
		t.Fatalf("alert history: %s", raw)
	}
	audits, err := f.srv.repo.ListAuditRecords(context.Background(), 200)
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for _, a := range audits {
		if a.Target == "al-crit" && a.Result == "SUCCESS" {
			seen[a.Action] = true
		}
	}
	for _, want := range []string{"ALERT_ACKNOWLEDGED", "ALERT_ASSIGN", "ALERT_INVESTIGATING", "ALERT_NOTE", "ALERT_RESOLVED", "ALERT_REOPENED", "ALERT_SUPPRESSED"} {
		if !seen[want] {
			t.Fatalf("audit record %s missing: %v", want, seen)
		}
	}
}

func TestSecurityCenterSavedFiltersAPIAndDefault(t *testing.T) {
	f := newSCFixture(t)
	body := map[string]any{"name": "SSH denials", "scope": "events", "query": "protocols=SSH&outcomes=DENIED&time_preset=24h"}
	resp, raw := doJSONReq(t, f.vw, http.MethodPost, f.ts.URL+"/api/v1/filters", f.vwT, "", body)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("viewer create filter: %d %s", resp.StatusCode, raw)
	}
	var sf contracts.SavedFilter
	_ = json.Unmarshal(raw, &sf)
	if sf.Filter.TimePreset != "24h" || sf.Filter.Since != nil || len(sf.Filter.Protocols) != 1 {
		t.Fatalf("relative preset must be stored as a preset: %+v", sf.Filter)
	}
	// Sharing requires administrator.
	body["shared"] = true
	if resp, _ := doJSONReq(t, f.vw, http.MethodPost, f.ts.URL+"/api/v1/filters", f.vwT, "", body); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("viewer share: %d", resp.StatusCode)
	}
	if resp, _ := doJSONReq(t, f.adm, http.MethodPost, f.ts.URL+"/api/v1/filters", f.admT, "", body); resp.StatusCode != http.StatusCreated {
		t.Fatalf("admin share: %d", resp.StatusCode)
	}
	// Invalid definitions are rejected.
	if resp, _ := doJSONReq(t, f.vw, http.MethodPost, f.ts.URL+"/api/v1/filters", f.vwT, "", map[string]any{"name": "bad", "query": "operations=NOPE"}); resp.StatusCode != 400 {
		t.Fatalf("invalid filter accepted: %d", resp.StatusCode)
	}
	// The operator cannot read, modify or delete the viewer's private filter.
	if resp, _ := f.get(t, f.op, "/api/v1/filters/"+sf.FilterID); resp.StatusCode != 404 {
		t.Fatalf("private filter visible to other user: %d", resp.StatusCode)
	}
	if resp, _ := doJSONReq(t, f.op, http.MethodDelete, f.ts.URL+"/api/v1/filters/"+sf.FilterID, f.opT, "", nil); resp.StatusCode != 404 {
		t.Fatalf("other user delete: %d", resp.StatusCode)
	}
	// Predefined filters are listed and immutable.
	_, raw = f.get(t, f.vw, "/api/v1/filters")
	var list []contracts.SavedFilter
	_ = json.Unmarshal(raw, &list)
	var predefined string
	n := 0
	for _, x := range list {
		if x.IsPredefined {
			n++
			predefined = x.FilterID
		}
	}
	if n != 11 {
		t.Fatalf("expected 11 predefined filters, got %d", n)
	}
	if resp, _ := doJSONReq(t, f.adm, http.MethodDelete, f.ts.URL+"/api/v1/filters/"+predefined, f.admT, "", nil); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("delete predefined: %d", resp.StatusCode)
	}
	// Reuse: a saved filter applies through ?saved_filter=, explicit params override it.
	resp, raw = f.get(t, f.vw, "/api/v1/events?saved_filter="+sf.FilterID)
	if ids := decodeIDs(t, raw); resp.StatusCode != 200 || strings.Join(ids, ",") != "ssh-denied" {
		t.Fatalf("saved filter reuse: %v", ids)
	}
	_, raw = f.get(t, f.vw, "/api/v1/events?saved_filter="+sf.FilterID+"&outcomes=COMPLETED")
	if ids := decodeIDs(t, raw); len(ids) != 0 {
		t.Fatalf("override should narrow to SSH+COMPLETED (none): %v", ids)
	}
	// Default filter: a parameterless page visit redirects to it.
	resp, raw = doJSONReq(t, f.vw, http.MethodPut, f.ts.URL+"/api/v1/filters/"+sf.FilterID, f.vwT, "",
		map[string]any{"name": sf.Name, "scope": "events", "is_default": true, "filter": sf.Filter})
	if resp.StatusCode != 200 {
		t.Fatalf("set default: %d %s", resp.StatusCode, raw)
	}
	resp, _ = f.get(t, f.vw, "/activity")
	if resp.StatusCode != http.StatusSeeOther || !strings.Contains(resp.Header.Get("Location"), "saved_filter="+sf.FilterID) {
		t.Fatalf("default filter redirect: %d %q", resp.StatusCode, resp.Header.Get("Location"))
	}
	if resp, _ := f.get(t, f.vw, "/activity?reset=1"); resp.StatusCode != 200 {
		t.Fatalf("reset bypasses default: %d", resp.StatusCode)
	}
	if resp, _ := doJSONReq(t, f.vw, http.MethodDelete, f.ts.URL+"/api/v1/filters/"+sf.FilterID, f.vwT, "", nil); resp.StatusCode != 200 {
		t.Fatalf("owner delete: %d", resp.StatusCode)
	}
}

func postExport(t *testing.T, f *scFixture, cli *http.Client, tok, query string) (*http.Response, []byte) {
	t.Helper()
	form := url.Values{"_csrf": {tok}}
	req, _ := http.NewRequest(http.MethodPost, f.ts.URL+"/api/v1/export?"+query, strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := cli.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	return resp, raw
}

func TestSecurityCenterExportFormatsRBACAndAudit(t *testing.T) {
	f := newSCFixture(t)
	if resp, _ := postExport(t, f, f.vw, f.vwT, "view=events&format=csv"); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("viewer export: %d", resp.StatusCode)
	}
	resp, raw := postExport(t, f, f.op, f.opT, "view=events&format=csv&os=windows&time_preset=7d&timezone=Europe/Berlin")
	if resp.StatusCode != 200 || !strings.HasPrefix(resp.Header.Get("Content-Type"), "text/csv") {
		t.Fatalf("csv export: %d %s", resp.StatusCode, raw)
	}
	rows, err := csv.NewReader(bytes.NewReader(raw)).ReadAll()
	if err != nil || len(rows) != 3 {
		t.Fatalf("csv rows (header + 2 windows events): %v %d", err, len(rows))
	}
	if !strings.Contains(rows[1][2], "CE") { // timestamp_local rendered in Europe/Berlin (CET/CEST)
		t.Fatalf("local timestamp not in requested timezone: %q", rows[1][2])
	}
	// Formula injection is neutralized.
	_, raw = postExport(t, f, f.op, f.opT, "view=events&format=csv&path_contains=HYPERLINK")
	if !strings.Contains(string(raw), `'=HYPERLINK`) {
		t.Fatalf("csv formula not neutralized: %s", raw)
	}
	resp, raw = postExport(t, f, f.op, f.opT, "view=alerts&format=json&severities=CRITICAL")
	var doc struct {
		RowCount  int  `json:"row_count"`
		Truncated bool `json:"truncated"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil || resp.StatusCode != 200 || doc.RowCount != 1 || doc.Truncated {
		t.Fatalf("json export: %d %s", resp.StatusCode, raw)
	}
	resp, raw = postExport(t, f, f.op, f.opT, "view=attempts&format=pdf")
	if resp.StatusCode != 200 || !bytes.HasPrefix(raw, []byte("%PDF-1.4")) || !bytes.Contains(raw, []byte("%%EOF")) || !bytes.Contains(raw, []byte("Access Attempts")) {
		t.Fatalf("pdf export: %d %q", resp.StatusCode, raw[:min(len(raw), 64)])
	}
	for _, view := range []string{"sessions", "principals", "system_changes", "alert_history"} {
		if resp, raw := postExport(t, f, f.adm, f.admT, "view="+view+"&format=pdf&time_preset=7d"); resp.StatusCode != 200 || !bytes.HasPrefix(raw, []byte("%PDF")) {
			t.Fatalf("pdf %s: %d", view, resp.StatusCode)
		}
	}
	if resp, _ := postExport(t, f, f.op, f.opT, "view=secrets&format=csv"); resp.StatusCode != 400 {
		t.Fatalf("unknown view: %d", resp.StatusCode)
	}
	if resp, _ := postExport(t, f, f.op, "", "view=events&format=csv"); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("export without CSRF: %d", resp.StatusCode)
	}
	audits, _ := f.srv.repo.ListAuditRecords(context.Background(), 200)
	exports := 0
	for _, a := range audits {
		if a.Action == "EXPORT" && a.Username == "secoperator" && a.Result == "SUCCESS" {
			exports++
		}
	}
	if exports < 4 {
		t.Fatalf("exports must be audited, found %d", exports)
	}
}

type sseMsg struct {
	ID, Event, Data string
}

// readSSE parses messages from an SSE body into a channel until the body closes.
func readSSE(body io.Reader) <-chan sseMsg {
	out := make(chan sseMsg, 256)
	go func() {
		defer close(out)
		rd := bufio.NewReader(body)
		var cur sseMsg
		for {
			line, err := rd.ReadString('\n')
			if err != nil {
				return
			}
			line = strings.TrimRight(line, "\n")
			switch {
			case line == "":
				if cur.Event != "" || cur.Data != "" {
					out <- cur
				}
				cur = sseMsg{}
			case strings.HasPrefix(line, "id: "):
				cur.ID = strings.TrimPrefix(line, "id: ")
			case strings.HasPrefix(line, "event: "):
				cur.Event = strings.TrimPrefix(line, "event: ")
			case strings.HasPrefix(line, "data: "):
				cur.Data = strings.TrimPrefix(line, "data: ")
			}
		}
	}()
	return out
}

func openStream(t *testing.T, ctx context.Context, cli *http.Client, urlStr, lastEventID string) (*http.Response, <-chan sseMsg) {
	t.Helper()
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, urlStr, nil)
	if lastEventID != "" {
		req.Header.Set("Last-Event-ID", lastEventID)
	}
	resp, err := cli.Do(req)
	if err != nil {
		t.Fatalf("open stream: %v", err)
	}
	return resp, readSSE(resp.Body)
}

func waitFor(t *testing.T, ch <-chan sseMsg, pred func(sseMsg) bool, d time.Duration) sseMsg {
	t.Helper()
	timeout := time.After(d)
	for {
		select {
		case m, ok := <-ch:
			if !ok {
				t.Fatal("stream closed")
			}
			if pred(m) {
				return m
			}
		case <-timeout:
			t.Fatal("timed out waiting for SSE message")
		}
	}
}

func TestSecurityCenterSSEReplayFilterAndLive(t *testing.T) {
	f := newSCFixture(t)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	// Determine the stored sequence of the seeded rdp-write event, then reconnect "after" it:
	// replay must contain only newer matching events, each with its persisted id.
	rows, err := f.srv.store.QueryEventsByFilter(ctx, contracts.QueryFilter{EventID: "rdp-write"})
	if err != nil || len(rows) != 1 {
		t.Fatalf("lookup: %v", err)
	}
	after := strconv.FormatInt(rows[0].SeqID, 10)
	resp, ch := openStream(t, ctx, f.vw, f.ts.URL+"/api/v1/stream/events?os=linux", after)
	if resp.StatusCode != 200 {
		t.Fatalf("stream status %d", resp.StatusCode)
	}
	var replayed []string
	for {
		m := waitFor(t, ch, func(sseMsg) bool { return true }, 5*time.Second)
		if m.Event == "ready" {
			break
		}
		if m.Event != "fs_event" || m.ID == "" {
			t.Fatalf("unexpected replay message %+v", m)
		}
		var row core.EventRow
		_ = json.Unmarshal([]byte(m.Data), &row)
		if row.Event.OS != "linux" || strconv.FormatInt(row.SeqID, 10) != m.ID {
			t.Fatalf("replayed row violates filter or id: %+v", row)
		}
		if strings.Contains(m.Data, "hunter2") {
			t.Fatal("viewer stream leaked a command line")
		}
		replayed = append(replayed, row.Event.EventID)
	}
	// svc-owner (windows) is newer but filtered out; xss and formula are newer linux events,
	// replayed in ascending sequence order.
	if strings.Join(replayed, ",") != "xss,formula" {
		t.Fatalf("replay after %s: %v", after, replayed)
	}

	// Live: a new non-matching (windows) event is not delivered, a matching one is.
	now := time.Now().UTC()
	if err := f.srv.store.InsertEventBatch(ctx, []contracts.Event{
		scEv("live-win", now, func(e *contracts.Event) { e.OS, e.HostID = "windows", "win-02" }),
		scEv("live-lin", now, nil),
	}); err != nil {
		t.Fatal(err)
	}
	m := waitFor(t, ch, func(m sseMsg) bool { return m.Event == "fs_event" }, 5*time.Second)
	if !strings.Contains(m.Data, "live-lin") {
		t.Fatalf("expected live-lin first, got %s", m.Data)
	}

	// Alert stream: new alerts and status changes for matching alerts only.
	_, ach := openStream(t, ctx, f.op, f.ts.URL+"/api/v1/stream/alerts?severities=CRITICAL", "")
	waitFor(t, ach, func(m sseMsg) bool { return m.Event == "ready" }, 5*time.Second)
	for _, a := range []contracts.Alert{
		{AlertID: "al-live-high", RuleName: "x", Severity: contracts.SeverityHigh, CreatedAt: now, Path: "/a"},
		{AlertID: "al-live-crit", RuleName: "y", Severity: contracts.SeverityCritical, CreatedAt: now, Path: "/b"},
	} {
		if err := f.srv.store.SaveAlert(ctx, a); err != nil {
			t.Fatal(err)
		}
	}
	am := waitFor(t, ach, func(m sseMsg) bool { return m.Event == "alert" }, 5*time.Second)
	if !strings.Contains(am.Data, "al-live-crit") || strings.Contains(am.Data, "al-live-high") {
		t.Fatalf("alert stream filter: %s", am.Data)
	}
	if _, err := f.srv.store.TransitionAlertStatus(ctx, "al-live-crit", contracts.AlertStatusAcknowledged, "secadmin", "", "", 0); err != nil {
		t.Fatal(err)
	}
	am = waitFor(t, ach, func(m sseMsg) bool { return m.Event == "alert" }, 5*time.Second)
	if !strings.Contains(am.Data, `"to_status":"ACKNOWLEDGED"`) {
		t.Fatalf("status change not streamed: %s", am.Data)
	}

	// Reconnect with Last-Event-ID resumes after the acknowledged transition: nothing replayed.
	ctx2, cancel2 := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel2()
	_, rch := openStream(t, ctx2, f.op, f.ts.URL+"/api/v1/stream/alerts?severities=CRITICAL", am.ID)
	first := waitFor(t, rch, func(sseMsg) bool { return true }, 5*time.Second)
	if first.Event != "ready" {
		t.Fatalf("expected no replay after the last seen id, got %+v", first)
	}

	if resp, _ := f.get(t, f.vw, "/api/v1/stream/events?pid=abc"); resp.StatusCode != 400 {
		t.Fatalf("invalid stream filter: %d", resp.StatusCode)
	}
}

func TestSecurityCenterSSEConnectionCapAndSlowClient(t *testing.T) {
	f := newSCFixture(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var streams []*http.Response
	for i := 0; i < streamMaxPerUser; i++ {
		resp, ch := openStream(t, ctx, f.vw, f.ts.URL+"/api/v1/stream/events", "")
		if resp.StatusCode != 200 {
			t.Fatalf("stream %d: %d", i, resp.StatusCode)
		}
		waitFor(t, ch, func(m sseMsg) bool { return m.Event == "ready" }, 5*time.Second)
		streams = append(streams, resp)
	}
	if resp, _ := f.get(t, f.vw, "/api/v1/stream/events"); resp.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("per-user stream cap: %d", resp.StatusCode)
	}
	for _, r := range streams {
		r.Body.Close()
	}
	cancel()

	// Slow client: a raw connection that never reads. The server must drop it once a write blocks
	// past the write deadline instead of buffering without bound.
	prev := streamWriteTimeout
	streamWriteTimeout = 300 * time.Millisecond
	defer func() { streamWriteTimeout = prev }()

	u, _ := url.Parse(f.ts.URL)
	conn, err := net.Dial("tcp", u.Host)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if tc, ok := conn.(*net.TCPConn); ok {
		_ = tc.SetReadBuffer(4096)
	}
	jarCookies := f.op.Jar.Cookies(u)
	var cookie []string
	for _, c := range jarCookies {
		cookie = append(cookie, c.Name+"="+c.Value)
	}
	fmt.Fprintf(conn, "GET /api/v1/stream/events HTTP/1.1\r\nHost: %s\r\nCookie: %s\r\nAccept: text/event-stream\r\n\r\n", u.Host, strings.Join(cookie, "; "))

	waitSlots := func(cond func(int) bool) bool {
		deadline := time.Now().Add(20 * time.Second)
		for time.Now().Before(deadline) {
			f.srv.sseSlots.mu.Lock()
			n := f.srv.sseSlots.total
			f.srv.sseSlots.mu.Unlock()
			if cond(n) {
				return true
			}
			time.Sleep(50 * time.Millisecond)
		}
		return false
	}
	if !waitSlots(func(n int) bool { return n == 1 }) {
		t.Fatal("slow client stream did not start")
	}
	big := strings.Repeat("x", 2000)
	now := time.Now().UTC()
	for b := 0; b < 20; b++ {
		var batch []contracts.Event
		for i := 0; i < 250; i++ {
			batch = append(batch, scEv(fmt.Sprintf("flood-%d-%d", b, i), now, func(e *contracts.Event) {
				e.CurrentPath = "/srv/flood/" + big
			}))
		}
		if err := f.srv.store.InsertEventBatch(context.Background(), batch); err != nil {
			t.Fatal(err)
		}
		f.srv.sseSlots.mu.Lock()
		n := f.srv.sseSlots.total
		f.srv.sseSlots.mu.Unlock()
		if n == 0 {
			break
		}
	}
	if !waitSlots(func(n int) bool { return n == 0 }) {
		t.Fatal("slow SSE client was not disconnected")
	}
}

func TestSecurityCenterAlertRulesAPI(t *testing.T) {
	f := newSCFixture(t)
	rule := map[string]any{
		"name": "Payroll exports", "severity": "HIGH", "enabled": true, "path_prefixes": []string{"/srv/payroll"},
		"operations": []string{"FILE_READ", "FILE_COPY"}, "frequency_threshold": 10, "frequency_window": "1m",
		"rate_limit_per_min": 2, "excluded_users": []string{"backup"},
	}
	if resp, _ := doJSONReq(t, f.op, http.MethodPost, f.ts.URL+"/api/v1/alert-rules", f.opT, "", rule); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("operator create rule: %d", resp.StatusCode)
	}
	resp, raw := doJSONReq(t, f.adm, http.MethodPost, f.ts.URL+"/api/v1/alert-rules", f.admT, "", rule)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("admin create rule: %d %s", resp.StatusCode, raw)
	}
	var created struct {
		Rule   contracts.ConfigurableAlertRule `json:"rule"`
		Reload map[string]any                  `json:"reload"`
	}
	_ = json.Unmarshal(raw, &created)
	if created.Rule.RuleID == "" || created.Rule.FrequencyWindow.Duration != time.Minute || created.Reload["applied"] != true {
		t.Fatalf("created rule / live reload: %s", raw)
	}
	bad := map[string]any{"name": "bad", "severity": "SEVERE"}
	if resp, _ := doJSONReq(t, f.adm, http.MethodPost, f.ts.URL+"/api/v1/alert-rules", f.admT, "", bad); resp.StatusCode != 400 {
		t.Fatalf("invalid rule accepted: %d", resp.StatusCode)
	}
	rule["enabled"] = false
	if resp, raw := doJSONReq(t, f.adm, http.MethodPut, f.ts.URL+"/api/v1/alert-rules/"+created.Rule.RuleID, f.admT, "", rule); resp.StatusCode != 200 {
		t.Fatalf("update rule: %d %s", resp.StatusCode, raw)
	}
	_, raw = f.get(t, f.op, "/api/v1/alert-rules")
	var rules []contracts.ConfigurableAlertRule
	_ = json.Unmarshal(raw, &rules)
	var builtin string
	for _, r := range rules {
		if r.BuiltIn && builtin == "" {
			builtin = r.RuleID
		}
		if r.RuleID == created.Rule.RuleID && r.Enabled {
			t.Fatal("rule update not persisted")
		}
	}
	if resp, _ := doJSONReq(t, f.adm, http.MethodDelete, f.ts.URL+"/api/v1/alert-rules/"+builtin, f.admT, "", nil); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("delete built-in: %d", resp.StatusCode)
	}
	if resp, _ := doJSONReq(t, f.adm, http.MethodDelete, f.ts.URL+"/api/v1/alert-rules/"+created.Rule.RuleID, f.admT, "", nil); resp.StatusCode != 200 {
		t.Fatalf("delete custom: %d", resp.StatusCode)
	}
	if resp, _ := f.get(t, f.vw, "/api/v1/alert-rules"); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("viewer list rules: %d", resp.StatusCode)
	}
}

func TestParseFilterValuesTimezonePresets(t *testing.T) {
	now := time.Date(2026, 3, 10, 20, 30, 0, 0, time.UTC) // 02:00 next day in Asia/Kolkata
	vals, _ := url.ParseQuery("time_preset=today&timezone=Asia/Kolkata")
	f, err := parseFilterValues(vals, contracts.QueryFilter{}, now)
	if err != nil {
		t.Fatal(err)
	}
	// Local midnight of 2026-03-11 in IST is 2026-03-10T18:30Z.
	if f.Since == nil || !f.Since.Equal(time.Date(2026, 3, 10, 18, 30, 0, 0, time.UTC)) {
		t.Fatalf("today in IST: %v", f.Since)
	}
	vals, _ = url.ParseQuery("time_preset=yesterday&timezone=America/New_York")
	f, _ = parseFilterValues(vals, contracts.QueryFilter{}, now)
	// 2026-03-10 20:30Z is 16:30 EDT on 03-10; yesterday is 03-09 (EDT began 03-08).
	if !f.Since.Equal(time.Date(2026, 3, 9, 4, 0, 0, 0, time.UTC)) || !f.Until.Before(time.Date(2026, 3, 10, 4, 0, 0, 0, time.UTC)) {
		t.Fatalf("yesterday in New York: %v .. %v", f.Since, f.Until)
	}
	// Saved preset filters are re-resolved relative to the current time.
	base := contracts.QueryFilter{TimePreset: "today", Timezone: "UTC"}
	f, _ = parseFilterValues(url.Values{}, base, now)
	if !f.Since.Equal(time.Date(2026, 3, 10, 0, 0, 0, 0, time.UTC)) {
		t.Fatalf("saved today preset: %v", f.Since)
	}
}
