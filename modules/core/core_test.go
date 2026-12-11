package core

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/fswatch-agent/contracts"
)

type mockSource struct {
	mu      sync.Mutex
	health  contracts.HealthStatus
	out     chan<- contracts.Event
	reconcN int
}

func (m *mockSource) Name() string { return "mock-collector" }
func (m *mockSource) Capabilities() contracts.PlatformCapabilities {
	return contracts.PlatformCapabilities{
		OS:                   "linux",
		BackendName:          "mock-collector",
		PreOperationAttempts: true,
		PostOperationResults: true,
		SupportedOperations:  contracts.AllOperations(),
	}
}
func (m *mockSource) Start(_ context.Context, _ []contracts.ProtectedRootConfig, out chan<- contracts.Event) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.out = out
	m.health = contracts.HealthStatus{
		State:           contracts.HealthHealthy,
		Backend:         "mock-collector",
		Connected:       true,
		LastHeartbeatAt: time.Now().UTC(),
	}
	return nil
}
func (m *mockSource) Stop(context.Context) error { return nil }
func (m *mockSource) Health() contracts.HealthStatus {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.health
}
func (m *mockSource) SetHealth(hs contracts.HealthStatus) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.health = hs
}
func (m *mockSource) Reconcile(_ context.Context, _ time.Time, _ []contracts.ProtectedRootConfig, out chan<- contracts.Event) (int, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.reconcN++
	out <- contracts.Event{
		EventID:          "reconciled-1",
		CorrelationID:    "reconciled-corr-1",
		SourceBackend:    "mock-reconcile",
		EventPhase:       contracts.PhaseReconciliation,
		Operation:        contracts.OpFileWrite,
		ObjectType:       contracts.ObjectFile,
		CurrentPath:      "/protected/reconciled.txt",
		Outcome:          contracts.OutcomeCompleted,
		AttemptTimestamp: time.Now().UTC(),
		ObservedDirectly: false,
	}
	return 1, nil
}

func TestPathNormalizationAndMatching(t *testing.T) {
	cases := []struct {
		raw  string
		want string
	}{
		{"/var/secrets//db/../key.pem", "/var/secrets/key.pem"},
		{`\\?\C:\Sensitive\sub\doc.txt`, `C:/Sensitive/sub/doc.txt`},
		{`\\filesrv\finance\ledger.xlsx`, `//filesrv/finance/ledger.xlsx`},
		{`\Device\HarddiskVolume3\Windows\System32\config\SAM`, `\Device\HarddiskVolume3\Windows\System32\config\SAM`},
	}
	for _, tc := range cases {
		if got := NormalizePath(tc.raw); got != tc.want {
			t.Fatalf("NormalizePath(%q) = %q, want %q", tc.raw, got, tc.want)
		}
	}

	base, ads := StripADS("C:/Sensitive/secret.txt:hidden:$DATA")
	if base != "C:/Sensitive/secret.txt" || ads != "hidden:$DATA" {
		t.Fatalf("StripADS unexpected: %q / %q", base, ads)
	}

	matcher := NewRootMatcher([]contracts.ProtectedRootConfig{
		{Name: "win", Path: `C:\Protected`, Recursive: true, IncludeExclusions: []string{`C:\Protected\*.tmp`}},
		{Name: "posix", Path: "/etc/protected", Recursive: false},
	})
	if _, ok := matcher.Match(`c:\protected\nested\secret.txt:ads:$DATA`); !ok {
		t.Fatal("expected nested Windows ADS path to match case-insensitively")
	}
	if _, ok := matcher.Match(`C:\Protected\scratch.tmp`); ok {
		t.Fatal("expected excluded *.tmp file not to match")
	}
	if _, ok := matcher.Match("/etc/protected/child"); !ok {
		t.Fatal("expected immediate child to match non-recursive root")
	}
	if _, ok := matcher.Match("/etc/protected/sub/deep"); ok {
		t.Fatal("expected nested grandchild not to match non-recursive root")
	}
}

func TestCorrelationPreservesDeniedAttemptsAndUnknownOutcomes(t *testing.T) {
	ce := NewCorrelationEngine(16, 50*time.Millisecond, true)
	t0 := time.Now().UTC()

	// 1. Denied open attempt + post-op DENIED result
	att := contracts.Event{
		CorrelationID:    "corr-denied",
		EventPhase:       contracts.PhaseAttempt,
		Operation:        contracts.OpFileOpen,
		CurrentPath:      "/protected/secret.txt",
		RequestedAccess:  []string{"READ"},
		Actor:            contracts.Actor{Username: "alice"},
		Process:          contracts.ProcessIdentity{PID: 4242, Executable: "/bin/cat"},
		AttemptTimestamp: t0,
	}
	emittedAtt := ce.Process(att, t0)
	if !emittedAtt.Attempted || emittedAtt.Outcome != contracts.OutcomePending {
		t.Fatalf("unexpected emitted attempt: %+v", emittedAtt)
	}

	res := contracts.Event{
		CorrelationID: "corr-denied",
		EventPhase:    contracts.PhaseResult,
		Operation:     contracts.OpFileOpen,
		Outcome:       contracts.OutcomeDenied,
		NativeStatus:  contracts.NativeStatusInfo{System: "errno", Code: -13, Name: "EACCES"},
		DenialReason:  "permission denied",
	}
	emittedRes := ce.Process(res, t0.Add(5*time.Millisecond))
	if emittedRes.Outcome != contracts.OutcomeDenied || emittedRes.Actor.Username != "alice" || emittedRes.Process.PID != 4242 {
		t.Fatalf("expected correlated DENIED result keeping attempt context, got %+v", emittedRes)
	}

	// 2. Unmatched attempt expires as UNKNOWN without dropping original attempt
	ce.Process(contracts.Event{
		CorrelationID:    "corr-unknown",
		EventPhase:       contracts.PhaseAttempt,
		Operation:        contracts.OpFileOpen,
		CurrentPath:      "/protected/secret.txt",
		Actor:            contracts.Actor{Username: "bob"},
		AttemptTimestamp: t0,
	}, t0)

	expired := ce.DrainExpired(t0.Add(100 * time.Millisecond))
	if len(expired) != 1 || expired[0].Outcome != contracts.OutcomeUnknown || expired[0].CorrelationID != "corr-unknown" {
		t.Fatalf("expected 1 UNKNOWN outcome on expiry, got %+v", expired)
	}
}

func TestEnginePersistenceAlertingAndGapRecovery(t *testing.T) {
	tmp := t.TempDir()
	dbPath := filepath.Join(tmp, "audit.db")
	siemPath := filepath.Join(tmp, "siem.jsonl")

	var webhookHits atomic.Int32
	var sigOK atomic.Bool
	secret := "super-secret-hmac"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		mac := hmac.New(sha256.New, []byte(secret))
		mac.Write(body)
		want := "sha256=" + hex.EncodeToString(mac.Sum(nil))
		if r.Header.Get("X-FSWatch-Signature") == want {
			sigOK.Store(true)
		}
		webhookHits.Add(1)
		w.WriteHeader(http.StatusAccepted)
	}))
	defer srv.Close()

	cfg := contracts.DefaultConfig()
	cfg.Agent.AgentID = "test-agent"
	cfg.Monitoring.ProtectedPaths = []contracts.ProtectedRootConfig{{
		ID:        "p",
		Path:      "/protected",
		Recursive: true,
		Alert: &contracts.PathAlertConfig{
			Enabled:  true,
			Severity: contracts.SeverityHigh,
			Outcomes: []contracts.Outcome{contracts.OutcomeDenied},
		},
	}}
	cfg.Storage.Path = dbPath
	cfg.Storage.BatchSize = 2
	cfg.Storage.FlushInterval = contracts.Duration{Duration: 30 * time.Millisecond}
	cfg.Monitoring.HealthHeartbeatInterval = contracts.Duration{Duration: 40 * time.Millisecond}
	cfg.Monitoring.AttemptCorrelationWindow = contracts.Duration{Duration: 80 * time.Millisecond}
	cfg.Alerts.GroupWindow = contracts.Duration{Duration: 20 * time.Millisecond}
	cfg.Alerts.LocalSIEMLog = siemPath
	cfg.Alerts.Webhook = contracts.WebhookConfig{
		Enabled:    true,
		URL:        srv.URL,
		HMACSecret: secret,
		Timeout:    contracts.Duration{Duration: 2 * time.Second},
	}
	cfg.Alerts.Rules = []contracts.AlertRuleConfig{{
		Name:     "denied-access",
		Enabled:  true,
		Severity: contracts.SeverityHigh,
		Outcomes: []contracts.Outcome{contracts.OutcomeDenied},
	}}

	src := &mockSource{}
	eng, err := NewEngine(cfg, src, nil)
	if err != nil {
		t.Fatalf("NewEngine failed: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- eng.Run(ctx) }()

	// Submit denied attempt + result (with BeforeMetadata so file_metadata table populates)
	now := time.Now().UTC()
	eng.SubmitEvent(contracts.Event{
		EventID:          "ev-1",
		CorrelationID:    "c-1",
		SourceBackend:    "mock-collector",
		EventPhase:       contracts.PhaseAttempt,
		Operation:        contracts.OpFileOpen,
		ObjectType:       contracts.ObjectFile,
		CurrentPath:      "/protected/wallet.dat",
		RequestedAccess:  []string{"READ"},
		Actor:            contracts.Actor{Username: "mallory", AuthType: contracts.AuthSSH},
		Process:          contracts.ProcessIdentity{PID: 99, Executable: "/usr/bin/cat"},
		Session:          contracts.SessionContext{Correlated: true, Protocol: contracts.AuthSSH, RemoteIP: "203.0.113.10", RemotePort: 54321},
		BeforeMetadata:   &contracts.FileMetadata{Size: 1024, Mode: 0o600},
		AttemptTimestamp: now,
		ObservedDirectly: true,
	})
	eng.SubmitEvent(contracts.Event{
		EventID:          "ev-2",
		CorrelationID:    "c-1",
		SourceBackend:    "mock-collector",
		EventPhase:       contracts.PhaseResult,
		Operation:        contracts.OpFileOpen,
		ObjectType:       contracts.ObjectFile,
		CurrentPath:      "/protected/wallet.dat",
		Outcome:          contracts.OutcomeDenied,
		NativeStatus:     contracts.NativeStatusInfo{System: "errno", Code: -13, Name: "EACCES"},
		DenialReason:     "permission denied",
		AttemptTimestamp: now,
		ObservedDirectly: true,
	})

	// Simulate collector disconnect -> gap detection -> recovery + reconciliation
	time.Sleep(80 * time.Millisecond)
	src.SetHealth(contracts.HealthStatus{State: contracts.HealthDisconnected, Backend: "mock-collector", Connected: false, Message: "driver disconnected"})
	time.Sleep(100 * time.Millisecond)
	if eng.Health().State == contracts.HealthHealthy {
		t.Fatal("engine must NEVER report HEALTHY while collector is disconnected")
	}
	src.SetHealth(contracts.HealthStatus{State: contracts.HealthHealthy, Backend: "mock-collector", Connected: true})
	time.Sleep(220 * time.Millisecond)

	cancel()
	if err := <-done; err != nil {
		t.Fatalf("Engine.Run exited with error: %v", err)
	}

	// Re-open store to verify SQLite WAL persistence and tamper-evident chain.
	verifyStore, err := OpenStore(cfg.Storage)
	if err != nil {
		t.Fatalf("reopen store: %v", err)
	}
	defer verifyStore.Close()

	events, err := verifyStore.QueryEvents(context.Background(), EventFilter{PathContains: "/protected/"})
	if err != nil {
		t.Fatalf("QueryEvents: %v", err)
	}
	if len(events) < 3 {
		t.Fatalf("expected >= 3 events (attempt, denied result, reconciled), got %d", len(events))
	}
	count, valid, err := verifyStore.VerifyTamperChain(context.Background())
	if err != nil || !valid || count != len(events) {
		t.Fatalf("VerifyTamperChain count=%d valid=%v err=%v", count, valid, err)
	}

	gaps, err := verifyStore.QueryMonitoringGaps(context.Background())
	if err != nil || len(gaps) == 0 {
		t.Fatalf("expected persisted monitoring gap, got %v err=%v", gaps, err)
	}
	if gaps[0].EndedAt == nil || !gaps[0].Reconciled {
		t.Fatalf("expected gap to be closed and reconciled, got %+v", gaps[0])
	}

	if webhookHits.Load() == 0 || !sigOK.Load() {
		t.Fatalf("expected signed webhook deliveries, hits=%d sigOK=%v", webhookHits.Load(), sigOK.Load())
	}

	// Verify all 10 normalized audit tables have persisted rows
	counts, err := verifyStore.TableRowCounts(context.Background())
	if err != nil {
		t.Fatalf("TableRowCounts: %v", err)
	}
	for tbl, cnt := range counts {
		if cnt == 0 {
			t.Fatalf("expected normalized table %q to have > 0 rows", tbl)
		}
	}
}
