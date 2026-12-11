package core

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/fswatch-agent/contracts"
)

func TestAccessAttemptValidationMatrix(t *testing.T) {
	tmp := t.TempDir()
	dbPath := filepath.Join(tmp, "matrix.db")
	siemPath := filepath.Join(tmp, "siem.jsonl")

	cfg := contracts.DefaultConfig()
	cfg.Agent.AgentID = "matrix-validator"
	cfg.Monitoring.ProtectedPaths = []contracts.ProtectedRootConfig{{ID: "sec", Path: "/protected", Recursive: true}}
	cfg.Storage.Path = dbPath
	cfg.Storage.BatchSize = 16
	cfg.Storage.FlushInterval = contracts.Duration{Duration: 20 * time.Millisecond}
	cfg.Monitoring.AttemptCorrelationWindow = contracts.Duration{Duration: 60 * time.Millisecond}
	cfg.Monitoring.HealthHeartbeatInterval = contracts.Duration{Duration: 30 * time.Millisecond}
	cfg.Alerts.GroupWindow = contracts.Duration{Duration: 15 * time.Millisecond}
	cfg.Alerts.LocalSIEMLog = siemPath
	cfg.Alerts.Rules = []contracts.AlertRuleConfig{{
		Name:     "protected-security-policy",
		Enabled:  true,
		Severity: contracts.SeverityHigh,
		Outcomes: []contracts.Outcome{
			contracts.OutcomeAllowed,
			contracts.OutcomeDenied,
			contracts.OutcomeFailed,
			contracts.OutcomeCompleted,
			contracts.OutcomeUnknown,
		},
	}}

	src := &mockSource{}
	eng, err := NewEngine(cfg, src, nil)
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- eng.Run(ctx) }()

	t0 := time.Now().UTC()
	cases := []struct {
		corrID   string
		op       contracts.Operation
		path     string
		req      []string
		user     string
		proto    contracts.AuthType
		remoteIP string
		outcome  contracts.Outcome
		sys      string
		code     int64
		errName  string
		reason   string
		sendRes  bool
	}{
		{"m-open-ok", contracts.OpFileOpen, "/protected/readme.txt", []string{"READ"}, "alice", contracts.AuthInteractive, "", contracts.OutcomeAllowed, "errno", 0, "OK", "", true},
		{"m-open-deny", contracts.OpFileOpen, "/protected/secret.key", []string{"READ"}, "bob", contracts.AuthSSH, "198.51.100.10", contracts.OutcomeDenied, "errno", -13, "EACCES", "permission denied", true},
		{"m-read-deny", contracts.OpFileRead, "/protected/secret.key", []string{"READ"}, "bob", contracts.AuthSSH, "198.51.100.10", contracts.OutcomeDenied, "NTSTATUS", -1073741790, "STATUS_ACCESS_DENIED", "access denied", true},
		{"m-write-deny", contracts.OpFileWrite, "/protected/ledger.db", []string{"WRITE"}, "charlie", contracts.AuthSMB, "192.0.2.20", contracts.OutcomeDenied, "NTSTATUS", -1073741790, "STATUS_ACCESS_DENIED", "access denied", true},
		{"m-dirlist-deny", contracts.OpDirectoryList, "/protected/restricted", []string{"LIST"}, "dave", contracts.AuthRDP, "203.0.113.30", contracts.OutcomeDenied, "errno", -13, "EACCES", "permission denied", true},
		{"m-exec-deny", contracts.OpFileExecute, "/protected/admin.sh", []string{"EXECUTE"}, "eve", contracts.AuthSSH, "198.51.100.40", contracts.OutcomeDenied, "errno", -1, "EPERM", "operation not permitted", true},
		{"m-acl-change", contracts.OpACLChange, "/protected/vault.db", []string{"WRITE_DAC"}, "secadmin", contracts.AuthInteractive, "", contracts.OutcomeCompleted, "NTSTATUS", 0, "STATUS_SUCCESS", "", true},
		{"m-owner-change", contracts.OpOwnerChange, "/protected/vault.db", []string{"WRITE_OWNER"}, "eve", contracts.AuthInteractive, "", contracts.OutcomeDenied, "errno", -1, "EPERM", "operation not permitted", true},
		{"m-delete-deny", contracts.OpFileDelete, "/protected/vault.db", []string{"DELETE"}, "eve", contracts.AuthSMB, "192.0.2.50", contracts.OutcomeDenied, "NTSTATUS", -1073741535, "STATUS_CANNOT_DELETE", "cannot delete", true},
		{"m-rename-ok", contracts.OpFileRename, "/protected/old.txt", []string{"DELETE", "WRITE"}, "alice", contracts.AuthInteractive, "", contracts.OutcomeCompleted, "errno", 0, "OK", "", true},
		{"m-unknown-vfs", contracts.OpFileOpen, "/protected/mac-vfs-denied.key", []string{"READ"}, "frank", contracts.AuthSSH, "198.51.100.99", contracts.OutcomeUnknown, "es_auth_result", 0, "ES_AUTH_RESPONDED_ALLOW", "", false},
	}

	for _, tc := range cases {
		sess := contracts.SessionContext{Protocol: tc.proto}
		if tc.remoteIP != "" {
			sess.Correlated = true
			sess.RemoteIP = tc.remoteIP
			sess.RemotePort = 44444
		}
		eng.SubmitEvent(contracts.Event{
			CorrelationID:    tc.corrID,
			SourceBackend:    "validation-matrix",
			EventPhase:       contracts.PhaseAttempt,
			Operation:        tc.op,
			ObjectType:       contracts.ObjectFile,
			CurrentPath:      tc.path,
			RequestedAccess:  tc.req,
			Actor:            contracts.Actor{Username: tc.user, AuthType: tc.proto},
			Process:          contracts.ProcessIdentity{PID: 5000, PPID: 1, Executable: "/usr/bin/testop"},
			Session:          sess,
			AttemptTimestamp: t0,
			ObservedDirectly: true,
		})
		if tc.sendRes {
			eng.SubmitEvent(contracts.Event{
				CorrelationID:    tc.corrID,
				SourceBackend:    "validation-matrix",
				EventPhase:       contracts.PhaseResult,
				Operation:        tc.op,
				ObjectType:       contracts.ObjectFile,
				CurrentPath:      tc.path,
				Outcome:          tc.outcome,
				NativeStatus:     contracts.NativeStatusInfo{System: tc.sys, Code: tc.code, Name: tc.errName},
				DenialReason:     tc.reason,
				AttemptTimestamp: t0,
				ObservedDirectly: true,
			})
		}
	}

	time.Sleep(250 * time.Millisecond)
	cancel()
	if err := <-done; err != nil {
		t.Fatalf("Engine.Run: %v", err)
	}

	st, err := OpenStore(cfg.Storage)
	if err != nil {
		t.Fatalf("OpenStore: %v", err)
	}
	defer st.Close()

	alerts, err := st.QueryAlerts(context.Background())
	if err != nil {
		t.Fatalf("QueryAlerts: %v", err)
	}
	if len(alerts) == 0 {
		t.Fatal("expected generated alerts in SQLite")
	}

	// Verify all 10 validation checklist answers for every scenario!
	for _, tc := range cases {
		rows, err := st.QueryEvents(context.Background(), EventFilter{CorrelationID: tc.corrID})
		if err != nil {
			t.Fatalf("QueryEvents(%s): %v", tc.corrID, err)
		}
		if len(rows) < 2 {
			t.Fatalf("case %s: expected >=2 rows (ATTEMPT + RESULT), got %d", tc.corrID, len(rows))
		}
		att, res := rows[0], rows[1]
		if !att.Attempted || att.EventPhase != contracts.PhaseAttempt {
			t.Fatalf("case %s Q1: missing attempt phase", tc.corrID)
		}
		if att.Actor.Username != tc.user {
			t.Fatalf("case %s Q2: username=%q want %q", tc.corrID, att.Actor.Username, tc.user)
		}
		if att.Process.PID != 5000 || att.Process.Executable == "" {
			t.Fatalf("case %s Q3: missing process identity", tc.corrID)
		}
		if att.CurrentPath != tc.path {
			t.Fatalf("case %s Q4: path=%q want %q", tc.corrID, att.CurrentPath, tc.path)
		}
		if len(att.RequestedAccess) == 0 {
			t.Fatalf("case %s Q5: missing requested access", tc.corrID)
		}
		if res.Outcome != tc.outcome {
			t.Fatalf("case %s Q6: outcome=%s want %s", tc.corrID, res.Outcome, tc.outcome)
		}
		if tc.outcome == contracts.OutcomeDenied && res.DenialReason == "" {
			t.Fatalf("case %s Q7: missing denial reason", tc.corrID)
		}
		if tc.remoteIP != "" && res.Session.RemoteIP != tc.remoteIP {
			t.Fatalf("case %s Q8: remoteIP=%q want %q", tc.corrID, res.Session.RemoteIP, tc.remoteIP)
		}
		t.Logf("ValidationMatrix[%s]: attemptObserved=%t resultObserved=%s actorIdentified=%q remoteOriginIdentified=%q(%t) sqliteRows=%d alertGenerated=%t",
			tc.corrID, att.Attempted, res.Outcome, att.Actor.Username, res.Session.RemoteIP, res.Session.Correlated, len(rows), len(alerts) > 0)
	}
}

func TestAlertChannelsRetrySMTPSyslogTLSAndWebhook(t *testing.T) {
	tmp := t.TempDir()
	dbPath := filepath.Join(tmp, "alerts.db")
	st, err := OpenStore(contracts.StorageConfig{Driver: "sqlite", Path: dbPath, WALMode: true, EnableTamperDigest: true})
	if err != nil {
		t.Fatalf("OpenStore: %v", err)
	}
	defer st.Close()

	// 1. Webhook with transient 503 x2 -> 200 (tests exponential backoff retry)
	var whAttempts atomic.Int32
	whSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := whAttempts.Add(1)
		if n < 3 {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer whSrv.Close()

	// 2. Mock SMTP server on loopback
	smtpLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("smtp listen: %v", err)
	}
	defer smtpLn.Close()
	var smtpGot atomic.Bool
	go func() {
		conn, err := smtpLn.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		rw := bufio.NewReadWriter(bufio.NewReader(conn), bufio.NewWriter(conn))
		_, _ = rw.WriteString("220 localhost ESMTP\r\n")
		_ = rw.Flush()
		for {
			line, err := rw.ReadString('\n')
			if err != nil {
				return
			}
			up := strings.ToUpper(line)
			switch {
			case strings.HasPrefix(up, "EHLO"), strings.HasPrefix(up, "HELO"):
				_, _ = rw.WriteString("250-localhost\r\n250 OK\r\n")
			case strings.HasPrefix(up, "MAIL FROM"), strings.HasPrefix(up, "RCPT TO"):
				_, _ = rw.WriteString("250 OK\r\n")
			case strings.HasPrefix(up, "DATA"):
				_, _ = rw.WriteString("354 End data with <CR><LF>.<CR><LF>\r\n")
				_ = rw.Flush()
				for {
					dline, derr := rw.ReadString('\n')
					if derr != nil || strings.TrimSpace(dline) == "." {
						break
					}
				}
				smtpGot.Store(true)
				_, _ = rw.WriteString("250 Queued\r\n")
			case strings.HasPrefix(up, "QUIT"):
				_, _ = rw.WriteString("221 Bye\r\n")
				_ = rw.Flush()
				return
			default:
				_, _ = rw.WriteString("250 OK\r\n")
			}
			_ = rw.Flush()
		}
	}()

	// 3. Mock Syslog over TLS server on loopback
	certPEM, keyPEM := generateSelfSignedLoopbackCert(t)
	cert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatalf("X509KeyPair: %v", err)
	}
	caFile := filepath.Join(tmp, "ca.pem")
	_ = os.WriteFile(caFile, certPEM, 0o600)

	sysLn, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12})
	if err != nil {
		t.Fatalf("tls listen: %v", err)
	}
	defer sysLn.Close()
	var syslogLine atomic.Value
	go func() {
		conn, err := sysLn.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		line, _ := bufio.NewReader(conn).ReadString('\n')
		syslogLine.Store(line)
	}()

	_, smtpPortStr, _ := net.SplitHostPort(smtpLn.Addr().String())
	var smtpPort int
	_, _ = fmt.Sscanf(smtpPortStr, "%d", &smtpPort)

	acfg := contracts.AlertingConfig{
		Enabled:        true,
		MaxRetries:     3,
		InitialBackoff: contracts.Duration{Duration: 15 * time.Millisecond},
		MaxBackoff:     contracts.Duration{Duration: 40 * time.Millisecond},
		LocalSIEMLog:   filepath.Join(tmp, "siem.jsonl"),
		Email: contracts.SMTPConfig{
			Enabled:    true,
			Host:       "127.0.0.1",
			Port:       smtpPort,
			From:       "agent@localhost",
			Recipients: []string{"secops@localhost"},
		},
		Webhook: contracts.WebhookConfig{
			Enabled:    true,
			URL:        whSrv.URL,
			HMACSecret: "hmac-test",
			Timeout:    contracts.Duration{Duration: 2 * time.Second},
		},
		Syslog: contracts.SyslogConfig{
			Enabled:  true,
			Address:  sysLn.Addr().String(),
			Facility: 10,
			AppName:  "fswatch-agent",
			CAFile:   caFile,
		},
	}

	m := NewMetrics()
	disp, err := NewAlertDispatcher(acfg, st, m)
	if err != nil {
		t.Fatalf("NewAlertDispatcher: %v", err)
	}

	disp.Dispatch(context.Background(), contracts.Alert{
		AlertID:   "a-multi-1",
		RuleName:  "denied-rule",
		Severity:  contracts.SeverityCritical,
		CreatedAt: time.Now().UTC(),
		EventIDs:  []string{"ev-1"},
		Summary:   "test alert across all channels",
		Path:      "/protected/key",
		Operation: contracts.OpFileOpen,
		Outcome:   contracts.OutcomeDenied,
		Actor:     "mallory",
	})

	if whAttempts.Load() != 3 {
		t.Fatalf("expected 3 webhook attempts with backoff, got %d", whAttempts.Load())
	}
	if !smtpGot.Load() {
		t.Fatal("expected SMTP server to receive message")
	}
	sl, _ := syslogLine.Load().(string)
	if !strings.Contains(sl, "fswatch-agent") || !strings.Contains(sl, "denied-rule") {
		t.Fatalf("unexpected syslog TLS payload: %q", sl)
	}
}

func TestHighVolumeLoadOverflowAndRepeatedRestarts(t *testing.T) {
	tmp := t.TempDir()
	dbPath := filepath.Join(tmp, "load.db")

	// Part 1: High-volume burst across 8 concurrent goroutines (4,000 events)
	cfg := contracts.DefaultConfig()
	cfg.Agent.AgentID = "load-agent"
	cfg.Monitoring.ProtectedPaths = []contracts.ProtectedRootConfig{{ID: "p", Path: "/protected", Recursive: true}}
	cfg.Storage.Path = dbPath
	cfg.Storage.BatchSize = 256
	cfg.Storage.FlushInterval = contracts.Duration{Duration: 20 * time.Millisecond}
	cfg.Performance.IngestQueueSize = 8192
	cfg.Performance.DBQueueSize = 8192
	cfg.Alerts.Enabled = false

	src := &mockSource{}
	eng, err := NewEngine(cfg, src, nil)
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- eng.Run(ctx) }()

	const producers = 8
	const perProducer = 500
	start := time.Now()
	var wg sync.WaitGroup
	for p := 0; p < producers; p++ {
		wg.Add(1)
		go func(pid int) {
			defer wg.Done()
			for i := 0; i < perProducer; i++ {
				eng.SubmitEvent(contracts.Event{
					CorrelationID:    fmt.Sprintf("load-%d-%d", pid, i),
					SourceBackend:    "load-gen",
					EventPhase:       contracts.PhaseAttempt,
					Operation:        contracts.OpFileOpen,
					ObjectType:       contracts.ObjectFile,
					CurrentPath:      fmt.Sprintf("/protected/file_%d_%d.txt", pid, i),
					RequestedAccess:  []string{"READ"},
					Actor:            contracts.Actor{Username: "bench"},
					Process:          contracts.ProcessIdentity{PID: uint32(1000 + pid), Executable: "/bin/bench"},
					AttemptTimestamp: time.Now().UTC(),
					ObservedDirectly: true,
				})
			}
		}(p)
	}
	wg.Wait()

	deadline := time.Now().Add(30 * time.Second)
	for time.Now().Before(deadline) {
		if eng.Metrics().EventsPersisted.Load() >= producers*perProducer {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	elapsed := time.Since(start)
	snap := eng.Metrics().Snapshot()
	cancel()
	if err := <-done; err != nil {
		t.Fatalf("Engine.Run: %v", err)
	}

	if snap.EventsPersisted < producers*perProducer {
		t.Fatalf("persisted %d < %d (dropped ingest=%d db=%d)", snap.EventsPersisted, producers*perProducer, snap.IngestDropped, snap.DBDropped)
	}
	fdCount := -1
	if entries, fdErr := os.ReadDir("/proc/self/fd"); fdErr == nil {
		fdCount = len(entries)
	}
	t.Logf("High-volume observed: persisted=%d elapsed=%v throughput=%.0f ev/s goroutines=%d fds=%d heapMB=%.2f dbBatchMs=%.2f",
		snap.EventsPersisted, elapsed, float64(snap.EventsPersisted)/elapsed.Seconds(),
		snap.Goroutines, fdCount, float64(snap.HeapAllocBytes)/(1024*1024), snap.LastDBBatchMs)

	// Part 2: Repeated restart cycles on the same SQLite WAL DB
	for cycle := 0; cycle < 4; cycle++ {
		e, err := NewEngine(cfg, &mockSource{}, nil)
		if err != nil {
			t.Fatalf("restart cycle %d NewEngine: %v", cycle, err)
		}
		cCtx, cCancel := context.WithCancel(context.Background())
		cDone := make(chan error, 1)
		go func() { cDone <- e.Run(cCtx) }()
		e.SubmitEvent(contracts.Event{
			CorrelationID:    fmt.Sprintf("restart-%d", cycle),
			SourceBackend:    "restart-test",
			EventPhase:       contracts.PhaseAttempt,
			Operation:        contracts.OpFileOpen,
			ObjectType:       contracts.ObjectFile,
			CurrentPath:      "/protected/restart.txt",
			Actor:            contracts.Actor{Username: "ops"},
			AttemptTimestamp: time.Now().UTC(),
		})
		time.Sleep(50 * time.Millisecond)
		cCancel()
		if err := <-cDone; err != nil {
			t.Fatalf("restart cycle %d Run error: %v", cycle, err)
		}
	}

	// Verify queue overflow explicit accounting & never-HEALTHY under drop
	smallCfg := cfg
	smallCfg.Performance.IngestQueueSize = 4
	smallCfg.Monitoring.HealthHeartbeatInterval = contracts.Duration{Duration: 25 * time.Millisecond}
	smallEng, err := NewEngine(smallCfg, &mockSource{}, nil)
	if err != nil {
		t.Fatalf("NewEngine small: %v", err)
	}
	sCtx, sCancel := context.WithCancel(context.Background())
	sDone := make(chan error, 1)
	go func() { sDone <- smallEng.Run(sCtx) }()
	for i := 0; i < 300; i++ {
		smallEng.SubmitEvent(contracts.Event{
			CorrelationID:    fmt.Sprintf("ovf-%d", i),
			SourceBackend:    "overflow-test",
			EventPhase:       contracts.PhaseAttempt,
			Operation:        contracts.OpFileOpen,
			CurrentPath:      "/protected/ovf.txt",
			AttemptTimestamp: time.Now().UTC(),
		})
	}
	time.Sleep(60 * time.Millisecond)
	if smallEng.Metrics().IngestDropped.Load() > 0 && smallEng.Health().State == contracts.HealthHealthy {
		t.Fatal("engine reported HEALTHY despite ingest queue overflow")
	}
	sCancel()
	<-sDone
}

func BenchmarkEnginePipeline(b *testing.B) {
	tmp := b.TempDir()
	cfg := contracts.DefaultConfig()
	cfg.Agent.AgentID = "bench-agent"
	cfg.Monitoring.ProtectedPaths = []contracts.ProtectedRootConfig{{ID: "p", Path: "/protected", Recursive: true}}
	cfg.Storage.Path = filepath.Join(tmp, "bench.db")
	cfg.Storage.BatchSize = 512
	cfg.Storage.FlushInterval = contracts.Duration{Duration: 50 * time.Millisecond}
	cfg.Performance.IngestQueueSize = 32768
	cfg.Performance.DBQueueSize = 32768
	cfg.Alerts.Enabled = false

	eng, err := NewEngine(cfg, &mockSource{}, nil)
	if err != nil {
		b.Fatalf("NewEngine: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- eng.Run(ctx) }()

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		eng.SubmitEvent(contracts.Event{
			CorrelationID:    fmt.Sprintf("bench-%d", i),
			SourceBackend:    "bench",
			EventPhase:       contracts.PhaseAttempt,
			Operation:        contracts.OpFileOpen,
			ObjectType:       contracts.ObjectFile,
			CurrentPath:      "/protected/bench.dat",
			Actor:            contracts.Actor{Username: "bench"},
			Process:          contracts.ProcessIdentity{PID: 100, Executable: "/bin/bench"},
			AttemptTimestamp: time.Now().UTC(),
		})
	}
	b.StopTimer()
	cancel()
	<-done
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	b.ReportMetric(float64(eng.Metrics().EventsPersisted.Load()), "persisted")
	b.ReportMetric(float64(eng.Metrics().IngestDropped.Load()), "dropped")
}

func generateSelfSignedLoopbackCert(t *testing.T) ([]byte, []byte) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	tmpl := x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "127.0.0.1"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
		IsCA:                  true,
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("CreateCertificate: %v", err)
	}
	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		t.Fatalf("MarshalECPrivateKey: %v", err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	return certPEM, keyPEM
}
