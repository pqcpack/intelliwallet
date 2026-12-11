package server

// End-to-end integration tests against a REAL PostgreSQL (FSWATCH_TEST_PG_DSN, a role allowed to
// create roles and databases) and a REAL embedded NATS JetStream server. Every test runs in its own
// database owned by a dedicated NOSUPERUSER/NOBYPASSRLS role so row-level security is enforced as in
// production. The tests skip when FSWATCH_TEST_PG_DSN is unset.

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/fswatch-agent/agentsync"
	"github.com/fswatch-agent/agentsync/wire"
	"github.com/fswatch-agent/contracts"
	"github.com/fswatch-agent/core"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	natsserver "github.com/nats-io/nats-server/v2/server"
	"github.com/nats-io/nats.go/jetstream"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/status"
)

func adminDSN(t *testing.T) string {
	t.Helper()
	dsn := os.Getenv("FSWATCH_TEST_PG_DSN")
	if dsn == "" {
		t.Skip("FSWATCH_TEST_PG_DSN not set; skipping PostgreSQL + NATS integration test")
	}
	return dsn
}

func randHex(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// newTestDatabase creates a dedicated non-superuser role owning a fresh database.
func newTestDatabase(t *testing.T) string {
	t.Helper()
	admin := adminDSN(t)
	ctx := context.Background()
	conn, err := pgx.Connect(ctx, admin)
	if err != nil {
		t.Fatalf("connect admin DSN: %v", err)
	}
	defer conn.Close(ctx)
	name := "fsw_t_" + randHex(6)
	pw := randHex(16)
	for _, q := range []string{
		fmt.Sprintf(`CREATE ROLE %s LOGIN PASSWORD '%s' NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE`, name, pw),
		fmt.Sprintf(`CREATE DATABASE %s OWNER %s`, name, name),
	} {
		if _, err := conn.Exec(ctx, q); err != nil {
			t.Fatalf("%s: %v", strings.SplitN(q, " PASSWORD", 2)[0], err)
		}
	}
	t.Cleanup(func() {
		c, err := pgx.Connect(context.Background(), admin)
		if err != nil {
			t.Logf("cleanup connect: %v", err)
			return
		}
		defer c.Close(context.Background())
		_, _ = c.Exec(context.Background(), fmt.Sprintf(`DROP DATABASE IF EXISTS %s WITH (FORCE)`, name))
		_, _ = c.Exec(context.Background(), fmt.Sprintf(`DROP ROLE IF EXISTS %s`, name))
	})
	u, err := url.Parse(admin)
	if err != nil || u.Scheme == "" {
		t.Fatalf("FSWATCH_TEST_PG_DSN must be a postgres:// URL")
	}
	u.User = url.UserPassword(name, pw)
	u.Path = "/" + name
	return u.String()
}

// testNATS is an embedded JetStream server that can be stopped and restarted on the same port
// and storage directory (simulating a NATS outage).
type testNATS struct {
	t    *testing.T
	addr string
	dir  string
	url  string
	ns   *natsserver.Server
}

func startNATS(t *testing.T) *testNATS {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().String()
	_ = l.Close()
	n := &testNATS{t: t, addr: addr, dir: t.TempDir()}
	n.start()
	t.Cleanup(n.stop)
	return n
}

func (n *testNATS) start() {
	n.t.Helper()
	ns, u, err := StartEmbeddedNATS(n.addr, n.dir)
	if err != nil {
		n.t.Fatalf("start embedded NATS: %v", err)
	}
	n.ns, n.url = ns, u
}

func (n *testNATS) stop() {
	if n.ns != nil {
		n.ns.Shutdown()
		n.ns.WaitForShutdown()
		n.ns = nil
	}
}

type testEnv struct {
	t       *testing.T
	ctx     context.Context
	srv     *Server
	dsn     string
	nats    *testNATS
	pkiDir  string
	grpc    string
	api     *httptest.Server
	cleanup func()
}

func newTestEnv(t *testing.T, bus BusConfig) *testEnv {
	t.Helper()
	dsn := newTestDatabase(t)
	nt := startNATS(t)
	pkiDir := filepath.Join(t.TempDir(), "pki")
	if err := InitPKI(pkiDir, []string{"localhost", "127.0.0.1"}); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	bus.URL = nt.url
	log := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelError}))
	srv, err := New(ctx, Config{PostgresDSN: dsn, PKIDir: pkiDir, Bus: bus, AlertGroupWindow: time.Minute, Logger: log})
	if err != nil {
		cancel()
		t.Fatalf("server.New: %v", err)
	}
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	grpcDone := make(chan struct{})
	go func() { _ = srv.ServeGRPC(ctx, lis); close(grpcDone) }()
	wg := srv.RunBackground(ctx)
	api := httptest.NewServer(srv.Router())
	e := &testEnv{t: t, ctx: ctx, srv: srv, dsn: dsn, nats: nt, pkiDir: pkiDir, grpc: lis.Addr().String(), api: api}
	e.cleanup = func() {
		api.CloseClientConnections()
		api.Close()
		cancel()
		wg.Wait()
		<-grpcDone
		srv.Close()
	}
	t.Cleanup(e.cleanup)
	return e
}

// apiDo performs an authenticated API request and decodes the JSON response into out.
func (e *testEnv) apiDo(method, path, token string, body any, out any) int {
	e.t.Helper()
	var rd io.Reader
	if body != nil {
		raw, _ := json.Marshal(body)
		rd = bytes.NewReader(raw)
	}
	req, _ := http.NewRequest(method, e.api.URL+path, rd)
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		e.t.Fatalf("%s %s: %v", method, path, err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	if out != nil && len(raw) > 0 {
		if err := json.Unmarshal(raw, out); err != nil {
			e.t.Fatalf("%s %s: decode %q: %v", method, path, raw, err)
		}
	}
	return resp.StatusCode
}

func waitFor(t *testing.T, timeout time.Duration, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("timed out after %s waiting for %s", timeout, what)
}

func (e *testEnv) count(orgID, query string, args ...any) int64 {
	e.t.Helper()
	var n int64
	if err := e.srv.db.WithOrgTx(context.Background(), orgID, func(tx pgx.Tx) error {
		return tx.QueryRow(context.Background(), query, args...).Scan(&n)
	}); err != nil {
		e.t.Fatalf("%s: %v", query, err)
	}
	return n
}

func (e *testEnv) outboxUnpublished() int64 {
	var n int64
	if err := e.srv.db.Pool.QueryRow(context.Background(), `SELECT COUNT(1) FROM outbox WHERE published_at IS NULL`).Scan(&n); err != nil {
		e.t.Fatal(err)
	}
	return n
}

// switchableApplier records applications and can be told to fail (like a service activation error).
type switchableApplier struct {
	mu    sync.Mutex
	fail  error
	calls []contracts.PolicyRef
}

func (s *switchableApplier) Apply(_ context.Context, p contracts.MonitoringPolicy) (int64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.calls = append(s.calls, p.Ref())
	if s.fail != nil {
		return 0, s.fail
	}
	return int64(len(s.calls)), nil
}

func (s *switchableApplier) setFail(err error) { s.mu.Lock(); s.fail = err; s.mu.Unlock() }

type testAgent struct {
	t        *testing.T
	agent    *agentsync.Agent
	local    *core.Store
	stateDir string
	cancel   context.CancelFunc
	done     chan struct{}
}

func startTestAgent(t *testing.T, e *testEnv, token string, applier agentsync.PolicyApplier) *testAgent {
	t.Helper()
	stateDir := t.TempDir()
	dbPath := filepath.Join(stateDir, "activity.db")
	// The agent's authoritative local store, written by the monitoring service in production.
	local, err := core.OpenStore(contracts.StorageConfig{Driver: "sqlite", Path: dbPath, WALMode: true, MaxOpenConnections: 2})
	if err != nil {
		t.Fatal(err)
	}
	ag, err := agentsync.New(agentsync.Config{
		ServerAddr: e.grpc, ServerCAFile: filepath.Join(e.pkiDir, "ca.crt"), EnrollmentToken: token,
		StateDir: stateDir, DBPath: dbPath, ReconnectInterval: 300 * time.Millisecond, PollInterval: 50 * time.Millisecond,
		HeartbeatInterval: 500 * time.Millisecond, AckTimeout: 15 * time.Second, Applier: applier, AgentVersion: "test",
		StatusProvider: func(context.Context) (*contracts.HealthStatus, *contracts.ConfigurationStatus, error) {
			return &contracts.HealthStatus{State: contracts.HealthHealthy, Backend: "test", Connected: true}, &contracts.ConfigurationStatus{State: "ACTIVE"}, nil
		},
		Logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	ta := &testAgent{t: t, agent: ag, local: local, stateDir: stateDir, cancel: cancel, done: make(chan struct{})}
	go func() { _ = ag.Run(ctx); close(ta.done) }()
	t.Cleanup(ta.stop)
	return ta
}

func (a *testAgent) stop() {
	if a.cancel != nil {
		a.cancel()
		<-a.done
		_ = a.agent.Close()
		_ = a.local.Close()
		a.cancel = nil
	}
}

func (a *testAgent) identity() *agentsync.Identity {
	a.t.Helper()
	id, err := agentsync.LoadIdentity(filepath.Join(a.stateDir, "sync"))
	if err != nil {
		a.t.Fatal(err)
	}
	return id
}

func (a *testAgent) insert(paths ...string) int64 {
	a.t.Helper()
	now := time.Now().UTC()
	var evs []contracts.Event
	for _, p := range paths {
		evs = append(evs, contracts.Event{
			EventID: uuid.NewString(), CorrelationID: uuid.NewString(), HostID: "host-e2e", OS: "linux", SourceBackend: "test",
			EventPhase: contracts.PhaseResult, Operation: contracts.OpFileWrite, ObjectType: contracts.ObjectFile, CurrentPath: p,
			Outcome: contracts.OutcomeCompleted, AttemptTimestamp: now, CollectionTimestamp: now, IngestionTimestamp: now,
			Actor:   contracts.Actor{Type: contracts.ActorLocalUser, Username: "alice"},
			Process: contracts.ProcessIdentity{PID: 4242, Executable: "/usr/bin/cp"},
		})
	}
	if err := a.local.InsertEventBatch(context.Background(), evs); err != nil {
		a.t.Fatal(err)
	}
	st := a.agent.StateStore()
	if st == nil {
		waitFor(a.t, 10*time.Second, "agent local state", func() bool { return a.agent.StateStore() != nil })
		st = a.agent.StateStore()
	}
	mx, _, err := st.LocalSeq(context.Background(), 0)
	if err != nil {
		a.t.Fatal(err)
	}
	return mx
}

func (a *testAgent) cursor() int64 {
	st := a.agent.StateStore()
	if st == nil {
		return -1
	}
	snap, err := st.Load(context.Background())
	if err != nil {
		return -1
	}
	return snap.LastAckedSeq
}

type agentsResp struct {
	Agents []AgentView `json:"agents"`
}

type alertsResp struct {
	Alerts []CentralAlert `json:"alerts"`
}

type eventsResp struct {
	Events []contracts.Event `json:"events"`
}

type sseEvent struct {
	ID   int64
	Kind string
	Data string
}

// readSSE connects to the alert stream and collects events until want of them arrived or timeout.
func (e *testEnv) readSSE(token string, lastEventID int64, want int, timeout time.Duration) []sseEvent {
	e.t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, e.api.URL+"/api/v1/stream/alerts", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Last-Event-ID", strconv.FormatInt(lastEventID, 10))
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		e.t.Fatalf("SSE connect: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !strings.HasPrefix(resp.Header.Get("Content-Type"), "text/event-stream") {
		e.t.Fatalf("SSE status %d content-type %q", resp.StatusCode, resp.Header.Get("Content-Type"))
	}
	var out []sseEvent
	var cur sseEvent
	sc := bufio.NewScanner(resp.Body)
	sc.Buffer(make([]byte, 64<<10), 4<<20)
	for sc.Scan() {
		line := sc.Text()
		switch {
		case line == "":
			if cur.ID > 0 {
				out = append(out, cur)
				if len(out) >= want {
					return out
				}
			}
			cur = sseEvent{}
		case strings.HasPrefix(line, "id: "):
			cur.ID, _ = strconv.ParseInt(strings.TrimPrefix(line, "id: "), 10, 64)
		case strings.HasPrefix(line, "event: "):
			cur.Kind = strings.TrimPrefix(line, "event: ")
		case strings.HasPrefix(line, "data: "):
			cur.Data = strings.TrimPrefix(line, "data: ")
		}
	}
	return out
}

func makeCSR(t *testing.T, agentID string) (string, *ecdsa.PrivateKey) {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: agentID}}, key)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der})), key
}

func (e *testEnv) caPool(t *testing.T) *x509.CertPool {
	raw, err := os.ReadFile(filepath.Join(e.pkiDir, "ca.crt"))
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(raw)
	return pool
}

func (e *testEnv) dial(t *testing.T, cfg *tls.Config) *grpc.ClientConn {
	t.Helper()
	cc, err := grpc.NewClient(e.grpc, grpc.WithTransportCredentials(credentials.NewTLS(cfg)))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cc.Close() })
	return cc
}

// connectWithCert opens a Connect stream presenting the given client certificate and returns the
// error the server ends the session with.
func (e *testEnv) connectWithCert(t *testing.T, certs []tls.Certificate, agentID, orgID string) error {
	t.Helper()
	cc := e.dial(t, &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: e.caPool(t), ServerName: "127.0.0.1", Certificates: certs})
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	stream, err := wire.NewClient(cc).Connect(ctx)
	if err != nil {
		return err
	}
	hello := &contracts.MessageEnvelope{ProtocolVersion: contracts.ProtocolVersion, MessageID: uuid.NewString(), Type: contracts.MsgHello, SentAt: time.Now().UTC(),
		Hello: &contracts.AgentHello{AgentID: agentID, OrgID: orgID, BootID: uuid.NewString()}}
	if err := stream.Send(hello); err != nil && !errors.Is(err, io.EOF) {
		return err
	}
	for {
		m, err := stream.Recv()
		if err != nil {
			return err
		}
		if m.Type == contracts.MsgHelloAck {
			return nil
		}
	}
}

func TestEndToEndAgentServerPipeline(t *testing.T) {
	e := newTestEnv(t, BusConfig{MaxDeliver: 3, AckWait: 5 * time.Second})
	ctx := context.Background()
	st := e.srv.Store()

	orgA, err := st.CreateOrganization(ctx, "Org A")
	if err != nil {
		t.Fatal(err)
	}
	orgB, err := st.CreateOrganization(ctx, "Org B")
	if err != nil {
		t.Fatal(err)
	}
	tokA, _ := st.CreateAPIToken(ctx, orgA.OrgID, "admin-a", RoleAdmin)
	tokB, _ := st.CreateAPIToken(ctx, orgB.OrgID, "admin-b", RoleAdmin)
	viewerA, _ := st.CreateAPIToken(ctx, orgA.OrgID, "viewer-a", RoleViewer)
	if err := st.UpsertAlertRule(ctx, orgA.OrgID, "test", "finance-writes", contracts.AlertRuleConfig{
		Name: "Finance write", Enabled: true, Severity: contracts.SeverityHigh,
		PathPrefixes: []string{"/srv/finance"}, Operations: []contracts.Operation{contracts.OpFileWrite},
	}); err != nil {
		t.Fatal(err)
	}

	if ok, msg, err := e.srv.db.RLSEffective(ctx); err != nil || !ok {
		t.Fatalf("RLS must be effective for the test role: %v %s", err, msg)
	}

	var enroll struct {
		Token string `json:"enrollment_token"`
	}
	if code := e.apiDo(http.MethodPost, "/api/v1/enrollment-tokens", viewerA, map[string]any{}, nil); code != http.StatusForbidden {
		t.Fatalf("viewer created an enrollment token: %d", code)
	}
	if code := e.apiDo(http.MethodPost, "/api/v1/enrollment-tokens", tokA, map[string]any{"ttl_minutes": 10}, &enroll); code != http.StatusCreated || enroll.Token == "" {
		t.Fatalf("create enrollment token: %d", code)
	}

	applier := &switchableApplier{}
	ag := startTestAgent(t, e, enroll.Token, applier)

	var agentID string
	var alertIDs []string
	t.Run("enroll_sync_persist_ack_cursor", func(t *testing.T) {
		var paths []string
		for i := 0; i < 10; i++ {
			paths = append(paths, fmt.Sprintf("/srv/finance/q%d.xlsx", i), fmt.Sprintf("/srv/other/n%d.txt", i))
		}
		maxSeq := ag.insert(paths...)
		waitFor(t, 30*time.Second, "agent cursor to reach local max seq", func() bool { return ag.cursor() == maxSeq })
		id := ag.identity()
		agentID = id.AgentID
		if id.OrgID != orgA.OrgID {
			t.Fatalf("agent enrolled into %q, want %q", id.OrgID, orgA.OrgID)
		}
		if n := e.count(orgA.OrgID, `SELECT COUNT(1) FROM events WHERE agent_id=$1`, agentID); n != 20 {
			t.Fatalf("events in PostgreSQL = %d, want 20", n)
		}
		if n := e.count(orgA.OrgID, `SELECT COUNT(1) FROM events e JOIN outbox o ON o.msg_id = 'event:' || e.org_id || ':' || e.event_id`); n != 20 {
			t.Fatalf("outbox rows for events = %d, want 20", n)
		}
		var ar agentsResp
		if code := e.apiDo(http.MethodGet, "/api/v1/agents", tokA, nil, &ar); code != http.StatusOK || len(ar.Agents) != 1 {
			t.Fatalf("list agents: %d %d", code, len(ar.Agents))
		}
		agents := ar.Agents
		if agents[0].AgentID != agentID || agents[0].DurableSeq != maxSeq || !agents[0].Online {
			t.Fatalf("agent view = %+v", agents[0])
		}
		waitFor(t, 10*time.Second, "heartbeat status", func() bool {
			var r agentsResp
			e.apiDo(http.MethodGet, "/api/v1/agents", tokA, nil, &r)
			av := r.Agents
			return len(av) == 1 && av[0].Status != nil && av[0].Status.LastAckedSeq == maxSeq && av[0].Status.PendingEvents == 0
		})
	})

	t.Run("outbox_relay_and_alert_engine", func(t *testing.T) {
		waitFor(t, 30*time.Second, "outbox to drain", func() bool { return e.outboxUnpublished() == 0 })
		waitFor(t, 30*time.Second, "10 finance alerts", func() bool {
			return e.count(orgA.OrgID, `SELECT COUNT(1) FROM alerts WHERE rule_name='Finance write'`) == 10
		})
		if n := e.count(orgA.OrgID, `SELECT COUNT(1) FROM alerts`); n != 10 {
			t.Fatalf("alerts = %d, want 10 (non-matching paths must not alert)", n)
		}
		if n := e.count(orgA.OrgID, `SELECT COUNT(1) FROM alert_history WHERE to_status='NEW'`); n != 10 {
			t.Fatalf("alert history = %d", n)
		}
		if n := e.count(orgA.OrgID, `SELECT COUNT(1) FROM ui_events WHERE kind='alert.created'`); n != 10 {
			t.Fatalf("ui events = %d", n)
		}
		var lr alertsResp
		if code := e.apiDo(http.MethodGet, "/api/v1/alerts", viewerA, nil, &lr); code != http.StatusOK || len(lr.Alerts) != 10 {
			t.Fatalf("list alerts: %d %d", code, len(lr.Alerts))
		}
		for _, a := range lr.Alerts {
			if a.AgentID != agentID || len(a.EventIDs) != 1 || !strings.HasPrefix(a.Path, "/srv/finance/") {
				t.Fatalf("alert = %+v", a)
			}
			alertIDs = append(alertIDs, a.AlertID)
		}
	})

	t.Run("duplicate_resend_is_idempotent", func(t *testing.T) {
		maxSeq := ag.cursor()
		before := e.count(orgA.OrgID, `SELECT COUNT(1) FROM events`)
		var outboxBefore int64
		_ = e.srv.db.Pool.QueryRow(ctx, `SELECT COUNT(1) FROM outbox`).Scan(&outboxBefore)
		if err := ag.agent.StateStore().ResetCursor(ctx, 0); err != nil {
			t.Fatal(err)
		}
		waitFor(t, 30*time.Second, "resend to be acknowledged", func() bool { return ag.cursor() == maxSeq })
		if n := e.count(orgA.OrgID, `SELECT COUNT(1) FROM events`); n != before {
			t.Fatalf("events after resend = %d, want %d", n, before)
		}
		var outboxAfter int64
		_ = e.srv.db.Pool.QueryRow(ctx, `SELECT COUNT(1) FROM outbox`).Scan(&outboxAfter)
		if outboxAfter != outboxBefore {
			t.Fatalf("outbox grew on duplicate resend: %d -> %d", outboxBefore, outboxAfter)
		}
		time.Sleep(time.Second)
		if n := e.count(orgA.OrgID, `SELECT COUNT(1) FROM alerts`); n != 10 {
			t.Fatalf("duplicate resend created alerts: %d", n)
		}
	})

	var lastUIBeforeOutage int64
	t.Run("nats_outage_ingest_continues_and_relay_recovers", func(t *testing.T) {
		var err error
		lastUIBeforeOutage, err = st.MaxUIEventID(ctx, orgA.OrgID)
		if err != nil {
			t.Fatal(err)
		}
		e.nats.stop()
		waitFor(t, 10*time.Second, "NATS disconnect", func() bool { return !e.srv.Bus().Connected() })
		var h ServerHealth
		if code := e.apiDo(http.MethodGet, "/api/v1/health", viewerA, nil, &h); code != http.StatusOK {
			t.Fatalf("health: %d", code)
		}
		if h.State != contracts.HealthDegraded {
			t.Fatalf("health with NATS down = %s, want DEGRADED", h.State)
		}
		maxSeq := ag.insert("/srv/finance/outage-1.xlsx", "/srv/finance/outage-2.xlsx", "/srv/finance/outage-3.xlsx")
		waitFor(t, 30*time.Second, "ingest during NATS outage", func() bool { return ag.cursor() == maxSeq })
		if n := e.outboxUnpublished(); n != 3 {
			t.Fatalf("unpublished outbox during outage = %d, want 3", n)
		}
		e.nats.start()
		waitFor(t, 30*time.Second, "outbox to drain after NATS recovery", func() bool { return e.outboxUnpublished() == 0 })
		waitFor(t, 30*time.Second, "alerts for events ingested during the outage", func() bool {
			return e.count(orgA.OrgID, `SELECT COUNT(1) FROM alerts`) == 13
		})
		waitFor(t, 15*time.Second, "health HEALTHY after recovery", func() bool { return e.srv.Health(ctx).State == contracts.HealthHealthy })
	})

	t.Run("sse_replays_missed_alerts_by_last_event_id", func(t *testing.T) {
		evs := e.readSSE(viewerA, lastUIBeforeOutage, 3, 10*time.Second)
		if len(evs) != 3 {
			t.Fatalf("replayed %d events, want 3: %+v", len(evs), evs)
		}
		prev := lastUIBeforeOutage
		for _, ev := range evs {
			if ev.ID <= prev || ev.Kind != "alert.created" || !strings.Contains(ev.Data, "outage-") {
				t.Fatalf("bad replay event %+v (prev id %d)", ev, prev)
			}
			prev = ev.ID
		}
		// Full replay from 0 returns every durable event, in order.
		if all := e.readSSE(viewerA, 0, 13, 10*time.Second); len(all) != 13 {
			t.Fatalf("full replay = %d events", len(all))
		}
		// Live delivery: a status change made while connected arrives on the stream.
		got := make(chan []sseEvent, 1)
		go func() { got <- e.readSSE(viewerA, prev, 1, 10*time.Second) }()
		time.Sleep(500 * time.Millisecond)
		if code := e.apiDo(http.MethodPost, "/api/v1/alerts/"+alertIDs[0]+"/status", tokA, map[string]string{"status": "ACKNOWLEDGED", "reason": "triage"}, nil); code != http.StatusOK {
			t.Fatalf("transition alert: %d", code)
		}
		if code := e.apiDo(http.MethodPost, "/api/v1/alerts/"+alertIDs[0]+"/status", tokA, map[string]string{"status": "NEW"}, nil); code != http.StatusConflict {
			t.Fatalf("forbidden lifecycle transition ACKNOWLEDGED->NEW: %d, want 409", code)
		}
		live := <-got
		if len(live) != 1 || live[0].Kind != "alert.updated" || !strings.Contains(live[0].Data, alertIDs[0]) {
			t.Fatalf("live event = %+v", live)
		}
		// Another organization sees nothing.
		if other := e.readSSE(tokB, 0, 1, 1500*time.Millisecond); len(other) != 0 {
			t.Fatalf("org B received org A events: %+v", other)
		}
	})

	t.Run("signed_policy_applied_and_failure_keeps_last_known_good", func(t *testing.T) {
		pol := contracts.MonitoringPolicy{PolicyID: "baseline", Name: "Baseline",
			Assignment: contracts.PolicyAssignment{AgentIDs: []string{agentID}},
			Profiles:   []contracts.MonitoringProfile{{ID: "finance", Name: "Finance", Path: "/srv/finance", Enabled: true, Recursive: true}}}
		pol.OrgID = orgA.OrgID
		if code := e.apiDo(http.MethodPost, "/api/v1/policies", tokB, pol, nil); code != http.StatusForbidden {
			t.Fatalf("cross-org policy creation: %d, want 403", code)
		}
		if code := e.apiDo(http.MethodPost, "/api/v1/policies", viewerA, pol, nil); code != http.StatusForbidden {
			t.Fatalf("viewer policy creation: %d, want 403", code)
		}
		var created struct {
			Policy  contracts.PolicyRef `json:"policy"`
			Targets []string            `json:"targets"`
		}
		if code := e.apiDo(http.MethodPost, "/api/v1/policies", tokA, pol, &created); code != http.StatusCreated || created.Policy.Version != 1 || len(created.Targets) != 1 {
			t.Fatalf("create policy: %d %+v", code, created)
		}
		v1 := contracts.PolicyRef{PolicyID: "baseline", Version: 1}
		waitFor(t, 15*time.Second, "policy v1 APPLIED", func() bool {
			ps, err := st.PolicyState(ctx, orgA.OrgID, agentID)
			return err == nil && ps.Applied == v1 && ps.LastKnownGood == v1 && ps.LastState == contracts.PolicyApplied
		})
		applier.setFail(errors.New("service refused protected path"))
		pol.Description = "v2"
		if code := e.apiDo(http.MethodPost, "/api/v1/policies", tokA, pol, &created); code != http.StatusCreated || created.Policy.Version != 2 {
			t.Fatalf("create policy v2: %d %+v", code, created)
		}
		waitFor(t, 15*time.Second, "policy v2 FAILED with v1 retained", func() bool {
			ps, err := st.PolicyState(ctx, orgA.OrgID, agentID)
			return err == nil && ps.LastState == contracts.PolicyFailed && ps.Applied == v1 && ps.LastKnownGood == v1 &&
				strings.Contains(ps.LastError, "service refused")
		})
		snap, _ := ag.agent.StateStore().Load(ctx)
		if snap.Applied != v1 || snap.LastKnownGood != v1 {
			t.Fatalf("agent state applied=%v lkg=%v", snap.Applied, snap.LastKnownGood)
		}
	})

	t.Run("cross_org_access_denied", func(t *testing.T) {
		var ar agentsResp
		if code := e.apiDo(http.MethodGet, "/api/v1/agents", tokB, nil, &ar); code != http.StatusOK || len(ar.Agents) != 0 {
			t.Fatalf("org B sees agents: %d %d", code, len(ar.Agents))
		}
		var lr alertsResp
		if code := e.apiDo(http.MethodGet, "/api/v1/alerts", tokB, nil, &lr); code != http.StatusOK || len(lr.Alerts) != 0 {
			t.Fatalf("org B sees alerts: %d %d", code, len(lr.Alerts))
		}
		if code := e.apiDo(http.MethodGet, "/api/v1/alerts/"+alertIDs[0], tokB, nil, nil); code != http.StatusNotFound {
			t.Fatalf("org B fetched org A alert: %d", code)
		}
		if code := e.apiDo(http.MethodPost, "/api/v1/alerts/"+alertIDs[0]+"/status", tokB, map[string]string{"status": "RESOLVED"}, nil); code != http.StatusNotFound {
			t.Fatalf("org B transitioned org A alert: %d", code)
		}
		if code := e.apiDo(http.MethodPost, "/api/v1/agents/"+agentID+"/revoke", tokB, nil, nil); code == http.StatusOK {
			t.Fatal("org B revoked org A agent")
		}
		var er eventsResp
		if code := e.apiDo(http.MethodGet, "/api/v1/events", tokB, nil, &er); code != http.StatusOK || len(er.Events) != 0 {
			t.Fatalf("org B sees events: %d %d", code, len(er.Events))
		}
		if code := e.apiDo(http.MethodGet, "/api/v1/events", tokA, nil, &er); code != http.StatusOK || len(er.Events) == 0 {
			t.Fatalf("org A cannot see its events: %d %d", code, len(er.Events))
		}
		if code := e.apiDo(http.MethodGet, "/api/v1/agents", "fsw_api_bogus", nil, nil); code != http.StatusUnauthorized {
			t.Fatalf("bogus token: %d", code)
		}
		// Database-level isolation (row-level security), independent of application filters.
		if n := e.count(orgB.OrgID, `SELECT COUNT(1) FROM events`); n != 0 {
			t.Fatalf("RLS: org B transaction sees %d events", n)
		}
		if n := e.count(orgB.OrgID, `SELECT COUNT(1) FROM alerts WHERE org_id=$1`, orgA.OrgID); n != 0 {
			t.Fatalf("RLS: explicit org A filter from org B returned %d alerts", n)
		}
		var n int64
		if err := e.srv.db.Pool.QueryRow(ctx, `SELECT COUNT(1) FROM events`).Scan(&n); err != nil || n != 0 {
			t.Fatalf("RLS: query without org context returned %d events (%v)", n, err)
		}
		err := e.srv.db.WithOrgTx(ctx, orgB.OrgID, func(tx pgx.Tx) error {
			_, err := tx.Exec(ctx, `INSERT INTO alerts (org_id, alert_id, dedup_key, rule_name, severity, status, agent_id) VALUES ($1,'x','x','x','LOW','NEW','x')`, orgA.OrgID)
			return err
		})
		if err == nil {
			t.Fatal("RLS: org B inserted a row into org A")
		}
	})

	t.Run("revoked_agent_rejected_and_cannot_reenroll", func(t *testing.T) {
		id := ag.identity()
		cert, err := id.TLSCertificate()
		if err != nil {
			t.Fatal(err)
		}
		if code := e.apiDo(http.MethodPost, "/api/v1/agents/"+agentID+"/revoke", tokA, map[string]string{"reason": "test"}, nil); code != http.StatusOK {
			t.Fatalf("revoke: %d", code)
		}
		waitFor(t, 10*time.Second, "agent to observe revocation", func() bool {
			return !ag.agent.Connected() && strings.Contains(ag.agent.LastError(), "PermissionDenied")
		})
		before := e.count(orgA.OrgID, `SELECT COUNT(1) FROM events`)
		ag.insert("/srv/finance/after-revoke.xlsx")
		time.Sleep(1500 * time.Millisecond)
		if n := e.count(orgA.OrgID, `SELECT COUNT(1) FROM events`); n != before {
			t.Fatalf("revoked agent still ingested events: %d -> %d", before, n)
		}
		if err := e.connectWithCert(t, []tls.Certificate{cert}, id.AgentID, id.OrgID); status.Code(err) != codes.PermissionDenied {
			t.Fatalf("revoked certificate connect: %v", err)
		}
		tok, _, err := st.CreateEnrollmentToken(ctx, orgA.OrgID, "test", time.Hour, nil)
		if err != nil {
			t.Fatal(err)
		}
		csr, _ := makeCSR(t, id.AgentID)
		cc := e.dial(t, &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: e.caPool(t), ServerName: "127.0.0.1"})
		_, err = wire.NewClient(cc).Enroll(ctx, &contracts.EnrollRequest{EnrollmentToken: tok, AgentID: id.AgentID, CSRPEM: csr})
		if status.Code(err) != codes.PermissionDenied {
			t.Fatalf("revoked agent re-enroll: %v", err)
		}
		// The token was not consumed by the refused attempt and still works for a new identity.
		newID := "agent-" + randHex(6)
		csr2, _ := makeCSR(t, newID)
		if _, err := wire.NewClient(cc).Enroll(ctx, &contracts.EnrollRequest{EnrollmentToken: tok, AgentID: newID, CSRPEM: csr2}); err != nil {
			t.Fatalf("fresh enrollment: %v", err)
		}
		// One-time: the same token cannot be reused.
		newID2 := "agent-" + randHex(6)
		csr3, _ := makeCSR(t, newID2)
		if _, err := wire.NewClient(cc).Enroll(ctx, &contracts.EnrollRequest{EnrollmentToken: tok, AgentID: newID2, CSRPEM: csr3}); status.Code(err) != codes.PermissionDenied {
			t.Fatalf("token reuse: %v", err)
		}
	})

	t.Run("mtls_required_for_sessions", func(t *testing.T) {
		if err := e.connectWithCert(t, nil, "agent-nocert00", orgA.OrgID); status.Code(err) != codes.Unauthenticated {
			t.Fatalf("connect without client certificate: %v", err)
		}
		// A certificate from a different CA is rejected during the TLS handshake.
		other := filepath.Join(t.TempDir(), "pki")
		if err := InitPKI(other, []string{"127.0.0.1"}); err != nil {
			t.Fatal(err)
		}
		op, err := LoadPKI(other)
		if err != nil {
			t.Fatal(err)
		}
		csr, key := makeCSR(t, "agent-foreign0")
		ic, err := op.IssueAgentCert(csr, orgA.OrgID, "agent-foreign0")
		if err != nil {
			t.Fatal(err)
		}
		keyDER, _ := x509.MarshalPKCS8PrivateKey(key)
		foreign, err := tls.X509KeyPair([]byte(ic.PEM), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}))
		if err != nil {
			t.Fatal(err)
		}
		if err := e.connectWithCert(t, []tls.Certificate{foreign}, "agent-foreign0", orgA.OrgID); err == nil {
			t.Fatal("certificate from a foreign CA was accepted")
		}
	})
}

// TestDeadLetterAndCriticalFailure covers poison-message dead-lettering after the configured number
// of deliveries, and that health is FAILED (never HEALTHY) when PostgreSQL is unavailable.
func TestDeadLetterAndCriticalFailure(t *testing.T) {
	e := newTestEnv(t, BusConfig{MaxDeliver: 2, AckWait: 3 * time.Second})
	ctx := context.Background()
	waitFor(t, 15*time.Second, "event stream", func() bool {
		_, err := e.srv.Bus().JetStream().Stream(ctx, StreamEvents)
		return err == nil
	})
	poison := []byte(`{"org_id":"org-missing","agent_id":"agent-missing","event_id":"does-not-exist"}`)
	if _, err := e.srv.Bus().JetStream().Publish(ctx, EventSubject("org-missing", "agent-missing"), poison, jetstream.WithMsgID("poison-1")); err != nil {
		t.Fatal(err)
	}
	waitFor(t, 30*time.Second, "dead letter", func() bool {
		var n int64
		_ = e.srv.db.Pool.QueryRow(ctx, `SELECT COUNT(1) FROM dead_letters WHERE msg_id='poison-1' AND deliveries=2`).Scan(&n)
		return n == 1
	})
	waitFor(t, 10*time.Second, "DLQ stream copy", func() bool {
		s, err := e.srv.Bus().JetStream().Stream(ctx, StreamDLQ)
		if err != nil {
			return false
		}
		info, err := s.Info(ctx)
		return err == nil && info.State.Msgs == 1
	})
	if h := e.srv.Health(ctx); h.State != contracts.HealthDegraded {
		t.Fatalf("health with dead letters = %s, want DEGRADED", h.State)
	}

	// Make PostgreSQL unavailable to the server: health must be FAILED and /healthz 503.
	admin, err := pgx.Connect(ctx, adminDSN(t))
	if err != nil {
		t.Fatal(err)
	}
	defer admin.Close(ctx)
	u, _ := url.Parse(e.dsn)
	dbName := strings.TrimPrefix(u.Path, "/")
	if _, err := admin.Exec(ctx, fmt.Sprintf(`ALTER DATABASE %s ALLOW_CONNECTIONS false`, dbName)); err != nil {
		t.Fatal(err)
	}
	if _, err := admin.Exec(ctx, `SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname=$1`, dbName); err != nil {
		t.Fatal(err)
	}
	waitFor(t, 15*time.Second, "health FAILED", func() bool { return e.srv.Health(ctx).State == contracts.HealthFailed })
	resp, err := http.Get(e.api.URL + "/healthz")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("/healthz with PostgreSQL down = %d", resp.StatusCode)
	}
	if _, err := admin.Exec(ctx, fmt.Sprintf(`ALTER DATABASE %s ALLOW_CONNECTIONS true`, dbName)); err != nil {
		t.Fatal(err)
	}
	waitFor(t, 15*time.Second, "health to leave FAILED", func() bool { return e.srv.Health(ctx).State != contracts.HealthFailed })
}
