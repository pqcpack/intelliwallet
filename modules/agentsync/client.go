// Package agentsync synchronizes locally persisted agent events to fswatch-server and receives
// signed monitoring policies. Monitoring never depends on it: when the server is unreachable the
// agent keeps collecting into SQLite and this package retries with a jittered interval.
package agentsync

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math/rand/v2"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/fswatch-agent/agentsync/wire"
	"github.com/fswatch-agent/configuration"
	"github.com/fswatch-agent/contracts"
	"github.com/fswatch-agent/core"
	"github.com/google/uuid"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/keepalive"
)

// Defaults (spec §13: 5 second reconnection with randomized jitter).
const (
	DefaultReconnectInterval = 5 * time.Second
	DefaultReconnectJitter   = 0.2
	DefaultBatchSize         = 500
	DefaultHeartbeatInterval = 15 * time.Second
	DefaultAckTimeout        = 30 * time.Second
	DefaultPollInterval      = 500 * time.Millisecond
	DefaultRenewBefore       = 7 * 24 * time.Hour
	maxBatchBytes            = wire.MaxMessageBytes / 2
)

// Config configures the sync client.
type Config struct {
	ServerAddr         string // fswatch-server gRPC host:port
	ServerName         string // TLS server name (defaults to the host part of ServerAddr)
	ServerCAFile       string // operator-provided CA bundle authenticating the server at enrollment
	EnrollmentToken    string // one-time token; only used until enrolled
	StateDir           string // agent state dir; identity lives in <StateDir>/sync
	DBPath             string // agent SQLite WAL database (source of events, home of sync tables)
	IPCAddr            string // local service IPC endpoint (for status and policy activation)
	ReconnectInterval  time.Duration
	ReconnectJitter    float64 // fraction of ReconnectInterval, e.g. 0.2 = ±20%
	BatchSize          int
	HeartbeatInterval  time.Duration
	AckTimeout         time.Duration
	PollInterval       time.Duration
	RenewBefore        time.Duration
	MinFreeBytes       uint64
	MaxDBBytes         int64
	AgentVersion       string
	Applier            PolicyApplier
	StatusProvider     func(ctx context.Context) (*contracts.HealthStatus, *contracts.ConfigurationStatus, error)
	CapabilityProvider func(ctx context.Context) *contracts.PlatformCapabilities
	Logger             *slog.Logger
}

func (c *Config) applyDefaults() {
	if c.ReconnectInterval <= 0 {
		c.ReconnectInterval = DefaultReconnectInterval
	}
	if c.ReconnectJitter < 0 || c.ReconnectJitter >= 1 {
		c.ReconnectJitter = DefaultReconnectJitter
	} else if c.ReconnectJitter == 0 {
		c.ReconnectJitter = DefaultReconnectJitter
	}
	if c.BatchSize <= 0 {
		c.BatchSize = DefaultBatchSize
	}
	if c.BatchSize > 2000 {
		c.BatchSize = 2000
	}
	if c.HeartbeatInterval <= 0 {
		c.HeartbeatInterval = DefaultHeartbeatInterval
	}
	if c.AckTimeout <= 0 {
		c.AckTimeout = DefaultAckTimeout
	}
	if c.PollInterval <= 0 {
		c.PollInterval = DefaultPollInterval
	}
	if c.RenewBefore <= 0 {
		c.RenewBefore = DefaultRenewBefore
	}
	if c.MinFreeBytes == 0 {
		c.MinFreeBytes = DefaultMinFreeBytes
	}
	if c.Logger == nil {
		c.Logger = slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo}))
	}
}

// Agent is the sync client runtime.
type Agent struct {
	cfg     Config
	syncDir string
	bootID  string
	log     *slog.Logger
	state   *State
	store   *core.Store

	mu        sync.Mutex
	id        *Identity
	connected bool
	lastErr   string
}

// New validates configuration and opens the local sync state.
func New(cfg Config) (*Agent, error) {
	cfg.applyDefaults()
	if strings.TrimSpace(cfg.ServerAddr) == "" {
		return nil, errors.New("agentsync: server address is required")
	}
	if strings.TrimSpace(cfg.StateDir) == "" || strings.TrimSpace(cfg.DBPath) == "" {
		return nil, errors.New("agentsync: state dir and database path are required")
	}
	if cfg.ServerName == "" {
		host, _, err := net.SplitHostPort(cfg.ServerAddr)
		if err != nil {
			return nil, fmt.Errorf("agentsync: invalid server address %q: %w", cfg.ServerAddr, err)
		}
		cfg.ServerName = host
	}
	a := &Agent{cfg: cfg, syncDir: filepath.Join(cfg.StateDir, "sync"), bootID: uuid.NewString(), log: cfg.Logger.With("component", "agentsync")}
	if a.cfg.StatusProvider == nil {
		a.cfg.StatusProvider = ipcStatusProvider(cfg.StateDir, cfg.IPCAddr)
	}
	return a, nil
}

// BootID returns this process' unique boot identifier.
func (a *Agent) BootID() string { return a.bootID }

// Connected reports whether a sync session is currently established.
func (a *Agent) Connected() bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.connected
}

// LastError returns the most recent session error (for status reporting).
func (a *Agent) LastError() string {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.lastErr
}

// StateStore exposes the persisted sync state (cursor, policy state).
func (a *Agent) StateStore() *State {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.state
}

// Close releases local resources.
func (a *Agent) Close() error {
	a.mu.Lock()
	defer a.mu.Unlock()
	var errs []error
	if a.store != nil {
		errs = append(errs, a.store.Close())
	}
	if a.state != nil {
		errs = append(errs, a.state.Close())
	}
	return errors.Join(errs...)
}

// openLocal opens the sync state and the agent event store. They are assigned under a.mu because
// StateStore may be called from other goroutines; the Run goroutine is their only other user.
func (a *Agent) openLocal() error {
	a.mu.Lock()
	needState, needStore := a.state == nil, a.store == nil
	a.mu.Unlock()
	if needState {
		st, err := OpenState(a.cfg.DBPath)
		if err != nil {
			return err
		}
		a.mu.Lock()
		a.state = st
		a.mu.Unlock()
	}
	if needStore {
		store, err := core.OpenStore(contracts.StorageConfig{Driver: "sqlite", Path: a.cfg.DBPath, WALMode: true, MaxOpenConnections: 2})
		if err != nil {
			return err
		}
		a.mu.Lock()
		a.store = store
		a.mu.Unlock()
	}
	return nil
}

// Run synchronizes until ctx is cancelled, reconnecting after ReconnectInterval ± jitter.
// It never blocks or stops local monitoring.
func (a *Agent) Run(ctx context.Context) error {
	for {
		err := a.openLocal()
		if err == nil {
			// Register (or refresh) the retention hold before anything else, so local retention
			// keeps every event the server has not acknowledged, even while offline or unenrolled.
			err = a.syncRetentionHold(ctx)
		}
		if err == nil {
			err = a.session(ctx)
		}
		if ctx.Err() != nil {
			return nil
		}
		a.mu.Lock()
		a.connected = false
		if err != nil {
			a.lastErr = err.Error()
		}
		a.mu.Unlock()
		wait := a.reconnectDelay()
		a.log.Warn("server sync session ended; monitoring continues offline", "err", err, "retry_in", wait.String())
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(wait):
		}
	}
}

func (a *Agent) reconnectDelay() time.Duration {
	j := a.cfg.ReconnectJitter
	f := 1 - j + rand.Float64()*2*j
	return time.Duration(float64(a.cfg.ReconnectInterval) * f)
}

func (a *Agent) tlsConfig(id *Identity) (*tls.Config, error) {
	pool, err := id.ServerCAPool()
	if err != nil {
		return nil, err
	}
	cert, err := id.TLSCertificate()
	if err != nil {
		return nil, err
	}
	return &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: pool, Certificates: []tls.Certificate{cert}, ServerName: a.cfg.ServerName}, nil
}

func (a *Agent) dial(tlsCfg *tls.Config) (*grpc.ClientConn, error) {
	return grpc.NewClient(a.cfg.ServerAddr,
		grpc.WithTransportCredentials(credentials.NewTLS(tlsCfg)),
		grpc.WithKeepaliveParams(keepalive.ClientParameters{Time: 30 * time.Second, Timeout: 10 * time.Second}),
	)
}

// ensureIdentity loads the enrolled identity, enrolling with the one-time token if needed.
func (a *Agent) ensureIdentity(ctx context.Context) (*Identity, error) {
	id, err := LoadIdentity(a.syncDir)
	if err == nil {
		return id, nil
	}
	if !errors.Is(err, ErrNotEnrolled) {
		return nil, err
	}
	if strings.TrimSpace(a.cfg.EnrollmentToken) == "" {
		return nil, fmt.Errorf("%w: an enrollment token is required for first contact", ErrNotEnrolled)
	}
	if a.cfg.ServerCAFile == "" {
		return nil, errors.New("enrollment requires the server CA file to authenticate fswatch-server")
	}
	caPEM, err := os.ReadFile(a.cfg.ServerCAFile)
	if err != nil {
		return nil, fmt.Errorf("read server CA: %w", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caPEM) {
		return nil, errors.New("server CA file contains no certificates")
	}
	agentID, err := stableAgentID(a.syncDir)
	if err != nil {
		return nil, err
	}
	keyPEM, csrPEM, err := generateKeyAndCSR(agentID)
	if err != nil {
		return nil, err
	}
	cc, err := a.dial(&tls.Config{MinVersion: tls.VersionTLS13, RootCAs: pool, ServerName: a.cfg.ServerName})
	if err != nil {
		return nil, err
	}
	defer cc.Close()
	hostname, _ := os.Hostname()
	ectx, cancel := context.WithTimeout(ctx, a.cfg.AckTimeout)
	defer cancel()
	resp, err := wire.NewClient(cc).Enroll(ectx, &contracts.EnrollRequest{
		EnrollmentToken: a.cfg.EnrollmentToken, AgentID: agentID, Hostname: hostname,
		OS: runtime.GOOS, Arch: runtime.GOARCH, AgentVersion: a.cfg.AgentVersion, CSRPEM: string(csrPEM),
	})
	if err != nil {
		return nil, fmt.Errorf("enrollment rejected: %w", err)
	}
	id, err = identityFromEnrollment(resp, keyPEM, caPEM, agentID)
	if err != nil {
		return nil, err
	}
	if err := saveIdentity(a.syncDir, id); err != nil {
		return nil, err
	}
	a.log.Info("enrolled with fswatch-server", "agent_id", id.AgentID, "org_id", id.OrgID, "cert_not_after", id.CertNotAfter)
	return id, nil
}

// maybeRenew rotates the client certificate over the authenticated connection before expiry.
func (a *Agent) maybeRenew(ctx context.Context, cc *grpc.ClientConn, id *Identity) (*Identity, error) {
	if time.Until(id.CertNotAfter) > a.cfg.RenewBefore {
		return id, nil
	}
	keyPEM, csrPEM, err := generateKeyAndCSR(id.AgentID)
	if err != nil {
		return id, err
	}
	rctx, cancel := context.WithTimeout(ctx, a.cfg.AckTimeout)
	defer cancel()
	resp, err := wire.NewClient(cc).Renew(rctx, &contracts.RenewRequest{CSRPEM: string(csrPEM)})
	if err != nil {
		return id, fmt.Errorf("certificate renewal failed: %w", err)
	}
	nid, err := identityFromEnrollment(resp, keyPEM, id.caPEM, id.AgentID)
	if err != nil {
		return id, err
	}
	nid.EnrolledAt = id.EnrolledAt
	if err := saveIdentity(a.syncDir, nid); err != nil {
		return id, err
	}
	a.log.Info("rotated agent certificate", "cert_not_after", nid.CertNotAfter)
	return nid, nil
}

func envelope(t contracts.MessageType) *contracts.MessageEnvelope {
	return &contracts.MessageEnvelope{ProtocolVersion: contracts.ProtocolVersion, MessageID: uuid.NewString(), Type: t, SentAt: time.Now().UTC()}
}

func (a *Agent) session(ctx context.Context) error {
	id, err := a.ensureIdentity(ctx)
	if err != nil {
		return err
	}
	if err := a.state.BindIdentity(ctx, id.AgentID, id.OrgID); err != nil {
		return err
	}
	if err := a.syncRetentionHold(ctx); err != nil {
		return err
	}
	tlsCfg, err := a.tlsConfig(id)
	if err != nil {
		return err
	}
	cc, err := a.dial(tlsCfg)
	if err != nil {
		return err
	}
	defer cc.Close()
	if nid, rerr := a.maybeRenew(ctx, cc, id); rerr != nil {
		a.log.Warn("certificate renewal", "err", rerr)
	} else if nid != id {
		// Reconnect with the rotated certificate on the next session.
		return errors.New("certificate rotated; reconnecting with new credentials")
	}
	a.mu.Lock()
	a.id = id
	a.mu.Unlock()

	sctx, cancel := context.WithCancel(ctx)
	defer cancel()
	stream, err := wire.NewClient(cc).Connect(sctx)
	if err != nil {
		return err
	}

	snap, err := a.state.Load(ctx)
	if err != nil {
		return err
	}
	hostname, _ := os.Hostname()
	hello := envelope(contracts.MsgHello)
	hello.Hello = &contracts.AgentHello{
		AgentID: id.AgentID, OrgID: id.OrgID, BootID: a.bootID, Hostname: hostname,
		OS: runtime.GOOS, Arch: runtime.GOARCH, AgentVersion: a.cfg.AgentVersion,
		LastAckedSeq: snap.LastAckedSeq, AppliedPolicy: snap.Applied, LastKnownGood: snap.LastKnownGood,
	}
	if a.cfg.CapabilityProvider != nil {
		hello.Hello.Capabilities = a.cfg.CapabilityProvider(ctx)
	}
	if err := stream.Send(hello); err != nil {
		return err
	}

	inbox := make(chan *contracts.MessageEnvelope, 16)
	recvErr := make(chan error, 1)
	go func() {
		for {
			m, err := stream.Recv()
			if err != nil {
				recvErr <- err
				return
			}
			select {
			case inbox <- m:
			case <-sctx.Done():
				return
			}
		}
	}()

	select {
	case m := <-inbox:
		if err := contracts.ValidateEnvelope(*m); err != nil {
			return fmt.Errorf("invalid hello ack: %w", err)
		}
		if m.Type == contracts.MsgError {
			return fmt.Errorf("server refused session: %s: %s", m.Error.Code, m.Error.Message)
		}
		if m.Type != contracts.MsgHelloAck {
			return fmt.Errorf("expected HELLO_ACK, got %s", m.Type)
		}
		if durable := m.HelloAck.DurableThroughSeq; durable < snap.LastAckedSeq {
			// The server holds fewer of our events than it acknowledged (for example it was restored
			// from a backup): rewind and resend from its durable point. Ingestion is idempotent.
			a.log.Warn("server durable sequence is behind the local cursor; resending", "server_durable_seq", durable, "local_cursor", snap.LastAckedSeq)
			if err := a.store.SetRetentionHold(ctx, RetentionHolder, durable); err != nil {
				return err
			}
			if err := a.state.ResetCursor(ctx, durable); err != nil {
				return err
			}
		}
	case err := <-recvErr:
		return err
	case <-time.After(a.cfg.AckTimeout):
		return errors.New("timed out waiting for HELLO_ACK")
	case <-ctx.Done():
		return ctx.Err()
	}
	a.mu.Lock()
	a.connected = true
	a.lastErr = ""
	a.mu.Unlock()
	a.log.Info("connected to fswatch-server", "agent_id", id.AgentID, "org_id", id.OrgID, "last_acked_seq", snap.LastAckedSeq)

	if err := a.sendHeartbeat(ctx, stream); err != nil {
		return err
	}

	var inflight *contracts.EventBatch
	var inflightAt time.Time
	trySend := func() error {
		if inflight != nil {
			return nil
		}
		b, err := a.nextBatch(ctx)
		if err != nil || b == nil {
			return err
		}
		env := envelope(contracts.MsgEventBatch)
		env.EventBatch = b
		if err := contracts.ValidateEnvelope(*env); err != nil {
			return err
		}
		if err := stream.Send(env); err != nil {
			return err
		}
		inflight, inflightAt = b, time.Now()
		return nil
	}
	if err := trySend(); err != nil {
		return err
	}

	hb := time.NewTicker(a.cfg.HeartbeatInterval)
	poll := time.NewTicker(a.cfg.PollInterval)
	defer hb.Stop()
	defer poll.Stop()
	for {
		select {
		case <-ctx.Done():
			_ = stream.CloseSend()
			return ctx.Err()
		case err := <-recvErr:
			return err
		case m := <-inbox:
			if err := contracts.ValidateEnvelope(*m); err != nil {
				return fmt.Errorf("protocol violation from server: %w", err)
			}
			switch m.Type {
			case contracts.MsgEventAck:
				ack := m.EventAck
				if inflight == nil || ack.BatchID != inflight.BatchID || ack.AckedThroughSeq < inflight.FirstSeq || ack.AckedThroughSeq > inflight.LastSeq {
					return fmt.Errorf("invalid event acknowledgment for batch %q through %d", ack.BatchID, ack.AckedThroughSeq)
				}
				// Mark delivered only after a valid acknowledgment of a committed batch.
				if err := a.state.AdvanceCursor(ctx, ack.AckedThroughSeq); err != nil {
					return err
				}
				if err := a.syncRetentionHold(ctx); err != nil {
					return err
				}
				for _, q := range ack.Quarantined {
					a.log.Warn("server quarantined event (persisted, not ingested)", "seq", q.Seq, "event_id", q.EventID, "reason", q.Reason)
				}
				inflight = nil
				if err := trySend(); err != nil {
					return err
				}
			case contracts.MsgPolicy:
				ack := a.handlePolicy(ctx, id, m.Policy)
				env := envelope(contracts.MsgPolicyAck)
				env.PolicyAck = &ack
				if err := stream.Send(env); err != nil {
					return err
				}
				// Report the resulting configuration state right away instead of at the next tick.
				if err := a.sendHeartbeat(ctx, stream); err != nil {
					return err
				}
			case contracts.MsgError:
				a.log.Warn("server error", "code", m.Error.Code, "message", m.Error.Message)
				if !m.Error.Retryable {
					return fmt.Errorf("server terminated session: %s: %s", m.Error.Code, m.Error.Message)
				}
			default:
				a.log.Warn("ignoring unexpected message", "type", m.Type)
			}
		case <-poll.C:
			if inflight != nil && time.Since(inflightAt) > a.cfg.AckTimeout {
				return fmt.Errorf("no acknowledgment for batch %s within %s; batch will be resent", inflight.BatchID, a.cfg.AckTimeout)
			}
			if err := trySend(); err != nil {
				return err
			}
		case <-hb.C:
			if err := a.sendHeartbeat(ctx, stream); err != nil {
				return err
			}
		}
	}
}

// RetentionHolder names the sync client's hold on local event retention.
const RetentionHolder = "agentsync"

// syncRetentionHold sets the core retention hold to the acknowledged cursor: local age-based
// retention never deletes an event the server has not acknowledged as durably committed.
func (a *Agent) syncRetentionHold(ctx context.Context) error {
	snap, err := a.state.Load(ctx)
	if err != nil {
		return err
	}
	if err := a.store.SetRetentionHold(ctx, RetentionHolder, snap.LastAckedSeq); err != nil {
		return fmt.Errorf("set retention hold: %w", err)
	}
	return nil
}

// nextBatch reads contiguous locally persisted events after the acknowledged cursor.
func (a *Agent) nextBatch(ctx context.Context) (*contracts.EventBatch, error) {
	snap, err := a.state.Load(ctx)
	if err != nil {
		return nil, err
	}
	rows, err := a.store.QueryEventRows(ctx, core.EventFilter{AfterID: snap.LastAckedSeq, Limit: a.cfg.BatchSize, WithMetadata: true})
	if err != nil {
		return nil, fmt.Errorf("read local events after %d: %w", snap.LastAckedSeq, err)
	}
	if len(rows) == 0 {
		return nil, nil
	}
	evs := make([]contracts.SequencedEvent, 0, len(rows))
	for _, r := range rows {
		evs = append(evs, contracts.SequencedEvent{Seq: r.SeqID, Event: r.Event})
	}
	slices.SortFunc(evs, func(x, y contracts.SequencedEvent) int {
		switch {
		case x.Seq < y.Seq:
			return -1
		case x.Seq > y.Seq:
			return 1
		}
		return 0
	})
	// Guard the cursor: the batch must start at the first unacknowledged local event. If the query
	// ever skipped rows (ordering change, join filtering), acknowledging it would lose events.
	if skipped, err := a.state.CountBetween(ctx, snap.LastAckedSeq, evs[0].Seq); err != nil {
		return nil, err
	} else if skipped > 0 {
		return nil, fmt.Errorf("local event read skipped %d events between seq %d and %d; refusing to send", skipped, snap.LastAckedSeq, evs[0].Seq)
	}
	// Keep each frame well below the gRPC message limit.
	for len(evs) > 1 {
		raw, err := json.Marshal(evs)
		if err != nil {
			return nil, err
		}
		if len(raw) <= maxBatchBytes {
			break
		}
		evs = evs[:len(evs)/2]
	}
	return &contracts.EventBatch{BatchID: uuid.NewString(), FirstSeq: evs[0].Seq, LastSeq: evs[len(evs)-1].Seq, Events: evs}, nil
}

// BuildStatus composes the heartbeat. Overall state is the worst of collector and storage
// health; an unknown collector state is never reported as HEALTHY.
func (a *Agent) BuildStatus(ctx context.Context) contracts.AgentStatus {
	a.mu.Lock()
	id := a.id
	a.mu.Unlock()
	hostname, _ := os.Hostname()
	st := contracts.AgentStatus{BootID: a.bootID, Hostname: hostname, OS: runtime.GOOS, AgentVersion: a.cfg.AgentVersion, ReportedAt: time.Now().UTC()}
	if id != nil {
		st.AgentID, st.OrgID = id.AgentID, id.OrgID
	}
	if snap, err := a.state.Load(ctx); err == nil {
		st.LastAckedSeq = snap.LastAckedSeq
		st.LastSyncAt = snap.LastSyncAt
		st.AppliedPolicy = snap.Applied
		st.LastKnownGood = snap.LastKnownGood
		if mx, pending, err := a.state.LocalSeq(ctx, snap.LastAckedSeq); err == nil {
			st.LocalSeq, st.PendingEvents = mx, pending
		}
	}
	st.Storage = StorageHealthFor(a.cfg.DBPath, a.cfg.MinFreeBytes, a.cfg.MaxDBBytes)
	states := []contracts.HealthState{st.Storage.State}
	if a.cfg.StatusProvider != nil {
		pctx, cancel := context.WithTimeout(ctx, 3*time.Second)
		coll, cfgSt, err := a.cfg.StatusProvider(pctx)
		cancel()
		if err == nil {
			st.Collector, st.Configuration = coll, cfgSt
		}
	}
	if st.Collector != nil {
		states = append(states, st.Collector.State)
	} else {
		states = append(states, contracts.HealthFailed) // collector status unavailable
	}
	st.State = contracts.WorstHealth(states...)
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	st.ProcessMemoryBytes = ms.Sys
	st.GoRoutines = runtime.NumGoroutine()
	return st
}

func (a *Agent) sendHeartbeat(ctx context.Context, stream wire.ClientStream) error {
	st := a.BuildStatus(ctx)
	env := envelope(contracts.MsgHeartbeat)
	env.Heartbeat = &st
	return stream.Send(env)
}

// handlePolicy verifies, validates and applies a signed policy and returns the real outcome.
// Only this explicitly defined operation is accepted from the server; nothing is executed.
func (a *Agent) handlePolicy(ctx context.Context, id *Identity, sp *contracts.SignedPolicy) contracts.PolicyAck {
	snap, _ := a.state.Load(ctx)
	ack := contracts.PolicyAck{State: contracts.PolicyFailed, LastKnownGood: snap.LastKnownGood, AppliedAt: time.Now().UTC()}

	d, err := contracts.VerifyPolicyDelivery(*sp, id.PolicyPublicKey, id.AgentID, id.OrgID)
	if err != nil {
		// Echo identifiers (unverified, informational only) so the server can record the failure.
		var unverified contracts.PolicyDelivery
		_ = json.Unmarshal(sp.Payload, &unverified)
		ack.PolicyID, ack.Version, ack.DeliveryID = unverified.Policy.PolicyID, unverified.Policy.Version, unverified.DeliveryID
		ack.Error = "rejected: " + err.Error()
		_ = a.state.RecordPolicyOutcome(ctx, unverified.Policy, unverified.DeliveryID, contracts.PolicyFailed, ack.Error, 0)
		a.log.Error("rejected policy delivery", "err", err)
		return ack
	}
	p := d.Policy
	ack.PolicyID, ack.Version, ack.DeliveryID = p.PolicyID, p.Version, d.DeliveryID

	if p.PolicyID == snap.Applied.PolicyID {
		if p.Version == snap.Applied.Version {
			ack.State = contracts.PolicyApplied // idempotent re-delivery
			ack.LastKnownGood = snap.LastKnownGood
			return ack
		}
		if p.Version < snap.Applied.Version {
			ack.Error = fmt.Sprintf("refusing stale policy version %d (applied %d)", p.Version, snap.Applied.Version)
			_ = a.state.RecordPolicyOutcome(ctx, p, d.DeliveryID, contracts.PolicyFailed, ack.Error, 0)
			return ack
		}
	}
	if msg := a.unmetCapabilities(ctx, p); msg != "" {
		ack.Error = msg
		_ = a.state.RecordPolicyOutcome(ctx, p, d.DeliveryID, contracts.PolicyFailed, ack.Error, 0)
		return ack
	}
	if a.cfg.Applier == nil {
		ack.Error = "agent has no policy applier configured"
		_ = a.state.RecordPolicyOutcome(ctx, p, d.DeliveryID, contracts.PolicyFailed, ack.Error, 0)
		return ack
	}
	rev, err := a.cfg.Applier.Apply(ctx, p)
	ack.ConfigRevision = rev
	if err != nil {
		ack.Error = "apply failed; last known good retained: " + err.Error()
		_ = a.state.RecordPolicyOutcome(ctx, p, d.DeliveryID, contracts.PolicyFailed, ack.Error, rev)
		a.log.Error("policy apply failed", "policy", p.Ref().String(), "err", err)
		return ack
	}
	if err := a.state.RecordPolicyOutcome(ctx, p, d.DeliveryID, contracts.PolicyApplied, "", rev); err != nil {
		ack.Error = "applied but failed to persist policy state: " + err.Error()
		return ack
	}
	ack.State = contracts.PolicyApplied
	ack.LastKnownGood = p.Ref()
	a.log.Info("applied central policy", "policy", p.Ref().String(), "config_revision", rev)
	return ack
}

func (a *Agent) unmetCapabilities(ctx context.Context, p contracts.MonitoringPolicy) string {
	if len(p.CapabilityRequirements) == 0 || a.cfg.CapabilityProvider == nil {
		return ""
	}
	caps := a.cfg.CapabilityProvider(ctx)
	if caps == nil {
		return "platform capabilities unavailable; cannot verify required capabilities"
	}
	var missing []string
	for _, req := range p.CapabilityRequirements {
		if req.Required && !slices.Contains(caps.SupportedOperations, req.Operation) {
			missing = append(missing, string(req.Operation))
		}
	}
	if len(missing) > 0 {
		return "required capabilities unavailable on this platform: " + strings.Join(missing, ", ")
	}
	return ""
}

// ipcStatusProvider queries the local privileged service for collector and configuration health.
func ipcStatusProvider(stateDir, ipcAddr string) func(ctx context.Context) (*contracts.HealthStatus, *contracts.ConfigurationStatus, error) {
	return func(ctx context.Context) (*contracts.HealthStatus, *contracts.ConfigurationStatus, error) {
		tok, err := configuration.EnsureIPCToken(stateDir)
		if err != nil {
			return nil, nil, err
		}
		addr := ipcAddr
		if addr == "" {
			addr = configuration.DefaultIPCAddress(stateDir)
		}
		resp, err := configuration.NewIPCClient(addr).Call(ctx, contracts.ControlRequest{RequestID: uuid.NewString(), AuthToken: tok, Action: "GetHealth"})
		if err != nil {
			return nil, nil, err
		}
		if !resp.OK {
			return nil, nil, errors.New(resp.Error)
		}
		var out struct {
			Health       contracts.HealthStatus        `json:"health"`
			ConfigStatus contracts.ConfigurationStatus `json:"config_status"`
		}
		if err := json.Unmarshal(resp.Payload, &out); err != nil {
			return nil, nil, err
		}
		return &out.Health, &out.ConfigStatus, nil
	}
}
