package agentsync

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/fswatch-agent/configuration"
	"github.com/fswatch-agent/contracts"
	"github.com/fswatch-agent/core"
	"github.com/google/uuid"
)

func testEvent(path string) contracts.Event {
	now := time.Now().UTC()
	return contracts.Event{
		EventID: uuid.NewString(), CorrelationID: uuid.NewString(), HostID: "host-1", OS: "linux",
		SourceBackend: "test", EventPhase: contracts.PhaseResult, Operation: contracts.OpFileWrite,
		ObjectType: contracts.ObjectFile, CurrentPath: path, Outcome: contracts.OutcomeCompleted,
		AttemptTimestamp: now, CollectionTimestamp: now, IngestionTimestamp: now,
		Actor:   contracts.Actor{Type: contracts.ActorLocalUser, Username: "alice"},
		Process: contracts.ProcessIdentity{PID: 42, Executable: "/usr/bin/vi"},
	}
}

// openLocalDB creates the real agent SQLite schema (core store) plus the sync state tables.
func openLocalDB(t *testing.T) (*core.Store, *State, string) {
	t.Helper()
	dbPath := filepath.Join(t.TempDir(), "activity.db")
	store, err := core.OpenStore(contracts.StorageConfig{Driver: "sqlite", Path: dbPath, WALMode: true, MaxOpenConnections: 2})
	if err != nil {
		t.Fatal(err)
	}
	st, err := OpenState(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close(); _ = store.Close() })
	return store, st, dbPath
}

func TestStateCursorIsForwardOnlyAndBoundToIdentity(t *testing.T) {
	ctx := context.Background()
	store, st, _ := openLocalDB(t)
	var evs []contracts.Event
	for i := 0; i < 5; i++ {
		evs = append(evs, testEvent(fmt.Sprintf("/srv/data/f%d", i)))
	}
	if err := store.InsertEventBatch(ctx, evs); err != nil {
		t.Fatal(err)
	}
	if err := st.BindIdentity(ctx, "agent-aaaaaaaa", "org-1"); err != nil {
		t.Fatal(err)
	}
	mx, pending, err := st.LocalSeq(ctx, 0)
	if err != nil || pending != 5 || mx < 5 {
		t.Fatalf("LocalSeq = %d,%d,%v", mx, pending, err)
	}
	if err := st.AdvanceCursor(ctx, 3); err != nil {
		t.Fatal(err)
	}
	if err := st.AdvanceCursor(ctx, 2); err != nil { // must not move backwards
		t.Fatal(err)
	}
	snap, _ := st.Load(ctx)
	if snap.LastAckedSeq != 3 || snap.LastSyncAt == nil {
		t.Fatalf("cursor = %d, last sync %v", snap.LastAckedSeq, snap.LastSyncAt)
	}
	if _, pending, _ = st.LocalSeq(ctx, snap.LastAckedSeq); pending != 2 {
		t.Fatalf("pending after ack = %d", pending)
	}
	// Same identity keeps the cursor; a different identity starts over (server dedups by event_id).
	_ = st.BindIdentity(ctx, "agent-aaaaaaaa", "org-1")
	if snap, _ = st.Load(ctx); snap.LastAckedSeq != 3 {
		t.Fatalf("rebinding same identity reset cursor to %d", snap.LastAckedSeq)
	}
	_ = st.BindIdentity(ctx, "agent-bbbbbbbb", "org-1")
	if snap, _ = st.Load(ctx); snap.LastAckedSeq != 0 {
		t.Fatalf("new identity cursor = %d", snap.LastAckedSeq)
	}
}

func TestNextBatchReadsAscendingFromCursor(t *testing.T) {
	ctx := context.Background()
	store, st, _ := openLocalDB(t)
	var evs []contracts.Event
	for i := 0; i < 7; i++ {
		evs = append(evs, testEvent(fmt.Sprintf("/srv/data/g%d", i)))
	}
	if err := store.InsertEventBatch(ctx, evs); err != nil {
		t.Fatal(err)
	}
	a := &Agent{cfg: Config{BatchSize: 3}, state: st, store: store, log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	_ = st.AdvanceCursor(ctx, 2)
	b, err := a.nextBatch(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if b.FirstSeq != 3 || b.LastSeq != 5 || len(b.Events) != 3 {
		t.Fatalf("batch = first %d last %d n %d", b.FirstSeq, b.LastSeq, len(b.Events))
	}
	env := envelope(contracts.MsgEventBatch)
	env.EventBatch = b
	if err := contracts.ValidateEnvelope(*env); err != nil {
		t.Fatal(err)
	}
}

type recordingApplier struct {
	mu    sync.Mutex
	calls []contracts.PolicyRef
	fail  error
}

func (r *recordingApplier) Apply(_ context.Context, p contracts.MonitoringPolicy) (int64, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.calls = append(r.calls, p.Ref())
	if r.fail != nil {
		return 0, r.fail
	}
	return int64(len(r.calls)), nil
}

func signedPolicy(t *testing.T, priv ed25519.PrivateKey, agentID, orgID string, version int64) contracts.SignedPolicy {
	t.Helper()
	p := contracts.MonitoringPolicy{
		PolicyID: "pol-1", Version: version, OrgID: orgID, Name: "baseline",
		Profiles: []contracts.MonitoringProfile{{ID: "p1", Name: "data", Path: "/srv/data", Enabled: true}},
	}
	sp, err := contracts.SignPolicyDelivery(contracts.PolicyDelivery{Policy: p, TargetAgentID: agentID, TargetOrgID: orgID, IssuedAt: time.Now().UTC(), DeliveryID: uuid.NewString()}, priv)
	if err != nil {
		t.Fatal(err)
	}
	return sp
}

func TestHandlePolicyVerifiesSignatureTargetAndKeepsLastKnownGood(t *testing.T) {
	ctx := context.Background()
	_, st, _ := openLocalDB(t)
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	_, otherPriv, _ := ed25519.GenerateKey(rand.Reader)
	app := &recordingApplier{}
	a := &Agent{cfg: Config{Applier: app}, state: st, log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	id := &Identity{AgentID: "agent-aaaaaaaa", OrgID: "org-1", PolicyPublicKey: pub}

	// 1. Valid v1 is applied and becomes last-known-good.
	v1 := signedPolicy(t, priv, id.AgentID, id.OrgID, 1)
	ack := a.handlePolicy(ctx, id, &v1)
	if ack.State != contracts.PolicyApplied || ack.LastKnownGood != (contracts.PolicyRef{PolicyID: "pol-1", Version: 1}) {
		t.Fatalf("v1 ack = %+v", ack)
	}
	// 2. Re-delivery of the same version is idempotent (no second apply).
	if ack = a.handlePolicy(ctx, id, &v1); ack.State != contracts.PolicyApplied || len(app.calls) != 1 {
		t.Fatalf("redelivery ack %+v calls %d", ack, len(app.calls))
	}

	lkg := contracts.PolicyRef{PolicyID: "pol-1", Version: 1}
	cases := map[string]contracts.SignedPolicy{}
	tampered := signedPolicy(t, priv, id.AgentID, id.OrgID, 2)
	tampered.Payload = json.RawMessage(strings.Replace(string(tampered.Payload), "/srv/data", "/etc/xxxx", 1))
	cases["tampered payload"] = tampered
	cases["foreign signing key"] = signedPolicy(t, otherPriv, id.AgentID, id.OrgID, 2)
	cases["other agent"] = signedPolicy(t, priv, "agent-zzzzzzzz", id.OrgID, 2)
	cases["other org"] = func() contracts.SignedPolicy {
		p := contracts.MonitoringPolicy{PolicyID: "pol-1", Version: 2, OrgID: "org-2", Name: "x"}
		sp, err := contracts.SignPolicyDelivery(contracts.PolicyDelivery{Policy: p, TargetAgentID: id.AgentID, TargetOrgID: "org-2", DeliveryID: "d"}, priv)
		if err != nil {
			t.Fatal(err)
		}
		return sp
	}()
	for name, sp := range cases {
		ack := a.handlePolicy(ctx, id, &sp)
		if ack.State != contracts.PolicyFailed || ack.LastKnownGood != lkg || ack.Error == "" {
			t.Fatalf("%s: ack = %+v", name, ack)
		}
	}
	if len(app.calls) != 1 {
		t.Fatalf("rejected policies reached the applier: %v", app.calls)
	}

	// 3. Stale version is refused.
	v0 := signedPolicy(t, priv, id.AgentID, id.OrgID, 1)
	_ = st.RecordPolicyOutcome(ctx, contracts.MonitoringPolicy{PolicyID: "pol-1", Version: 3}, "x", contracts.PolicyApplied, "", 0)
	if ack = a.handlePolicy(ctx, id, &v0); ack.State != contracts.PolicyFailed || !strings.Contains(ack.Error, "stale") {
		t.Fatalf("stale ack = %+v", ack)
	}
	lkg = contracts.PolicyRef{PolicyID: "pol-1", Version: 3}

	// 4. Apply failure reports FAILED and keeps the last-known-good.
	app.fail = errors.New("service rejected path")
	v4 := signedPolicy(t, priv, id.AgentID, id.OrgID, 4)
	if ack = a.handlePolicy(ctx, id, &v4); ack.State != contracts.PolicyFailed || ack.LastKnownGood != lkg {
		t.Fatalf("apply failure ack = %+v", ack)
	}
	snap, _ := st.Load(ctx)
	if snap.Applied != lkg || snap.LastKnownGood != lkg {
		t.Fatalf("state after failure: applied %v lkg %v", snap.Applied, snap.LastKnownGood)
	}
	log, _ := st.PolicyLog(ctx, 10)
	if len(log) == 0 || log[0].State != contracts.PolicyFailed {
		t.Fatalf("policy log = %+v", log)
	}
}

func TestHandlePolicyCapabilityRequirements(t *testing.T) {
	ctx := context.Background()
	_, st, _ := openLocalDB(t)
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	app := &recordingApplier{}
	a := &Agent{cfg: Config{Applier: app, CapabilityProvider: func(context.Context) *contracts.PlatformCapabilities {
		return &contracts.PlatformCapabilities{SupportedOperations: []contracts.Operation{contracts.OpFileWrite}}
	}}, state: st, log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	id := &Identity{AgentID: "agent-aaaaaaaa", OrgID: "org-1", PolicyPublicKey: pub}
	p := contracts.MonitoringPolicy{PolicyID: "pol-c", Version: 1, OrgID: "org-1", Name: "needs-acl",
		CapabilityRequirements: []contracts.CapabilityRequirement{{Operation: contracts.OpACLChange, Required: true}}}
	sp, err := contracts.SignPolicyDelivery(contracts.PolicyDelivery{Policy: p, TargetAgentID: id.AgentID, TargetOrgID: id.OrgID, DeliveryID: "d1"}, priv)
	if err != nil {
		t.Fatal(err)
	}
	ack := a.handlePolicy(ctx, id, &sp)
	if ack.State != contracts.PolicyFailed || !strings.Contains(ack.Error, string(contracts.OpACLChange)) || len(app.calls) != 0 {
		t.Fatalf("ack = %+v calls %d", ack, len(app.calls))
	}
}

// fakeService answers the IPC ApplyRevision call like the privileged service would.
type fakeService struct {
	mu      sync.Mutex
	fail    bool
	applied []int64
}

func (f *fakeService) Call(_ context.Context, req contracts.ControlRequest) (contracts.ControlResponse, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if req.Action != "ApplyRevision" {
		return contracts.ControlResponse{OK: false, Error: "unexpected action " + req.Action}, nil
	}
	if f.fail {
		return contracts.ControlResponse{OK: false, Error: "collector refused protected path"}, nil
	}
	f.applied = append(f.applied, req.Revision)
	return contracts.ControlResponse{OK: true}, nil
}

func TestManagerApplierUsesConfigurationPathAndRollsBackToLastKnownGood(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	repo, err := configuration.OpenRepository(filepath.Join(dir, "activity.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer repo.Close()
	svc := &fakeService{}
	app := &ManagerApplier{Repo: repo, Manager: configuration.NewManager(repo, svc, "token")}

	good := contracts.MonitoringPolicy{PolicyID: "pol-1", Version: 1, OrgID: "org-1", Name: "good",
		Profiles: []contracts.MonitoringProfile{{ID: "p-good", Name: "good", Path: filepath.Join(dir, "good"), Enabled: true}}}
	rev1, err := app.Apply(ctx, good)
	if err != nil || rev1 == 0 {
		t.Fatalf("apply good: rev %d err %v", rev1, err)
	}
	profiles, _ := repo.ListProfiles(ctx)
	if len(profiles) != 1 || profiles[0].ID != "p-good" {
		t.Fatalf("profiles after good apply: %+v", profiles)
	}

	svc.fail = true
	bad := good
	bad.Version = 2
	bad.Profiles = []contracts.MonitoringProfile{{ID: "p-bad", Name: "bad", Path: filepath.Join(dir, "bad"), Enabled: true}}
	if _, err := app.Apply(ctx, bad); err == nil {
		t.Fatal("expected activation failure")
	}
	profiles, _ = repo.ListProfiles(ctx)
	if len(profiles) != 1 || profiles[0].ID != "p-good" {
		t.Fatalf("last-known-good profiles not restored after failed activation: %+v", profiles)
	}
	_, status, err := repo.GetActiveSnapshot(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if status.ActiveRevision != rev1 {
		t.Fatalf("active revision = %d, want last-known-good %d", status.ActiveRevision, rev1)
	}

	// Invalid profiles never reach the service.
	svc.fail = false
	invalid := good
	invalid.Version = 3
	invalid.Profiles = []contracts.MonitoringProfile{{ID: "p-x", Name: "x", Path: "/srv/../etc", Enabled: true}}
	if _, err := app.Apply(ctx, invalid); err == nil {
		t.Fatal("expected validation error for traversal path")
	}
	if len(svc.applied) != 1 {
		t.Fatalf("service activations = %v", svc.applied)
	}
}

func TestStorageHealth(t *testing.T) {
	_, _, dbPath := openLocalDB(t)
	if h := StorageHealthFor(dbPath, 1, 0); h.State != contracts.HealthHealthy || h.DBBytes <= 0 {
		t.Fatalf("healthy storage = %+v", h)
	}
	if h := StorageHealthFor(dbPath, 1, 1); h.State != contracts.HealthDegraded {
		t.Fatalf("quota exceeded = %+v", h)
	}
	if h := StorageHealthFor(dbPath, 1<<62, 0); h.State != contracts.HealthDegraded {
		t.Fatalf("low disk = %+v", h)
	}
}

func TestReconnectDelayJitterBounds(t *testing.T) {
	a := &Agent{cfg: Config{ReconnectInterval: 5 * time.Second, ReconnectJitter: 0.2}}
	for i := 0; i < 1000; i++ {
		d := a.reconnectDelay()
		if d < 4*time.Second || d > 6*time.Second {
			t.Fatalf("delay %s outside 5s±20%%", d)
		}
	}
}

func TestRetentionHoldFollowsCursorAndBatchesCarryMetadata(t *testing.T) {
	ctx := context.Background()
	store, st, _ := openLocalDB(t)
	var evs []contracts.Event
	for i := 0; i < 5; i++ {
		ev := testEvent(fmt.Sprintf("/srv/data/h%d", i))
		ev.AttemptTimestamp = time.Now().UTC().Add(-90 * 24 * time.Hour)
		if i == 3 {
			ev.BeforeMetadata = &contracts.FileMetadata{Size: 7, Permissions: "0640"}
		}
		evs = append(evs, ev)
	}
	if err := store.InsertEventBatch(ctx, evs); err != nil {
		t.Fatal(err)
	}
	a := &Agent{cfg: Config{BatchSize: 10}, state: st, store: store, log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	if err := a.syncRetentionHold(ctx); err != nil {
		t.Fatal(err)
	}
	cutoff := time.Now().UTC().Add(-30 * 24 * time.Hour)
	// Nothing acknowledged yet: retention may delete nothing, however old.
	if n, err := store.PruneOlderThan(ctx, cutoff); err != nil || n != 0 {
		t.Fatalf("prune before ack deleted %d (%v)", n, err)
	}
	b, err := a.nextBatch(ctx)
	if err != nil || len(b.Events) != 5 {
		t.Fatalf("batch: %v", err)
	}
	if md := b.Events[3].Event.BeforeMetadata; md == nil || md.Size != 7 || md.Permissions != "0640" {
		t.Fatalf("synced event lost its file metadata: %+v", md)
	}
	// After the server acknowledges through seq 2, only events 1..2 may be pruned.
	if err := st.AdvanceCursor(ctx, 2); err != nil {
		t.Fatal(err)
	}
	if err := a.syncRetentionHold(ctx); err != nil {
		t.Fatal(err)
	}
	if n, _ := store.PruneOlderThan(ctx, cutoff); n != 2 {
		t.Fatalf("prune after ack through 2 deleted %d, want 2", n)
	}
	if held, holder, _ := store.RetentionHeldBack(ctx, cutoff); held != 3 || holder != RetentionHolder {
		t.Fatalf("held back %d by %q, want 3 by %q", held, holder, RetentionHolder)
	}
	if b, err := a.nextBatch(ctx); err != nil || b.FirstSeq != 3 || len(b.Events) != 3 {
		t.Fatalf("next batch after prune: %+v %v", b, err)
	}
}
