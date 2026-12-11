package server

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"sync/atomic"
	"time"

	"github.com/fswatch-agent/contracts"
	"github.com/fswatch-agent/core"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/nats-io/nats.go"
	"github.com/nats-io/nats.go/jetstream"
)

// AlertEngine is the central alert policy engine. It consumes ingested-event messages from a
// durable JetStream pull consumer, evaluates them with the shared core.PolicyEngine (no second
// rule engine), and persists alert + history + durable UI event + notification outbox rows in ONE
// PostgreSQL transaction before acknowledging the message.
type AlertEngine struct {
	db          *DB
	store       *Store
	bus         *Bus
	log         *slog.Logger
	groupWindow time.Duration
	maxDeliver  int
	ackWait     time.Duration
	notifyUI    func(orgID string, uiEventID int64)

	mu      sync.Mutex
	engines map[string]*ruleSet

	Processed  atomic.Uint64
	Alerts     atomic.Uint64
	Failures   atomic.Uint64
	DeadLetter atomic.Uint64
	LastError  atomic.Value // string
}

type ruleSet struct {
	hash     string
	pe       *core.PolicyEngine
	matcher  *core.RootMatcher
	loadedAt time.Time
	// aliases maps policy-engine alert IDs to the stored alert they were persisted as (an engine
	// alert may be aggregated into an already open alert), so dedup/rate-limit merges that the
	// engine reports later land on the right row. Guarded by AlertEngine.mu.
	aliases map[string]string
}

const maxAliases = 10000

const ruleCacheTTL = 5 * time.Second

// NewAlertEngine builds the engine.
func NewAlertEngine(db *DB, store *Store, bus *Bus, cfg BusConfig, groupWindow time.Duration, notifyUI func(string, int64), log *slog.Logger) *AlertEngine {
	cfg.defaults()
	if groupWindow <= 0 {
		groupWindow = 60 * time.Second
	}
	return &AlertEngine{db: db, store: store, bus: bus, log: log, groupWindow: groupWindow, maxDeliver: cfg.MaxDeliver, ackWait: cfg.AckWait,
		notifyUI: notifyUI, engines: map[string]*ruleSet{}}
}

// Run consumes until ctx is cancelled, re-binding the consumer after NATS outages.
func (e *AlertEngine) Run(ctx context.Context) {
	var cons jetstream.Consumer
	for ctx.Err() == nil {
		if cons == nil {
			c, err := e.bindConsumer(ctx)
			if err != nil {
				e.LastError.Store(err.Error())
				sleepCtx(ctx, 500*time.Millisecond)
				continue
			}
			cons = c
		}
		batch, err := cons.Fetch(64, jetstream.FetchMaxWait(time.Second))
		if err != nil {
			cons = nil
			sleepCtx(ctx, 500*time.Millisecond)
			continue
		}
		for msg := range batch.Messages() {
			e.handle(ctx, msg)
		}
		if berr := batch.Error(); berr != nil && !errors.Is(berr, nats.ErrTimeout) && !errors.Is(berr, context.DeadlineExceeded) {
			cons = nil
		}
	}
}

func (e *AlertEngine) bindConsumer(ctx context.Context) (jetstream.Consumer, error) {
	if !e.bus.Connected() {
		return nil, errNATSDown
	}
	if err := e.bus.EnsureStreams(ctx); err != nil {
		return nil, err
	}
	return e.bus.JetStream().CreateOrUpdateConsumer(ctx, StreamEvents, jetstream.ConsumerConfig{
		Durable: ConsumerAlerts, AckPolicy: jetstream.AckExplicitPolicy, AckWait: e.ackWait,
		// Unlimited server-side redelivery: the engine dead-letters after maxDeliver attempts itself,
		// and only once the dead letter is durably stored, so no message is ever silently dropped.
		MaxDeliver: -1, FilterSubject: SubjectEvents, DeliverPolicy: jetstream.DeliverAllPolicy, MaxAckPending: 1000,
	})
}

func sleepCtx(ctx context.Context, d time.Duration) {
	select {
	case <-ctx.Done():
	case <-time.After(d):
	}
}

func (e *AlertEngine) handle(ctx context.Context, msg jetstream.Msg) {
	meta, _ := msg.Metadata()
	msgID := msg.Headers().Get(jetstream.MsgIDHeader)
	if msgID == "" && meta != nil {
		msgID = fmt.Sprintf("stream-seq:%d", meta.Sequence.Stream)
	}
	var ref EventRef
	err := json.Unmarshal(msg.Data(), &ref)
	if err == nil {
		err = e.Process(ctx, msgID, ref)
	}
	if err != nil {
		e.Failures.Add(1)
		e.LastError.Store(err.Error())
		delivered := 1
		if meta != nil {
			delivered = int(meta.NumDelivered)
		}
		if delivered >= e.maxDeliver {
			// Terminate only once the dead letter is durably recorded; otherwise keep redelivering.
			if dlErr := e.deadLetter(ctx, msg, msgID, ref.OrgID, err, delivered); dlErr == nil {
				_ = msg.Term()
				return
			} else {
				e.log.Error("dead-letter write failed; message will be redelivered", "msg_id", msgID, "err", dlErr)
			}
		}
		_ = msg.NakWithDelay(min(time.Duration(delivered)*time.Second, 30*time.Second))
		return
	}
	e.Processed.Add(1)
	actx, cancel := context.WithTimeout(ctx, 5*time.Second)
	_ = msg.DoubleAck(actx)
	cancel()
}

// deadLetter records a poison message in PostgreSQL (authoritative, operator-visible) and copies it
// to the JetStream DLQ stream for tooling.
func (e *AlertEngine) deadLetter(ctx context.Context, msg jetstream.Msg, msgID, orgID string, cause error, deliveries int) error {
	if _, err := e.db.Pool.Exec(ctx, `INSERT INTO dead_letters (consumer, subject, msg_id, org_id, payload, error, deliveries) VALUES ($1,$2,$3,$4,$5,$6,$7)`,
		ConsumerAlerts, msg.Subject(), msgID, orgID, msg.Data(), cause.Error(), deliveries); err != nil {
		return err
	}
	e.DeadLetter.Add(1)
	e.log.Error("message dead-lettered", "consumer", ConsumerAlerts, "msg_id", msgID, "deliveries", deliveries, "err", cause)
	if e.bus.Connected() {
		h := nats.Header{}
		h.Set("Fswatch-Original-Subject", msg.Subject())
		h.Set("Fswatch-Error", cause.Error())
		pctx, cancel := context.WithTimeout(ctx, 5*time.Second)
		_, _ = e.bus.JetStream().PublishMsg(pctx, &nats.Msg{Subject: "fswatch.dlq." + ConsumerAlerts, Data: msg.Data(), Header: h})
		cancel()
	}
	return nil
}

// ruleSetFor builds (and caches) the policy engine for an agent: organization rules plus the
// alert rules and per-root alert settings of the agent's APPLIED policy.
func (e *AlertEngine) ruleSetFor(ctx context.Context, orgID, agentID string) (*ruleSet, error) {
	key := orgID + "|" + agentID
	e.mu.Lock()
	rs := e.engines[key]
	e.mu.Unlock()
	if rs != nil && time.Since(rs.loadedAt) < ruleCacheTTL {
		return rs, nil
	}
	rules, err := e.store.ListAlertRules(ctx, orgID)
	if err != nil {
		return nil, err
	}
	var profiles []contracts.MonitoringProfile
	if st, err := e.store.PolicyState(ctx, orgID, agentID); err == nil && !st.Applied.IsZero() {
		if p, err := e.store.GetPolicy(ctx, orgID, st.Applied); err == nil {
			rules = append(rules, p.AlertRules...)
			profiles = p.Profiles
		}
	}
	raw, _ := json.Marshal(struct {
		R []contracts.AlertRuleConfig
		P []contracts.MonitoringProfile
	}{rules, profiles})
	sum := sha256.Sum256(raw)
	hash := hex.EncodeToString(sum[:])
	if rs != nil && rs.hash == hash {
		rs.loadedAt = time.Now()
		return rs, nil // keep frequency-threshold state when rules are unchanged
	}
	var roots []contracts.ProtectedRootConfig
	for _, p := range profiles {
		if p.Enabled {
			roots = append(roots, p.ToProtectedRootConfig())
		}
	}
	nrs := &ruleSet{
		hash:     hash,
		pe:       core.NewPolicyEngine(contracts.AlertingConfig{Enabled: true, Rules: rules, GroupWindow: contracts.Duration{Duration: time.Second}}, roots...),
		matcher:  core.NewRootMatcher(roots),
		loadedAt: time.Now(),
		aliases:  map[string]string{},
	}
	e.mu.Lock()
	e.engines[key] = nrs
	e.mu.Unlock()
	return nrs, nil
}

// openAlertStatuses are the lifecycle states (contracts.AlertStatus) new evidence aggregates into.
var openAlertStatuses = []string{string(contracts.AlertStatusNew), string(contracts.AlertStatusAcknowledged),
	string(contracts.AlertStatusInvestigating), string(contracts.AlertStatusReopened), string(contracts.AlertStatusSuppressed)}

func dedupKey(agentID string, a contracts.Alert) string {
	sum := sha256.Sum256([]byte(a.RuleName + "|" + agentID + "|" + string(a.Operation) + "|" + string(a.Outcome) + "|" + a.Actor + "|" + a.Path))
	return hex.EncodeToString(sum[:16])
}

// Process evaluates one ingested event idempotently (keyed by msgID).
func (e *AlertEngine) Process(ctx context.Context, msgID string, ref EventRef) error {
	if ref.OrgID == "" || ref.EventID == "" {
		return errors.New("malformed event reference")
	}
	var done bool
	if err := e.db.Pool.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM processed_messages WHERE consumer=$1 AND msg_id=$2)`, ConsumerAlerts, msgID).Scan(&done); err != nil {
		return err
	}
	if done {
		return nil // redelivery of an already committed message
	}
	ev, agentID, err := e.store.GetEvent(ctx, ref.OrgID, ref.EventID)
	if err != nil {
		return fmt.Errorf("load event %s: %w", ref.EventID, err)
	}
	rs, err := e.ruleSetFor(ctx, ref.OrgID, agentID)
	if err != nil {
		return err
	}
	matched, _ := rs.matcher.Match(ev.CurrentPath)
	now := time.Now().UTC()
	e.mu.Lock() // the policy engine's grouping buffer is flushed per message; serialize evaluate+flush
	rs.pe.Evaluate(ev, matched, now)
	alerts := rs.pe.FlushDue(now, true)
	merges := rs.pe.TakeMerges()
	targets := make(map[string]string, len(merges))
	for _, m := range merges {
		if id, ok := rs.aliases[m.AlertID]; ok {
			targets[m.AlertID] = id
		} else {
			targets[m.AlertID] = m.AlertID
		}
	}
	e.mu.Unlock()

	var maxUI int64
	stored := map[string]string{}
	err = e.db.WithOrgTx(ctx, ref.OrgID, func(tx pgx.Tx) error {
		maxUI = 0
		clear(stored)
		tag, err := tx.Exec(ctx, `INSERT INTO processed_messages (consumer, msg_id, org_id) VALUES ($1,$2,$3) ON CONFLICT DO NOTHING`, ConsumerAlerts, msgID, ref.OrgID)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			alerts, merges = nil, nil
			return nil
		}
		for _, a := range alerts {
			storedID, uiID, err := e.persistAlert(ctx, tx, ref.OrgID, agentID, a)
			if err != nil {
				return err
			}
			stored[a.AlertID] = storedID
			maxUI = max(maxUI, uiID)
		}
		for _, m := range merges {
			uiID, err := e.persistMerge(ctx, tx, ref.OrgID, targets[m.AlertID], m)
			if err != nil {
				return err
			}
			maxUI = max(maxUI, uiID)
		}
		return nil
	})
	if err != nil {
		// The engine's in-memory grouping/dedup state already includes this event but nothing was
		// persisted: drop the cached engine so the redelivery is evaluated from a clean state
		// instead of being merged into an alert that was never stored.
		e.mu.Lock()
		delete(e.engines, ref.OrgID+"|"+agentID)
		e.mu.Unlock()
		return err
	}
	if len(stored) > 0 {
		e.mu.Lock()
		if len(rs.aliases)+len(stored) > maxAliases {
			rs.aliases = map[string]string{}
		}
		for k, v := range stored {
			rs.aliases[k] = v
		}
		e.mu.Unlock()
	}
	if maxUI > 0 {
		e.Alerts.Add(uint64(len(alerts)))
		if e.notifyUI != nil {
			e.notifyUI(ref.OrgID, maxUI)
		}
	}
	return nil
}

// persistMerge appends evidence the policy engine deduplicated or rate-limited into an alert it
// had already emitted. Every underlying event remains stored in the events table regardless.
func (e *AlertEngine) persistMerge(ctx context.Context, tx pgx.Tx, orgID, alertID string, m core.AlertMerge) (int64, error) {
	if alertID == "" || m.Count <= 0 {
		return 0, nil
	}
	row := tx.QueryRow(ctx, `UPDATE alerts SET
		event_ids = CASE WHEN cardinality(event_ids) < 1000 THEN event_ids || $2::text[] ELSE event_ids END,
		grouped_count = grouped_count + $3, last_event_at = now(), updated_at = now()
		WHERE alert_id=$1 RETURNING `+alertColumns, alertID, m.EventIDs, m.Count)
	ca, err := scanAlert(row)
	if errors.Is(err, pgx.ErrNoRows) {
		e.log.Warn("policy engine merged evidence into an unknown alert", "org_id", orgID, "alert_id", alertID, "events", m.Count)
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	return insertUIEvent(ctx, tx, orgID, "alert.updated", ca.AlertID, ca)
}

// persistAlert stores an engine alert, aggregating it into a matching open alert when one exists.
// It returns the stored alert ID and the durable UI event ID.
func (e *AlertEngine) persistAlert(ctx context.Context, tx pgx.Tx, orgID, agentID string, a contracts.Alert) (string, int64, error) {
	key := dedupKey(agentID, a)
	var existing string
	err := tx.QueryRow(ctx, `SELECT alert_id FROM alerts WHERE dedup_key=$1 AND status = ANY($2) AND last_event_at > now() - make_interval(secs => $3)
		ORDER BY id DESC LIMIT 1 FOR UPDATE`, key, openAlertStatuses, e.groupWindow.Seconds()).Scan(&existing)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return "", 0, err
	}
	if existing != "" {
		// Aggregate into the open alert; every underlying event stays in the events table.
		row := tx.QueryRow(ctx, `UPDATE alerts SET
			event_ids = CASE WHEN cardinality(event_ids) < 1000 THEN event_ids || $2::text[] ELSE event_ids END,
			grouped_count = grouped_count + $3, last_event_at = now(), updated_at = now()
			WHERE alert_id=$1 RETURNING `+alertColumns, existing, a.EventIDs, a.GroupedCount)
		ca, err := scanAlert(row)
		if err != nil {
			return "", 0, err
		}
		uiID, err := insertUIEvent(ctx, tx, orgID, "alert.updated", ca.AlertID, ca)
		return ca.AlertID, uiID, err
	}
	if a.AlertID == "" {
		a.AlertID = uuid.NewString()
	}
	row := tx.QueryRow(ctx, `INSERT INTO alerts (org_id, alert_id, dedup_key, rule_name, severity, status, agent_id, correlation_id, event_ids,
		grouped_count, summary, path, operation, outcome, actor, remote_ip, created_at, updated_at, last_event_at)
		VALUES ($1,$2,$3,$4,$5,'NEW',$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,now(),now(),now()) RETURNING `+alertColumns,
		orgID, a.AlertID, key, a.RuleName, string(a.Severity), agentID, a.CorrelationID, a.EventIDs, a.GroupedCount, a.Summary,
		a.Path, string(a.Operation), string(a.Outcome), a.Actor, a.RemoteIP)
	ca, err := scanAlert(row)
	if err != nil {
		return "", 0, err
	}
	if _, err := tx.Exec(ctx, `INSERT INTO alert_history (org_id, alert_id, from_status, to_status, changed_by, reason) VALUES ($1,$2,'','NEW','alert-engine',$3)`,
		orgID, ca.AlertID, "rule "+a.RuleName); err != nil {
		return "", 0, err
	}
	if _, err := tx.Exec(ctx, `INSERT INTO notification_outbox (org_id, alert_id, destination_id, channel)
		SELECT org_id, $1, destination_id, channel FROM notification_destinations WHERE enabled`, ca.AlertID); err != nil {
		return "", 0, err
	}
	uiID, err := insertUIEvent(ctx, tx, orgID, "alert.created", ca.AlertID, ca)
	return ca.AlertID, uiID, err
}
