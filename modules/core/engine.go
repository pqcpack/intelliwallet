package core

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/fswatch-agent/configuration"
	"github.com/fswatch-agent/contracts"
	"github.com/google/uuid"
)

// Engine runs the OS-agnostic event processing, correlation, storage, health, and alert pipelines.
type Engine struct {
	cfg        contracts.AgentConfig
	source     contracts.EventSource
	store      *Store
	correlator *CorrelationEngine
	dedup      *Deduplicator
	enricher   *Enricher
	health     *HealthMonitor
	metrics    *Metrics
	logger     *slog.Logger

	policyMu       sync.RWMutex
	matcher        *RootMatcher
	opFilter       map[contracts.Operation]struct{}
	policy         *PolicyEngine
	dispatcher     *AlertDispatcher
	activeProfiles map[string]contracts.MonitoringProfile
	alertsEnabled  bool
	rootVolumes    map[string]contracts.DirectoryEntry
	volumeResolver func(ctx context.Context, path string) (contracts.DirectoryEntry, bool)

	mergeMu       sync.Mutex
	pendingMerges []pendingMerge

	ingestCh chan contracts.Event
	dbCh     chan contracts.Event
	alertCh  chan contracts.Alert

	// alertChMu guards alertCh against sends after shutdown closed it (a late live reload can
	// still flush the previous policy's pending alerts; those are persisted directly instead).
	alertChMu     sync.RWMutex
	alertChClosed bool
}

// NewEngine wires all shared components without any OS-specific dependencies.
func NewEngine(cfg contracts.AgentConfig, source contracts.EventSource, logger *slog.Logger) (*Engine, error) {
	return NewEngineOptions(cfg, source, logger, false)
}

// NewEngineOptions creates an Engine, optionally allowing empty protected paths during fresh
// SQLite-backed first startup before an administrator saves profiles via the web UI.
func NewEngineOptions(cfg contracts.AgentConfig, source contracts.EventSource, logger *slog.Logger, allowEmptyRoots bool) (*Engine, error) {
	if err := cfg.ValidateOptions(allowEmptyRoots); err != nil {
		return nil, err
	}
	if source == nil {
		return nil, errors.New("event source must not be nil")
	}
	if logger == nil {
		logger = slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo}))
	}

	store, err := OpenStore(cfg.Storage)
	if err != nil {
		return nil, err
	}
	metrics := NewMetrics()
	dispatcher, err := NewAlertDispatcher(cfg.Alerts, store, metrics)
	if err != nil {
		_ = store.Close()
		return nil, err
	}

	opFilter := make(map[contracts.Operation]struct{}, len(cfg.Monitoring.Operations))
	for _, op := range cfg.Monitoring.Operations {
		opFilter[op] = struct{}{}
	}
	bootID := uuid.NewString()
	activeRoots := cfg.Monitoring.ActiveProtectedPaths()

	eng := &Engine{
		cfg:            cfg,
		source:         source,
		store:          store,
		matcher:        NewRootMatcher(activeRoots),
		opFilter:       opFilter,
		correlator:     NewCorrelationEngine(cfg.Performance.CorrelationCacheCap, cfg.Monitoring.AttemptCorrelationWindow.Duration, cfg.Monitoring.RetainUnknownOutcomes),
		dedup:          NewDeduplicator(cfg.Performance.DeduplicationCacheCap, cfg.Monitoring.DeduplicationWindow.Duration),
		enricher:       NewEnricher(cfg, bootID),
		dispatcher:     dispatcher,
		activeProfiles: make(map[string]contracts.MonitoringProfile),
		alertsEnabled:  cfg.Alerts.Enabled,
		health:         NewHealthMonitor(store, dispatcher, activeRoots, cfg.Monitoring.ReconcileOnRecovery),
		metrics:        metrics,
		logger:         logger,
		ingestCh:       make(chan contracts.Event, cfg.Performance.IngestQueueSize),
		dbCh:           make(chan contracts.Event, cfg.Performance.DBQueueSize),
		alertCh:        make(chan contracts.Alert, cfg.Performance.AlertQueueSize),
	}
	eng.policy = eng.buildPolicy(context.Background(), cfg, activeRoots)
	return eng, nil
}

// buildPolicy assembles the single common PolicyEngine from YAML rules plus administrator rules
// stored in SQLite, configured with the agent's own paths for tamper detection.
func (e *Engine) buildPolicy(ctx context.Context, cfg contracts.AgentConfig, roots []contracts.ProtectedRootConfig) *PolicyEngine {
	alertCfg := cfg.Alerts
	rules := append([]contracts.AlertRuleConfig(nil), cfg.Alerts.Rules...)
	if dbRules, err := e.store.EnabledAlertRuleConfigs(ctx); err == nil {
		rules = append(rules, dbRules...)
	} else {
		e.logger.Error("load alert rules from SQLite", "err", err)
	}
	alertCfg.Rules = rules
	pol := NewPolicyEngine(alertCfg, roots...)
	pol.SetTamperPaths(agentTamperPaths(cfg), uint32(os.Getpid()))
	pol.SeedKnownRemoteOrigins(e.store.LoadKnownRemoteOrigins(ctx, maxKnownOrigins))
	return pol
}

// agentTamperPaths lists the agent's own state directory, database files and executable.
func agentTamperPaths(cfg contracts.AgentConfig) []string {
	var out []string
	if cfg.Agent.StateDir != "" {
		if abs, err := filepath.Abs(cfg.Agent.StateDir); err == nil {
			out = append(out, abs)
		}
	}
	if p := cfg.Storage.Path; p != "" && p != ":memory:" {
		if abs, err := filepath.Abs(p); err == nil {
			out = append(out, abs, abs+"-wal", abs+"-shm")
		}
	}
	if exe, err := os.Executable(); err == nil {
		out = append(out, exe)
	}
	return out
}

// SetVolumeResolver installs a resolver (typically backed by the platform DirectoryBrowser) used to
// record the filesystem type and mount point of each protected root on stored events.
func (e *Engine) SetVolumeResolver(fn func(ctx context.Context, path string) (contracts.DirectoryEntry, bool)) {
	e.policyMu.Lock()
	e.volumeResolver = fn
	e.policyMu.Unlock()
	e.refreshRootVolumes(context.Background())
}

func (e *Engine) refreshRootVolumes(ctx context.Context) {
	e.policyMu.RLock()
	fn := e.volumeResolver
	roots := e.cfg.Monitoring.ActiveProtectedPaths()
	e.policyMu.RUnlock()
	if fn == nil {
		return
	}
	vols := make(map[string]contracts.DirectoryEntry, len(roots))
	for _, r := range roots {
		if ent, ok := fn(ctx, r.Path); ok {
			vols[r.Path] = ent
		}
	}
	e.policyMu.Lock()
	e.rootVolumes = vols
	e.policyMu.Unlock()
}

// ReloadAlertRules rebuilds the PolicyEngine from current SQLite alert rules without restarting
// collection. Pending grouped alerts from the previous policy are flushed first, never dropped.
func (e *Engine) ReloadAlertRules(ctx context.Context) (int, error) {
	if _, err := e.store.EnabledAlertRuleConfigs(ctx); err != nil {
		return 0, fmt.Errorf("load alert rules: %w", err)
	}
	cfg := e.snapshotConfig()
	pol := e.buildPolicy(ctx, cfg, cfg.Monitoring.ActiveProtectedPaths())
	e.swapPolicy(pol)
	n := len(pol.Rules())
	e.recordLifecycle(ctx, "RULES_RELOAD", fmt.Sprintf("%d active alert rules", n))
	return n, nil
}

// swapPolicy installs a new PolicyEngine after flushing the previous one's pending alerts.
func (e *Engine) swapPolicy(next *PolicyEngine) {
	e.policyMu.Lock()
	prev := e.policy
	e.policy = next
	e.policyMu.Unlock()
	if prev != nil {
		for _, a := range prev.FlushDue(time.Now().UTC(), true) {
			e.enqueueAlert(a)
		}
		e.queueMerges(prev.TakeMerges())
	}
}

func (e *Engine) recordLifecycle(ctx context.Context, action, detail string) {
	host, _ := hostnameCached()
	_ = e.store.RecordAgentLifecycle(ctx, contracts.AgentLifecycleRecord{
		Action: action, HostID: host, OS: runtimeGOOS, Backend: e.source.Name(), Detail: detail,
	})
}

// pendingMerge is evidence for an already-emitted alert waiting to be written. The alert itself
// may still be queued for persistence, so application is retried for a bounded number of ticks.
type pendingMerge struct {
	AlertMerge
	tries int
}

// maxMergeTries bounds retries (at the 250ms maintenance tick, about 10 seconds) for evidence whose
// target alert has not been persisted yet.
const (
	maxMergeTries    = 40
	maxPendingMerges = 20000
)

func (e *Engine) queueMerges(ms []AlertMerge) {
	if len(ms) == 0 {
		return
	}
	e.mergeMu.Lock()
	defer e.mergeMu.Unlock()
	for _, m := range ms {
		if len(e.pendingMerges) >= maxPendingMerges {
			e.metrics.AlertDropped.Add(1)
			continue
		}
		e.pendingMerges = append(e.pendingMerges, pendingMerge{AlertMerge: m})
	}
}

// applyPendingMerges writes queued dedup/rate-limit evidence onto persisted alerts.
func (e *Engine) applyPendingMerges(ctx context.Context, final bool) {
	e.mergeMu.Lock()
	work := e.pendingMerges
	e.pendingMerges = nil
	e.mergeMu.Unlock()
	if len(work) == 0 {
		return
	}
	var retry []pendingMerge
	for _, m := range work {
		ok, err := e.store.MergeAlertEvents(ctx, m.AlertID, m.EventIDs, m.Count)
		switch {
		case err == nil && ok:
			e.metrics.AlertsMerged.Add(1)
		case final || m.tries+1 >= maxMergeTries:
			e.logger.Warn("alert evidence could not be attached", "alert_id", m.AlertID, "events", m.Count, "err", err)
			e.metrics.AlertDropped.Add(1)
		default:
			m.tries++
			retry = append(retry, m)
		}
	}
	if len(retry) > 0 {
		e.mergeMu.Lock()
		e.pendingMerges = append(retry, e.pendingMerges...)
		e.mergeMu.Unlock()
	}
}

// ReloadSnapshot atomically applies a validated configuration snapshot to the live engine and collector.
// If collector reloading fails, the previous active policy remains intact.
func (e *Engine) ReloadSnapshot(ctx context.Context, snap configuration.ConfigSnapshot, dbPath, stateDir string) error {
	newCfg := configuration.BuildAgentConfig(dbPath, stateDir, snap)
	if err := newCfg.ValidateOptions(true); err != nil {
		return fmt.Errorf("service rejected configuration: %w", err)
	}
	activeRoots := newCfg.Monitoring.ActiveProtectedPaths()

	if reloader, ok := e.source.(contracts.LiveReloader); ok {
		if err := reloader.ReloadRoots(ctx, activeRoots); err != nil {
			return fmt.Errorf("collector live reload failed: %w", err)
		}
	}

	newDispatcher, err := NewAlertDispatcher(newCfg.Alerts, e.store, e.metrics)
	if err != nil {
		return fmt.Errorf("reconfigure alert dispatcher: %w", err)
	}
	profMap := make(map[string]contracts.MonitoringProfile, len(snap.Profiles))
	for _, p := range snap.Profiles {
		if p.Enabled {
			profMap[p.ID] = p
		}
	}

	newPolicy := e.buildPolicy(ctx, newCfg, activeRoots)

	e.policyMu.Lock()
	e.cfg = newCfg
	e.matcher = NewRootMatcher(activeRoots)
	e.dispatcher = newDispatcher
	e.activeProfiles = profMap
	e.alertsEnabled = newCfg.Alerts.Enabled
	e.policyMu.Unlock()
	e.swapPolicy(newPolicy)
	e.refreshRootVolumes(ctx)
	e.recordLifecycle(ctx, "POLICY_RELOAD", fmt.Sprintf("%d active protected roots", len(activeRoots)))

	if e.health != nil {
		e.health.mu.Lock()
		e.health.roots = activeRoots
		e.health.dispatcher = newDispatcher
		e.health.mu.Unlock()
	}
	return nil
}

// SubmitEvent provides a non-blocking bounded handoff for tests or external feeders,
// explicitly accounting for queue overflow rather than blocking native callbacks.
func (e *Engine) SubmitEvent(ev contracts.Event) bool {
	select {
	case e.ingestCh <- ev:
		return true
	default:
		e.metrics.IngestDropped.Add(1)
		return false
	}
}

func (e *Engine) snapshotConfig() contracts.AgentConfig {
	e.policyMu.RLock()
	defer e.policyMu.RUnlock()
	return e.cfg
}

// Run starts the collector, worker pools, SQLite writer, alert dispatchers, and health monitor,
// and performs graceful draining when ctx is cancelled.
func (e *Engine) Run(ctx context.Context) error {
	cfg := e.snapshotConfig()
	var obsSrv *http.Server
	if addr := strings.TrimSpace(cfg.Observability.PprofAddr); addr != "" {
		mux := NewObservabilityMux(e.metrics, true)
		obsSrv = &http.Server{Addr: addr, Handler: mux, ReadHeaderTimeout: 5 * time.Second}
		go func() {
			if err := obsSrv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
				e.logger.Error("observability server stopped", "err", err)
			}
		}()
	} else if addr := strings.TrimSpace(cfg.Observability.MetricsAddr); addr != "" {
		mux := NewObservabilityMux(e.metrics, false)
		obsSrv = &http.Server{Addr: addr, Handler: mux, ReadHeaderTimeout: 5 * time.Second}
		go func() {
			if err := obsSrv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
				e.logger.Error("metrics server stopped", "err", err)
			}
		}()
	}

	if err := e.source.Start(ctx, cfg.Monitoring.ActiveProtectedPaths(), e.ingestCh); err != nil {
		if obsSrv != nil {
			_ = obsSrv.Shutdown(context.Background())
		}
		_ = e.store.Close()
		return fmt.Errorf("start collector %s: %w", e.source.Name(), err)
	}

	e.recordLifecycle(ctx, "SERVICE_START", fmt.Sprintf("collector %s started with %d active protected roots", e.source.Name(), len(cfg.Monitoring.ActiveProtectedPaths())))

	var workersWG sync.WaitGroup
	var dbWG sync.WaitGroup
	var alertWG sync.WaitGroup

	// DB batch writer
	dbWG.Add(1)
	go func() {
		defer dbWG.Done()
		e.runDBWriter()
	}()

	// Alert dispatcher pool
	for i := 0; i < cfg.Performance.AlertWorkers; i++ {
		alertWG.Add(1)
		go func() {
			defer alertWG.Done()
			e.runAlertWorker(ctx)
		}()
	}

	// Event processing worker pool sharded by CorrelationID so ATTEMPT always precedes RESULT
	// for the same correlation ID while keeping multi-worker throughput across independent operations.
	nWorkers := cfg.Performance.EventWorkers
	if nWorkers <= 0 {
		nWorkers = 1
	}
	shardCap := cfg.Performance.IngestQueueSize / nWorkers
	if shardCap < 16 {
		shardCap = 16
	}
	shardChs := make([]chan contracts.Event, nWorkers)
	for i := 0; i < nWorkers; i++ {
		shardChs[i] = make(chan contracts.Event, shardCap)
		workersWG.Add(1)
		ch := shardChs[i]
		go func() {
			defer workersWG.Done()
			for ev := range ch {
				e.processOne(ctx, ev)
			}
		}()
	}

	var routerWG sync.WaitGroup
	routerWG.Add(1)
	go func() {
		defer routerWG.Done()
		for ev := range e.ingestCh {
			idx := correlationShard(ev.CorrelationID, nWorkers)
			shardChs[idx] <- ev
		}
		for _, ch := range shardChs {
			close(ch)
		}
	}()

	// Periodic maintenance: correlation expiry, alert grouping flush, health & gap evaluation, retention
	maintStop := make(chan struct{})
	var maintWG sync.WaitGroup
	maintWG.Add(1)
	go func() {
		defer maintWG.Done()
		e.runMaintenance(ctx, maintStop)
	}()

	<-ctx.Done()

	stopCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = e.source.Stop(stopCtx)
	close(maintStop)
	maintWG.Wait()

	close(e.ingestCh)
	routerWG.Wait()
	workersWG.Wait()

	// Drain any remaining expired attempts or grouped alerts cleanly before closing DB/alert channels.
	e.finalizeExpired(time.Now().UTC().Add(24*time.Hour), time.Now().UTC())
	e.policyMu.RLock()
	pol := e.policy
	e.policyMu.RUnlock()
	for _, a := range pol.FlushDue(time.Now().UTC(), true) {
		e.enqueueAlert(a)
	}
	e.queueMerges(pol.TakeMerges())

	close(e.dbCh)
	dbWG.Wait()

	e.alertChMu.Lock()
	e.alertChClosed = true
	close(e.alertCh)
	e.alertChMu.Unlock()
	alertWG.Wait()

	finalCtx, finalCancel := context.WithTimeout(context.Background(), 5*time.Second)
	e.applyPendingMerges(finalCtx, true)
	e.recordLifecycle(finalCtx, "SERVICE_STOP", "graceful shutdown")
	finalCancel()

	if obsSrv != nil {
		_ = obsSrv.Shutdown(stopCtx)
	}
	return e.store.Close()
}

// Store returns the active Store instance (useful for integration verification).
func (e *Engine) Store() *Store {
	return e.store
}

// Metrics returns engine performance and event-loss counters.
func (e *Engine) Metrics() *Metrics {
	return e.metrics
}

// Health returns current health status, never claiming HEALTHY while drops or active gaps exist.
func (e *Engine) Health() contracts.HealthStatus {
	cur := e.health.Current()
	srcH := e.source.Health()
	inDrop := e.metrics.IngestDropped.Load()
	dbDrop := e.metrics.DBDropped.Load()
	if !srcH.Connected || srcH.ActiveGap || e.health.HasUnreportedLoss(srcH, inDrop, dbDrop) {
		if cur.State == contracts.HealthHealthy || cur.State == contracts.HealthStopped || cur.State == "" {
			cur.State = contracts.HealthGapDetected
		}
		if !srcH.Connected {
			cur.State = contracts.HealthDisconnected
		}
		cur.ActiveGap = true
		cur.DroppedEvents = srcH.DroppedEvents + inDrop + dbDrop
		cur.NativeLostEvents = srcH.NativeLostEvents
	}
	return cur
}

func correlationShard(corrID string, n int) int {
	if n <= 1 {
		return 0
	}
	var h uint32 = 2166136261
	for i := 0; i < len(corrID); i++ {
		h ^= uint32(corrID[i])
		h *= 16777619
	}
	return int(h % uint32(n))
}

func (e *Engine) processOne(_ context.Context, ev contracts.Event) {
	now := time.Now().UTC()
	e.metrics.EventsReceived.Add(1)

	if err := ValidateEvent(ev); err != nil {
		e.metrics.EventsFilteredOut.Add(1)
		return
	}

	e.policyMu.RLock()
	matcher := e.matcher
	opFilter := e.opFilter
	pol := e.policy
	profiles := e.activeProfiles
	alertsOn := e.alertsEnabled
	e.policyMu.RUnlock()

	if len(opFilter) > 0 {
		if _, ok := opFilter[ev.Operation]; !ok {
			e.metrics.EventsFilteredOut.Add(1)
			return
		}
	}

	// Ensure path belongs to an enabled protected root and passes its per-path monitor mask.
	matchedRoot, ok := matchProtectedRootWith(matcher, ev)
	if !ok || !matchedRoot.Monitor.AllowsOperation(ev.Operation) {
		e.metrics.EventsFilteredOut.Add(1)
		return
	}

	// Enforce granular MonitoringProfile OperationPolicy & AccessAttemptPolicy when active.
	var effectiveRoot = matchedRoot
	if prof, hasProf := profiles[matchedRoot.ID]; hasProf {
		if !prof.OperationPolicies.IsOperationEnabled(ev.Operation) {
			e.metrics.EventsFilteredOut.Add(1)
			return
		}
		attPol := prof.OperationPolicies.AttemptPolicyFor(ev.Operation, prof.AlertPolicies)
		if ev.EventPhase == contracts.PhaseAttempt && !attPol.CaptureAttempt {
			e.metrics.EventsFilteredOut.Add(1)
			return
		}
		if ev.EventPhase == contracts.PhaseResult && !attPol.CaptureResult {
			e.metrics.EventsFilteredOut.Add(1)
			return
		}
		var outList []contracts.Outcome
		if attPol.AlertAllowed {
			outList = append(outList, contracts.OutcomeAllowed, contracts.OutcomeCompleted)
		}
		if attPol.AlertDenied {
			outList = append(outList, contracts.OutcomeDenied)
		}
		if attPol.AlertFailed {
			outList = append(outList, contracts.OutcomeFailed)
		}
		if attPol.AlertUnknown {
			outList = append(outList, contracts.OutcomeUnknown)
		}
		if effectiveRoot.Alert != nil {
			copyAl := *effectiveRoot.Alert
			copyAl.Outcomes = outList
			effectiveRoot.Alert = &copyAl
		}
	}

	// Never skip attempts even if Deduplicator saw an earlier identical notification.
	if e.dedup.SeenRecently(ev, now) {
		e.metrics.EventsDeduped.Add(1)
		return
	}

	enriched := e.enricher.Enrich(ev, now)
	e.annotate(&enriched, matchedRoot)
	correlated := e.correlator.Process(enriched, now)
	correlated.Severity = AssignSeverity(correlated, matchedRoot)

	switch correlated.EventPhase {
	case contracts.PhaseAttempt:
		e.metrics.AttemptsObserved.Add(1)
	case contracts.PhaseResult:
		e.metrics.ResultsCorrelated.Add(1)
	}
	if correlated.Outcome.IsFailure() {
		e.metrics.OutcomesDenied.Add(1)
	} else if correlated.Outcome == contracts.OutcomeUnknown {
		e.metrics.OutcomesUnknown.Add(1)
	}

	e.enqueueDB(correlated)

	if alertsOn && pol != nil {
		pol.Evaluate(correlated, effectiveRoot, now)
		for _, a := range pol.FlushDue(now, false) {
			e.enqueueAlert(a)
		}
	}
}

// annotate records which protected root matched the event, the root's filesystem type and mount
// point (when the platform resolver reported them), the host OS/kernel version and a severity.
// Fields the platform could not determine stay empty and are displayed as unavailable.
func (e *Engine) annotate(ev *contracts.Event, root contracts.ProtectedRootConfig) {
	ev.ProtectedRoot = root.Path
	e.policyMu.RLock()
	vol, ok := e.rootVolumes[root.Path]
	e.policyMu.RUnlock()
	if ok {
		ev.FileSystemType = vol.FileSystemType
		ev.MountPoint = vol.Volume
	}
	hv := HostVersion()
	ev.OSVersion = hv.OSVersion
	ev.KernelVersion = hv.KernelVersion
	ev.Severity = AssignSeverity(*ev, root)
}

// finalizeExpired persists attempts whose RESULT never arrived within the correlation window as
// UNKNOWN outcomes and evaluates alert policy for them (an unobserved result is never a success).
func (e *Engine) finalizeExpired(cutoff, now time.Time) {
	expired := e.correlator.DrainExpired(cutoff)
	if len(expired) == 0 {
		return
	}
	e.policyMu.RLock()
	matcher := e.matcher
	pol := e.policy
	alertsOn := e.alertsEnabled
	e.policyMu.RUnlock()
	for _, exp := range expired {
		e.metrics.OutcomesUnknown.Add(1)
		root, ok := matchProtectedRootWith(matcher, exp)
		if exp.ProtectedRoot == "" && ok {
			exp.ProtectedRoot = root.Path
		}
		exp.Severity = AssignSeverity(exp, root)
		e.enqueueDB(exp)
		if alertsOn && pol != nil && ok {
			pol.Evaluate(exp, root, now)
		}
	}
}

func matchProtectedRootWith(matcher *RootMatcher, ev contracts.Event) (contracts.ProtectedRootConfig, bool) {
	if r, ok := matcher.Match(ev.CurrentPath); ok {
		return r, true
	}
	if ev.OldPath != "" {
		if r, ok := matcher.Match(ev.OldPath); ok {
			return r, true
		}
	}
	if ev.NewPath != "" {
		if r, ok := matcher.Match(ev.NewPath); ok {
			return r, true
		}
	}
	return contracts.ProtectedRootConfig{}, false
}

func (e *Engine) enqueueDB(ev contracts.Event) {
	select {
	case e.dbCh <- ev:
	default:
		e.metrics.DBDropped.Add(1)
	}
}

func (e *Engine) enqueueAlert(a contracts.Alert) {
	e.metrics.AlertsGenerated.Add(1)
	e.alertChMu.RLock()
	queued := false
	if !e.alertChClosed {
		select {
		case e.alertCh <- a:
			queued = true
		default:
		}
	}
	e.alertChMu.RUnlock()
	if !queued {
		// The notification queue is full (or shut down). The alert is still persisted
		// synchronously so it stays visible in the Security Center; only its external
		// notifications are skipped.
		e.metrics.AlertDropped.Add(1)
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		suppressed, err := PersistAlert(ctx, e.store, e.metrics, a)
		if err != nil {
			e.logger.Error("alert queue full and direct persist failed", "alert_id", a.AlertID, "err", err)
			return
		}
		if suppressed {
			return
		}
		_ = e.store.UpsertDelivery(ctx, contracts.DeliveryRecord{
			DeliveryID: a.AlertID + ":queue_full",
			AlertID:    a.AlertID,
			Channel:    "notifications",
			Status:     "SKIPPED_QUEUE_FULL",
			LastError:  "alert notification queue was full; alert recorded in-app only",
			UpdatedAt:  time.Now().UTC(),
		})
	}
}

func (e *Engine) runDBWriter() {
	cfg := e.snapshotConfig()
	batchSize := cfg.Storage.BatchSize
	if batchSize <= 0 {
		batchSize = 64
	}
	flushInterval := cfg.Storage.FlushInterval.Duration
	if flushInterval <= 0 {
		flushInterval = 200 * time.Millisecond
	}

	batch := make([]contracts.Event, 0, batchSize)
	ticker := time.NewTicker(flushInterval)
	defer ticker.Stop()

	persist := func(evs []contracts.Event) error {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		return e.store.InsertEventBatch(ctx, evs)
	}
	flush := func() {
		if len(batch) == 0 {
			return
		}
		start := time.Now()
		err := persist(batch)
		e.metrics.DBWriteLatencyNs.Store(uint64(time.Since(start).Nanoseconds()))
		if err == nil {
			e.metrics.EventsPersisted.Add(uint64(len(batch)))
		} else {
			// Retry event by event so one unwritable event cannot discard the whole batch. Whatever
			// still fails is counted as lost: the health monitor turns it into a monitoring gap with
			// an event-loss record and a coverage alert instead of the loss passing silently.
			var ok, lost uint64
			for i := range batch {
				if persist(batch[i:i+1]) == nil {
					ok++
				} else {
					lost++
				}
			}
			e.metrics.EventsPersisted.Add(ok)
			e.metrics.DBWriteFailed.Add(lost)
			e.logger.Error("sqlite batch write failed", "count", len(batch), "persisted_on_retry", ok, "lost", lost, "err", err)
		}
		batch = batch[:0]
	}

	for {
		select {
		case ev, ok := <-e.dbCh:
			if !ok {
				flush()
				return
			}
			batch = append(batch, ev)
			if len(batch) >= batchSize {
				flush()
			}
		case <-ticker.C:
			flush()
		}
	}
}

func (e *Engine) runAlertWorker(ctx context.Context) {
	for a := range e.alertCh {
		start := time.Now()
		dCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
		if ctx.Err() != nil {
			dCtx, cancel = context.WithTimeout(context.Background(), 5*time.Second)
		}
		e.policyMu.RLock()
		disp := e.dispatcher
		e.policyMu.RUnlock()
		disp.Dispatch(dCtx, a)
		cancel()
		e.metrics.AlertLatencyNs.Store(uint64(time.Since(start).Nanoseconds()))
	}
}

func (e *Engine) runMaintenance(ctx context.Context, stop <-chan struct{}) {
	cfg := e.snapshotConfig()
	hbEvery := cfg.Monitoring.HealthHeartbeatInterval.Duration
	if hbEvery <= 0 {
		hbEvery = 5 * time.Second
	}
	maintEvery := cfg.Storage.MaintenanceInterval.Duration
	if maintEvery <= 0 {
		maintEvery = time.Hour
	}

	corrTick := time.NewTicker(250 * time.Millisecond)
	hbTick := time.NewTicker(hbEvery)
	retTick := time.NewTicker(maintEvery)
	defer corrTick.Stop()
	defer hbTick.Stop()
	defer retTick.Stop()

	for {
		select {
		case <-stop:
			return
		case now := <-corrTick.C:
			e.finalizeExpired(now.UTC(), now.UTC())
			e.policyMu.RLock()
			alertsOn := e.alertsEnabled
			pol := e.policy
			e.policyMu.RUnlock()
			if alertsOn && pol != nil {
				for _, a := range pol.FlushDue(now.UTC(), false) {
					e.enqueueAlert(a)
				}
				e.queueMerges(pol.TakeMerges())
			}
			e.applyPendingMerges(ctx, false)
		case <-hbTick.C:
			e.health.Evaluate(ctx, e.source, e.metrics, e.ingestCh)
		case <-retTick.C:
			if days := e.snapshotConfig().Storage.RetentionDays; days > 0 {
				cutoff := time.Now().UTC().Add(-time.Duration(days) * 24 * time.Hour)
				_, _ = e.store.PruneOlderThan(ctx, cutoff)
				if held, holder, err := e.store.RetentionHeldBack(ctx, cutoff); err == nil && held > 0 {
					e.logger.Warn("retention is keeping expired events that have not been delivered yet",
						"events", held, "holder", holder, "retention_days", days)
				}
			}
		}
	}
}

// Run loads configuration, builds the platform collector via factory, dispatches optional
// OS service hosting (such as Windows SCM), and runs the core monitoring engine until stopped.
func Run(ctx context.Context, cfgPath string, factory contracts.CollectorFactory) error {
	cfg, err := LoadConfig(cfgPath)
	if err != nil {
		return err
	}
	source, err := factory(cfg)
	if err != nil {
		return fmt.Errorf("create platform collector: %w", err)
	}

	level := slog.LevelInfo
	switch strings.ToLower(cfg.Observability.LogLevel) {
	case "debug":
		level = slog.LevelDebug
	case "warn", "warning":
		level = slog.LevelWarn
	case "error":
		level = slog.LevelError
	}
	var handler slog.Handler
	if strings.EqualFold(cfg.Observability.LogFormat, "text") {
		handler = slog.NewTextHandler(os.Stdout, &slog.HandlerOptions{Level: level})
	} else {
		handler = slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: level})
	}
	logger := slog.New(handler)

	runEngine := func(runCtx context.Context) error {
		eng, err := NewEngine(cfg, source, logger)
		if err != nil {
			return err
		}
		return eng.Run(runCtx)
	}

	if host, ok := source.(contracts.ServiceHost); ok {
		handled, err := host.RunService(ctx, runEngine)
		if handled {
			return err
		}
	}
	return runEngine(ctx)
}
