package core

import (
	"fmt"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/fswatch-agent/contracts"
	"github.com/google/uuid"
)

// Bounds on PolicyEngine in-memory state so alert evaluation can never grow without limit.
const (
	maxPendingGroups   = 20000
	maxFrequencyKeys   = 20000
	maxDedupKeys       = 50000
	maxKnownOrigins    = 50000
	maxEventIDsInGroup = maxAlertEvidenceIDs
)

// PolicyEngine is the single common alert policy engine. It evaluates administrator-configured
// rules (SQLite), legacy YAML rules and per-path protected_paths[].alert outcome policies against
// correlated events. Collectors only capture events; all classification happens here.
//
// Aggregation: events matching the same rule key within the rule's group window become one alert.
// Deduplication: after an alert is emitted, further matches for the same key within the dedup
// window are merged into that alert (AlertMerge) instead of raising a new one.
// Rate limiting: beyond RateLimitPerMin new alerts per rule, matches merge into the rule's most
// recent alert. In every case the underlying events remain stored in the events table.
type PolicyEngine struct {
	rules       []contracts.AlertRuleConfig
	paths       []contracts.ProtectedRootConfig
	groupWindow time.Duration
	tamperPaths []string
	selfPID     uint32

	mu         sync.Mutex
	freqHist   map[string]*freqEntry
	groups     map[string]*pendingGroup
	emitted    map[string]emittedRef
	ruleRates  map[string]*ruleRate
	merges     map[string]*AlertMerge
	origins    map[string]struct{}
	originRing []string
	overflowed uint64
}

// AlertMerge attaches further evidence events to an alert that was already emitted.
type AlertMerge struct {
	AlertID  string
	EventIDs []string
	Count    int
	Attempts int
}

type pendingGroup struct {
	alert    contracts.Alert
	flushAt  time.Time
	dedupFor time.Duration
	ruleKey  string
}

type emittedRef struct {
	alertID string
	until   time.Time
}

type ruleRate struct {
	times   []time.Time
	lastKey string
	lastID  string
}

type freqEntry struct {
	times  []time.Time
	window time.Duration
}

// NewPolicyEngine creates a policy evaluator and alert grouper.
func NewPolicyEngine(cfg contracts.AlertingConfig, protectedPaths ...contracts.ProtectedRootConfig) *PolicyEngine {
	gw := cfg.GroupWindow.Duration
	if gw <= 0 {
		gw = 5 * time.Second
	}
	return &PolicyEngine{
		rules:       cfg.Rules,
		paths:       protectedPaths,
		groupWindow: gw,
		freqHist:    make(map[string]*freqEntry),
		groups:      make(map[string]*pendingGroup),
		emitted:     make(map[string]emittedRef),
		ruleRates:   make(map[string]*ruleRate),
		merges:      make(map[string]*AlertMerge),
		origins:     make(map[string]struct{}),
	}
}

// SetTamperPaths configures the agent's own files/directories for MONITORING_TAMPER detection.
// Events produced by the agent process itself (selfPID) never count as tampering.
func (p *PolicyEngine) SetTamperPaths(paths []string, selfPID uint32) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.tamperPaths = nil
	for _, t := range paths {
		if strings.TrimSpace(t) != "" {
			p.tamperPaths = append(p.tamperPaths, t)
		}
	}
	p.selfPID = selfPID
}

// SeedKnownRemoteOrigins preloads (user, remote IP, protocol) keys observed before a restart so
// FIRST_SEEN_REMOTE_ORIGIN does not re-alert on historical sessions.
func (p *PolicyEngine) SeedKnownRemoteOrigins(keys []string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, k := range keys {
		p.rememberOriginLocked(k)
	}
}

// Rules returns a copy of the active rule set (diagnostics/tests).
func (p *PolicyEngine) Rules() []contracts.AlertRuleConfig {
	if p == nil {
		return nil
	}
	return append([]contracts.AlertRuleConfig(nil), p.rules...)
}

// Overflowed reports how many rule matches could not be aggregated because pending state was full.
func (p *PolicyEngine) Overflowed() uint64 {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.overflowed
}

// Evaluate checks an event against enabled rules and per-path alert outcome settings.
func (p *PolicyEngine) Evaluate(ev contracts.Event, matchedRoot contracts.ProtectedRootConfig, now time.Time) {
	if p == nil {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()

	outcomeCategory := "file_change"
	if ev.Outcome.IsFailure() || ev.Outcome == contracts.OutcomeUnknown {
		outcomeCategory = "access_denied"
	}

	// 1. Global rules (SQLite-configured and YAML).
	for idx, rule := range p.rules {
		if !rule.Enabled || !p.matchesRuleLocked(rule, ev, now) {
			continue
		}
		sev := rule.Severity
		if sev == "" {
			sev = AssignSeverity(ev, matchedRoot)
		}
		ruleKey := rule.RuleID
		if ruleKey == "" {
			ruleKey = "yaml:" + strconv.Itoa(idx) + ":" + rule.Name
		}
		category := outcomeCategory
		if rule.Detection != contracts.DetectGeneric {
			category = strings.ToLower(string(rule.Detection))
		} else if rule.FrequencyThreshold > 0 {
			category = "threshold"
		}
		var key string
		switch {
		case rule.FrequencyThreshold > 0:
			// Bulk/repeated behaviour: one alert per actor+process burst, not one per path.
			key = fmt.Sprintf("rule|%s|%s|%s", ruleKey, actorLabel(ev), ev.Process.Executable)
		case rule.Detection == contracts.DetectFirstSeenRemoteOrigin:
			key = fmt.Sprintf("rule|%s|%s", ruleKey, remoteOriginKey(actorLabel(ev), ev.Session.RemoteIP, string(ev.Session.Protocol)))
		default:
			key = fmt.Sprintf("rule|%s|%s|%s|%s|%s|%s", ruleKey, outcomeCategory, ev.Operation, ev.Outcome, actorLabel(ev), ev.CurrentPath)
		}
		gw := p.groupWindow
		if rule.GroupWindowSec > 0 {
			gw = time.Duration(rule.GroupWindowSec) * time.Second
		}
		p.raiseLocked(key, ruleKey, rule.RuleID, rule.Name, category, sev, ev, now, gw,
			time.Duration(rule.DedupWindowSec)*time.Second, rule.RateLimitPerMin)
	}

	// 2. Per-path protected_paths[].alert outcomes, evaluated independently so access-denied alerts
	// never depend on file-change rules or get collapsed with successful writes.
	if matchedRoot.Alert != nil && matchedRoot.Alert.Enabled && matchesOutcome(matchedRoot.Alert.Outcomes, ev.Outcome) {
		sev := matchedRoot.Alert.Severity
		if sev == "" {
			sev = AssignSeverity(ev, matchedRoot)
		}
		ruleName := "path:" + pathRuleLabel(matchedRoot) + ":" + outcomeCategory
		key := fmt.Sprintf("path|%s|%s|%s|%s|%s|%s", pathRuleLabel(matchedRoot), outcomeCategory, ev.Operation, ev.Outcome, actorLabel(ev), ev.CurrentPath)
		p.raiseLocked(key, "path:"+pathRuleLabel(matchedRoot), "", ruleName, outcomeCategory, sev, ev, now, p.groupWindow, 0, 0)
	}
}

// raiseLocked aggregates, deduplicates, rate-limits or opens a new pending alert group.
func (p *PolicyEngine) raiseLocked(key, ruleKey, ruleID, ruleName, category string, sev contracts.Severity,
	ev contracts.Event, now time.Time, groupWindow, dedupFor time.Duration, ratePerMin int) {
	if g, ok := p.groups[key]; ok {
		appendGroupEvent(g, ruleName, ev)
		return
	}
	if ref, ok := p.emitted[key]; ok && now.Before(ref.until) {
		p.mergeLocked(ref.alertID, ev.EventID)
		return
	}
	rr := p.ruleRates[ruleKey]
	if rr == nil {
		rr = &ruleRate{}
		p.ruleRates[ruleKey] = rr
	}
	cutoff := now.Add(-time.Minute)
	kept := rr.times[:0]
	for _, t := range rr.times {
		if t.After(cutoff) {
			kept = append(kept, t)
		}
	}
	rr.times = kept
	if ratePerMin > 0 && len(rr.times) >= ratePerMin && rr.lastID != "" {
		if g, ok := p.groups[rr.lastKey]; ok && g.alert.AlertID == rr.lastID {
			appendGroupEvent(g, ruleName, ev)
		} else {
			p.mergeLocked(rr.lastID, ev.EventID)
		}
		return
	}
	if len(p.groups) >= maxPendingGroups {
		p.overflowed++
		if rr.lastID != "" {
			p.mergeLocked(rr.lastID, ev.EventID)
		}
		return
	}
	alert := contracts.Alert{
		AlertID:       uuid.NewString(),
		RuleName:      ruleName,
		RuleID:        ruleID,
		Category:      category,
		Severity:      sev,
		CreatedAt:     now,
		CorrelationID: ev.CorrelationID,
		EventIDs:      []string{ev.EventID},
		GroupedCount:  1,
		Summary:       formatAlertSummary(ruleName, ev, 1),
		Path:          ev.CurrentPath,
		Operation:     ev.Operation,
		Outcome:       ev.Outcome,
		Actor:         actorLabel(ev),
		RemoteIP:      ev.Session.RemoteIP,
		HostID:        ev.HostID,
		OS:            ev.OS,
	}
	p.groups[key] = &pendingGroup{alert: alert, flushAt: now.Add(groupWindow), dedupFor: dedupFor, ruleKey: ruleKey}
	rr.times = append(rr.times, now)
	rr.lastKey, rr.lastID = key, alert.AlertID
}

func appendGroupEvent(g *pendingGroup, ruleName string, ev contracts.Event) {
	if len(g.alert.EventIDs) < maxEventIDsInGroup {
		g.alert.EventIDs = append(g.alert.EventIDs, ev.EventID)
	}
	g.alert.GroupedCount++
	g.alert.Summary = formatAlertSummary(ruleName, ev, g.alert.GroupedCount)
}

func (p *PolicyEngine) mergeLocked(alertID, eventID string) {
	m := p.merges[alertID]
	if m == nil {
		m = &AlertMerge{AlertID: alertID}
		p.merges[alertID] = m
	}
	if len(m.EventIDs) < maxEventIDsInGroup {
		m.EventIDs = append(m.EventIDs, eventID)
	}
	m.Count++
}

// FlushDue returns grouped alerts whose grouping window has elapsed (or all alerts if force=true)
// and expires stale deduplication, rate and frequency state.
func (p *PolicyEngine) FlushDue(now time.Time, force bool) []contracts.Alert {
	if p == nil {
		return nil
	}
	p.mu.Lock()
	defer p.mu.Unlock()

	var out []contracts.Alert
	for key, g := range p.groups {
		if force || !g.flushAt.After(now) {
			out = append(out, g.alert)
			if g.dedupFor > 0 && len(p.emitted) < maxDedupKeys {
				p.emitted[key] = emittedRef{alertID: g.alert.AlertID, until: now.Add(g.dedupFor)}
			}
			delete(p.groups, key)
		}
	}
	for key, ref := range p.emitted {
		if !now.Before(ref.until) {
			delete(p.emitted, key)
		}
	}
	for key, rr := range p.ruleRates {
		if len(rr.times) == 0 || now.Sub(rr.times[len(rr.times)-1]) > time.Minute {
			if _, pending := p.groups[rr.lastKey]; !pending {
				delete(p.ruleRates, key)
			}
		}
	}
	for key, fe := range p.freqHist {
		if len(fe.times) == 0 || now.Sub(fe.times[len(fe.times)-1]) > fe.window {
			delete(p.freqHist, key)
		}
	}
	return out
}

// TakeMerges returns and clears pending evidence merges for already-emitted alerts.
func (p *PolicyEngine) TakeMerges() []AlertMerge {
	if p == nil {
		return nil
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if len(p.merges) == 0 {
		return nil
	}
	out := make([]AlertMerge, 0, len(p.merges))
	for _, m := range p.merges {
		out = append(out, *m)
	}
	p.merges = make(map[string]*AlertMerge)
	return out
}

func (p *PolicyEngine) matchesRuleLocked(rule contracts.AlertRuleConfig, ev contracts.Event, now time.Time) bool {
	targets := eventTargetPaths(ev)

	// Exclusions first: excluded activity never triggers this rule.
	for _, t := range targets {
		if pathHasAnyPrefix(t, rule.ExclusionPaths) {
			return false
		}
	}
	if len(rule.ExcludedProcesses) > 0 && ev.Process.Executable != "" {
		exe := strings.ToLower(ev.Process.Executable)
		base := strings.ToLower(filepath.Base(strings.ReplaceAll(ev.Process.Executable, `\`, "/")))
		for _, x := range rule.ExcludedProcesses {
			x = strings.ToLower(strings.TrimSpace(x))
			if x == exe || x == base {
				return false
			}
		}
	}
	for _, u := range rule.ExcludedUsers {
		if strings.EqualFold(strings.TrimSpace(u), ev.Actor.Username) && ev.Actor.Username != "" {
			return false
		}
	}

	if len(rule.PathPrefixes) > 0 {
		matched := false
		for _, t := range targets {
			if pathHasAnyPrefix(t, rule.PathPrefixes) {
				matched = true
				break
			}
		}
		if !matched {
			return false
		}
	}
	if len(rule.Operations) > 0 && !opIn(ev.Operation, rule.Operations) {
		return false
	}
	if len(rule.Outcomes) > 0 && !matchesOutcome(rule.Outcomes, ev.Outcome) {
		return false
	}
	if len(rule.ActorTypes) > 0 {
		ok := false
		for _, at := range rule.ActorTypes {
			if at == ev.Actor.Type {
				ok = true
				break
			}
		}
		if !ok {
			return false
		}
	}
	if rule.UnexpectedRemote && (!ev.Session.Correlated || ev.Session.RemoteIP == "") {
		return false
	}
	if rule.UnknownProcessOnly && (ev.Process.Executable != "" && ev.Actor.Type != contracts.ActorUnknown) {
		return false
	}
	if rule.AllowedHoursUTC != "" && inAllowedHoursUTC(rule.AllowedHoursUTC, now.UTC()) {
		return false
	}

	switch rule.Detection {
	case contracts.DetectExecutableReplacement:
		if !opIn(ev.Operation, replacementOperations) {
			return false
		}
		exec := false
		for _, t := range targets {
			if IsExecutablePath(t, ev.BeforeMetadata, ev.AfterMetadata) {
				exec = true
				break
			}
		}
		if !exec {
			return false
		}
	case contracts.DetectSystemFileChange:
		// Denied/failed attempts against system files also count (unauthorised access attempts),
		// otherwise only modifications.
		if !opIn(ev.Operation, modificationOperations) && !ev.Outcome.IsFailure() {
			return false
		}
		sys := false
		for _, t := range targets {
			if IsSystemPath(t) {
				sys = true
				break
			}
		}
		if !sys {
			return false
		}
	case contracts.DetectMonitoringTamper:
		if len(p.tamperPaths) == 0 || (p.selfPID != 0 && ev.Process.PID == p.selfPID) {
			return false
		}
		if !opIn(ev.Operation, modificationOperations) && !ev.Outcome.IsFailure() {
			return false
		}
		hit := false
		for _, t := range targets {
			if pathHasAnyPrefix(t, p.tamperPaths) {
				hit = true
				break
			}
		}
		if !hit {
			return false
		}
	case contracts.DetectFirstSeenRemoteOrigin:
		// Evidence-based only: requires a correlated session with a remote IP.
		if !ev.Session.Correlated || ev.Session.RemoteIP == "" {
			return false
		}
		k := remoteOriginKey(actorLabel(ev), ev.Session.RemoteIP, string(ev.Session.Protocol))
		if _, seen := p.origins[k]; seen {
			return false
		}
		p.rememberOriginLocked(k)
	}

	if rule.FrequencyThreshold > 0 {
		win := rule.FrequencyWindow.Duration
		if win <= 0 {
			win = time.Minute
		}
		ruleKey := rule.RuleID
		if ruleKey == "" {
			ruleKey = rule.Name
		}
		fKey := ruleKey + "|" + actorLabel(ev) + "|" + ev.Process.Executable
		fe := p.freqHist[fKey]
		if fe == nil {
			if len(p.freqHist) >= maxFrequencyKeys {
				p.overflowed++
				return false
			}
			fe = &freqEntry{window: win}
			p.freqHist[fKey] = fe
		}
		cutoff := now.Add(-win)
		kept := fe.times[:0]
		for _, t := range fe.times {
			if !t.Before(cutoff) {
				kept = append(kept, t)
			}
		}
		// Bound per-key history: only the most recent threshold timestamps matter.
		if len(kept) >= rule.FrequencyThreshold {
			kept = kept[len(kept)-rule.FrequencyThreshold+1:]
		}
		fe.times = append(kept, now)
		if len(fe.times) < rule.FrequencyThreshold {
			return false
		}
	}
	return true
}

func (p *PolicyEngine) rememberOriginLocked(k string) {
	if _, ok := p.origins[k]; ok {
		return
	}
	if len(p.originRing) >= maxKnownOrigins {
		oldest := p.originRing[0]
		p.originRing = p.originRing[1:]
		delete(p.origins, oldest)
	}
	p.origins[k] = struct{}{}
	p.originRing = append(p.originRing, k)
}

func remoteOriginKey(user, ip, proto string) string {
	return strings.ToLower(user) + "|" + ip + "|" + strings.ToUpper(proto)
}

func matchesOutcome(allowed []contracts.Outcome, actual contracts.Outcome) bool {
	if len(allowed) == 0 {
		return true
	}
	for _, o := range allowed {
		if o == actual {
			return true
		}
	}
	return false
}

func pathRuleLabel(r contracts.ProtectedRootConfig) string {
	if r.ID != "" {
		return r.ID
	}
	if r.Name != "" {
		return r.Name
	}
	return r.Path
}

func inAllowedHoursUTC(spec string, utcNow time.Time) bool {
	parts := strings.Split(strings.TrimSpace(spec), "-")
	if len(parts) != 2 {
		return true
	}
	startMin, ok1 := parseHHMM(parts[0])
	endMin, ok2 := parseHHMM(parts[1])
	if !ok1 || !ok2 {
		return true
	}
	cur := utcNow.Hour()*60 + utcNow.Minute()
	if startMin <= endMin {
		return cur >= startMin && cur <= endMin
	}
	return cur >= startMin || cur <= endMin
}

func parseHHMM(s string) (int, bool) {
	hm := strings.Split(strings.TrimSpace(s), ":")
	if len(hm) != 2 {
		return 0, false
	}
	h, err1 := strconv.Atoi(hm[0])
	m, err2 := strconv.Atoi(hm[1])
	if err1 != nil || err2 != nil || h < 0 || h > 23 || m < 0 || m > 59 {
		return 0, false
	}
	return h*60 + m, true
}

func actorLabel(ev contracts.Event) string {
	if ev.Actor.Username != "" {
		return ev.Actor.Username
	}
	if ev.Actor.WindowsSID != "" {
		return ev.Actor.WindowsSID
	}
	if ev.Actor.UID != nil {
		return fmt.Sprintf("uid:%d", *ev.Actor.UID)
	}
	return "unknown"
}

func formatAlertSummary(ruleName string, ev contracts.Event, count int) string {
	base := fmt.Sprintf("[%s] %s %s on %s by %s (pid=%d, proc=%s)",
		ruleName, ev.Operation, ev.Outcome, ev.CurrentPath, actorLabel(ev), ev.Process.PID, ev.Process.Executable)
	if ev.Session.RemoteIP != "" {
		base += fmt.Sprintf(" from %s:%d (%s)", ev.Session.RemoteIP, ev.Session.RemotePort, ev.Session.Protocol)
	}
	if count > 1 {
		base += fmt.Sprintf(" [grouped x%d]", count)
	}
	return base
}
