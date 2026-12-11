package controlplane

import (
	"context"
	"encoding/json"
	"fmt"
	"html/template"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/fswatch-agent/contracts"
	"github.com/fswatch-agent/core"
	"github.com/gin-gonic/gin"
)

// templateFuncs are the presentation helpers shared by all pages. Timestamps are rendered in UTC
// inside <time datetime> elements; app JavaScript re-renders them in the browser-selected timezone.
func templateFuncs() template.FuncMap {
	return template.FuncMap{
		"ts": func(t time.Time) string {
			if t.IsZero() {
				return ""
			}
			return t.UTC().Format(time.RFC3339)
		},
		"tsText": func(t time.Time) string {
			if t.IsZero() {
				return ""
			}
			return t.UTC().Format("2006-01-02 15:04:05Z")
		},
		"tsp": func(t *time.Time) string {
			if t == nil || t.IsZero() {
				return ""
			}
			return t.UTC().Format(time.RFC3339)
		},
		"sevClass": func(v any) string {
			switch contracts.Severity(fmt.Sprint(v)) {
			case contracts.SeverityCritical:
				return "sev-critical"
			case contracts.SeverityHigh:
				return "sev-high"
			case contracts.SeverityMedium:
				return "sev-medium"
			case contracts.SeverityLow:
				return "sev-low"
			}
			return "sev-info"
		},
		"outClass": func(v any) string {
			switch contracts.Outcome(fmt.Sprint(v)) {
			case contracts.OutcomeDenied, contracts.OutcomeFailed:
				return "badge-danger"
			case contracts.OutcomeUnknown, contracts.OutcomePending:
				return "badge-warn"
			case "":
				return "badge-muted"
			}
			return "badge-ok"
		},
		"statusClass": func(v any) string {
			switch contracts.AlertStatus(fmt.Sprint(v)) {
			case contracts.AlertStatusNew, contracts.AlertStatusReopened:
				return "badge-danger"
			case contracts.AlertStatusAcknowledged, contracts.AlertStatusInvestigating:
				return "badge-warn"
			case contracts.AlertStatusResolved:
				return "badge-ok"
			}
			return "badge-muted"
		},
		"orUnknown": func(v string) string {
			if strings.TrimSpace(v) == "" {
				return "UNKNOWN"
			}
			return v
		},
		"u32": u32,
		"canTransition": func(from contracts.AlertStatus, to string) bool {
			return from.CanTransitionTo(contracts.AlertStatus(to))
		},
		"join":      func(v []string, sep string) string { return strings.Join(v, sep) },
		"hasPrefix": strings.HasPrefix,
		"json": func(v any) string {
			raw, err := json.Marshal(v)
			if err != nil {
				return "null"
			}
			return string(raw)
		},
		"remoteIP": displayRemoteIP,
		"add":      func(a, b int) int { return a + b },
		"list":     func(v ...string) []string { return v },
		"deref": func(t *time.Time) time.Time {
			if t == nil {
				return time.Time{}
			}
			return *t
		},
	}
}

// displayRemoteIP renders an event's remote origin. An address is shown only when the session
// correlation proved it; remote-protocol or remote-actor events without that evidence show
// UNKNOWN, and local activity shows a dash (no remote origin applies).
func displayRemoteIP(ev contracts.Event) string {
	if ev.Session.Correlated && ev.Session.RemoteIP != "" {
		return ev.Session.RemoteIP
	}
	switch ev.Session.Protocol {
	case contracts.AuthSSH, contracts.AuthRDP, contracts.AuthSMB, contracts.AuthVPN, contracts.AuthRemoteMgmt, contracts.AuthUnknown, "":
		return "UNKNOWN"
	}
	if ev.Actor.Type == contracts.ActorRemoteUser || ev.Actor.Type == contracts.ActorUnknown {
		return "UNKNOWN"
	}
	return "-"
}

// filterEnums are the option lists rendered by the shared filter bar.
type filterEnums struct {
	Operations  []contracts.Operation
	Outcomes    []contracts.Outcome
	Severities  []contracts.Severity
	ActorTypes  []contracts.ActorType
	Protocols   []contracts.AuthType
	Statuses    []contracts.AlertStatus
	Phases      []contracts.EventPhase
	ObjectTypes []contracts.ObjectType
	Categories  [][2]string
	Presets     [][2]string
	Kinds       []contracts.SystemChangeKind
}

var sharedEnums = filterEnums{
	Operations: contracts.AllOperations(),
	Outcomes: []contracts.Outcome{contracts.OutcomePending, contracts.OutcomeAllowed, contracts.OutcomeDenied,
		contracts.OutcomeFailed, contracts.OutcomeCompleted, contracts.OutcomeUnknown},
	Severities: contracts.AllSeverities(),
	ActorTypes: []contracts.ActorType{contracts.ActorLocalUser, contracts.ActorRemoteUser, contracts.ActorServiceAccount,
		contracts.ActorApplication, contracts.ActorSystemProcess, contracts.ActorUnknown},
	Protocols: []contracts.AuthType{contracts.AuthInteractive, contracts.AuthSSH, contracts.AuthRDP, contracts.AuthSMB,
		contracts.AuthVPN, contracts.AuthRemoteMgmt, contracts.AuthService, contracts.AuthScheduledTask, contracts.AuthSystem, contracts.AuthUnknown},
	Statuses: []contracts.AlertStatus{contracts.AlertStatusNew, contracts.AlertStatusAcknowledged, contracts.AlertStatusInvestigating,
		contracts.AlertStatusResolved, contracts.AlertStatusSuppressed, contracts.AlertStatusReopened},
	Phases:      []contracts.EventPhase{contracts.PhaseAttempt, contracts.PhaseResult, contracts.PhaseReconciliation},
	ObjectTypes: []contracts.ObjectType{contracts.ObjectFile, contracts.ObjectDirectory, contracts.ObjectSymlink, contracts.ObjectJunction, contracts.ObjectReparsePoint, contracts.ObjectAlternateDataStream, contracts.ObjectUnknown},
	Categories:  core.EventCategories(),
	Presets: [][2]string{{"", "All time"}, {"5m", "Last 5 minutes"}, {"15m", "Last 15 minutes"}, {"1h", "Last hour"}, {"6h", "Last 6 hours"},
		{"12h", "Last 12 hours"}, {"24h", "Last 24 hours"}, {"7d", "Last 7 days"}, {"30d", "Last 30 days"}, {"today", "Today"},
		{"yesterday", "Yesterday"}, {"custom", "Custom range"}},
	Kinds: []contracts.SystemChangeKind{contracts.SystemChangeFileEvent, contracts.SystemChangePolicy, contracts.SystemChangeAgentLifecycle,
		contracts.SystemChangeCollectorFailure, contracts.SystemChangeMonitoringGap},
}

func selSet[T ~string](vals []T) map[string]bool {
	m := make(map[string]bool, len(vals))
	for _, v := range vals {
		m[string(v)] = true
	}
	return m
}

// pageInfo carries pagination links for server-rendered lists.
type pageInfo struct {
	Offset, Limit, Shown int
	HasMore              bool
	PrevQS, NextQS       string
	HasPrev              bool
}

func buildPageInfo(vals url.Values, f contracts.QueryFilter, shown int, more bool) pageInfo {
	p := pageInfo{Offset: f.Offset, Limit: f.Limit, Shown: shown, HasMore: more, HasPrev: f.Offset > 0}
	with := func(off int) string {
		v := url.Values{}
		for k, vs := range vals {
			if k != "offset" {
				v[k] = vs
			}
		}
		if off > 0 {
			v.Set("offset", strconv.Itoa(off))
		}
		return v.Encode()
	}
	p.PrevQS = with(max(0, f.Offset-f.Limit))
	p.NextQS = with(f.Offset + f.Limit)
	return p
}

// filterViewData adds the shared filter bar's model to page data.
func filterViewData(data gin.H, c *gin.Context, f contracts.QueryFilter, saved *contracts.SavedFilter, scope string) {
	data["F"] = f
	data["Scope"] = scope
	data["Enums"] = sharedEnums
	data["Sel"] = map[string]map[string]bool{
		"actor_types": selSet(f.ActorTypes), "protocols": selSet(f.Protocols), "operations": selSet(f.Operations),
		"outcomes": selSet(f.Outcomes), "severities": selSet(f.Severities), "alert_statuses": selSet(f.AlertStatuses),
		"kinds": selSet(strings.Split(strings.ToUpper(strings.Join(c.QueryArray("kinds"), ",")), ",")),
	}
	data["QS"] = filterQueryString(c.Request.URL.Query())
	data["Path"] = c.Request.URL.Path
	basic := map[string]bool{"search": true, "q": true, "time_preset": true, "window": true, "logic": true, "limit": true,
		"timezone": true, "tz": true, "since": true, "until": true, "saved_filter": true, "offset": true, "reset": true}
	for k, vs := range c.Request.URL.Query() {
		if !basic[k] && len(vs) > 0 && strings.TrimSpace(strings.Join(vs, "")) != "" {
			data["AdvancedOpen"] = true
			break
		}
	}
	if saved != nil {
		data["SavedFilterID"] = saved.FilterID
		data["SavedFilterName"] = saved.Name
	}
	loc := time.UTC
	if f.Timezone != "" {
		if l, err := time.LoadLocation(f.Timezone); err == nil {
			loc = l
		}
	}
	if f.TimePreset == "custom" {
		if f.Since != nil {
			data["SinceLocal"] = f.Since.In(loc).Format("2006-01-02T15:04")
		}
		if f.Until != nil {
			data["UntilLocal"] = f.Until.In(loc).Format("2006-01-02T15:04")
		}
	}
	if f.MinFileSize != nil {
		data["MinSize"] = strconv.FormatInt(*f.MinFileSize, 10)
	}
	if f.MaxFileSize != nil {
		data["MaxSize"] = strconv.FormatInt(*f.MaxFileSize, 10)
	}
}

// applyDefaultFilter redirects a parameterless page visit to the caller's default saved filter
// for that view, if one is set. It reports whether a redirect was written.
func (s *Server) applyDefaultFilter(c *gin.Context, scope string) bool {
	if c.Request.URL.RawQuery != "" {
		return false
	}
	sess := getSession(c)
	list, err := s.store.ListSavedFilters(c.Request.Context(), sess.Username)
	if err != nil {
		return false
	}
	for _, sf := range list {
		if sf.IsDefault && sf.Scope == scope && sf.OwnerUsername == sess.Username {
			c.Redirect(http.StatusSeeOther, c.Request.URL.Path+"?saved_filter="+url.QueryEscape(sf.FilterID))
			return true
		}
	}
	return false
}

type listPageSpec struct {
	tmpl, title, nav, scope string
}

// renderListPage is the single page pipeline for every Security Center list view: default saved
// filter, shared filter parsing, a bounded query with look-ahead pagination, and rendering.
func renderListPage[T any](s *Server, c *gin.Context, spec listPageSpec, load func(context.Context, contracts.QueryFilter) ([]T, error), extra func(context.Context, contracts.QueryFilter, gin.H)) {
	if s.applyDefaultFilter(c, spec.scope) {
		return
	}
	data := s.baseData(c, spec.title, spec.nav)
	f, saved, err := s.parseQueryFilter(c)
	filterViewData(data, c, f, saved, spec.scope)
	if err != nil {
		data["FilterError"] = err.Error()
		data["Rows"] = []T{}
		data["Page"] = pageInfo{}
		c.HTML(http.StatusBadRequest, spec.tmpl, data)
		return
	}
	ctx, cancel := s.queryCtx(c)
	defer cancel()
	rows, err := load(ctx, lookahead(f))
	if err != nil {
		data["FilterError"] = "query failed: " + err.Error()
	}
	more := len(rows) > f.Limit
	if more {
		rows = rows[:f.Limit]
	}
	data["Rows"] = rows
	data["Page"] = buildPageInfo(c.Request.URL.Query(), f, len(rows), more)
	if extra != nil {
		extra(ctx, f, data)
	}
	c.HTML(http.StatusOK, spec.tmpl, data)
}

func (s *Server) handleSecurityAlertsPage(c *gin.Context) {
	renderListPage(s, c, listPageSpec{"alerts.html", "Security Alerts", "sec-alerts", "alerts"},
		s.store.QueryAlertsByFilter,
		func(ctx context.Context, f contracts.QueryFilter, data gin.H) {
			sum, err := s.store.QuerySecurityAlertsSummary(ctx, withDefaultWindow(f))
			if err == nil {
				data["Summary"] = sum
			}
			data["StreamAfter"] = s.store.MaxAlertStreamSeq(ctx)
		})
}

func (s *Server) handleActivityPage(c *gin.Context) {
	role := getSession(c).Role
	renderListPage(s, c, listPageSpec{"activity.html", "Live Activity Monitor", "sec-activity", "events"},
		func(ctx context.Context, f contracts.QueryFilter) ([]core.EventRow, error) {
			rows, err := s.store.QueryEventsByFilter(ctx, f)
			for i := range rows {
				redactEventForRole(&rows[i].Event, role)
			}
			return rows, err
		},
		func(ctx context.Context, f contracts.QueryFilter, data gin.H) {
			data["StreamAfter"] = s.store.MaxEventSeq(ctx)
		})
}

func (s *Server) handleAttemptsPage(c *gin.Context) {
	role := getSession(c).Role
	renderListPage(s, c, listPageSpec{"attempts.html", "Access Attempts", "sec-attempts", "attempts"},
		func(ctx context.Context, f contracts.QueryFilter) ([]contracts.AccessAttemptView, error) {
			rows, err := s.store.QueryAccessAttempts(ctx, f)
			for i := range rows {
				redactEventForRole(&rows[i].Attempt, role)
			}
			return rows, err
		}, nil)
}

func (s *Server) handleSessionsPage(c *gin.Context) {
	renderListPage(s, c, listPageSpec{"sessions.html", "Remote Access Sessions", "sec-sessions", "sessions"},
		s.store.QueryRemoteSessions, nil)
}

func (s *Server) handlePrincipalsPage(c *gin.Context) {
	renderListPage(s, c, listPageSpec{"principals.html", "User & Application Activity", "sec-principals", "principals"},
		s.store.QueryPrincipalActivity, nil)
}

func (s *Server) handleSystemChangesPage(c *gin.Context) {
	kinds, kindErr := parseSystemChangeKinds(c)
	renderListPage(s, c, listPageSpec{"system_changes.html", "System Changes", "sec-system", "system_changes"},
		func(ctx context.Context, f contracts.QueryFilter) ([]contracts.SystemChangeRecord, error) {
			if kindErr != nil {
				return nil, kindErr
			}
			return s.store.QuerySystemChanges(ctx, f, kinds)
		}, nil)
}

func (s *Server) handleAlertHistoryPage(c *gin.Context) {
	renderListPage(s, c, listPageSpec{"alert_history.html", "Alert History", "sec-history", "alert_history"},
		s.store.QueryAlertHistory, nil)
}

func (s *Server) handleAlertRulesPage(c *gin.Context) {
	data := s.baseData(c, "Alert Rules", "sec-rules")
	rules, err := s.store.ListAlertRules(c.Request.Context())
	if err != nil {
		data["FilterError"] = err.Error()
	}
	data["Rules"] = rules
	data["Enums"] = sharedEnums
	data["Detections"] = []contracts.DetectionKind{contracts.DetectGeneric, contracts.DetectExecutableReplacement,
		contracts.DetectSystemFileChange, contracts.DetectMonitoringTamper, contracts.DetectFirstSeenRemoteOrigin}
	c.HTML(http.StatusOK, "alert_rules.html", data)
}

// ---- Alert detail & evidence -------------------------------------------------------------------

// evidenceField is one evidence value with an explicit availability state so the UI never
// presents a missing value as if it were an empty one:
//
//	ok           the value was recorded
//	unavailable  the platform/collector did not report it for this event
//	na           not applicable to this event (e.g. previous path of a non-rename)
//	empty        reported inside a captured structure, but blank
type evidenceField struct {
	Label string
	Value string
	State string
	Note  string
	Mono  bool
}

type evidenceGroup struct {
	Title  string
	Fields []evidenceField
}

type eventEvidence struct {
	Event  contracts.Event
	Groups []evidenceGroup
}

func okf(label, v string, mono bool) evidenceField {
	return evidenceField{Label: label, Value: v, State: "ok", Mono: mono}
}

func valOr(label, v string, mono bool, note string) evidenceField {
	if strings.TrimSpace(v) == "" {
		return evidenceField{Label: label, State: "unavailable", Note: note}
	}
	return okf(label, v, mono)
}

func naf(label, note string) evidenceField {
	return evidenceField{Label: label, State: "na", Note: note}
}

func metadataField(label string, m *contracts.FileMetadata) evidenceField {
	if m == nil {
		return evidenceField{Label: label, State: "unavailable", Note: "not captured by the collector for this event"}
	}
	var parts []string
	parts = append(parts, fmt.Sprintf("size=%d", m.Size), fmt.Sprintf("mode=%#o", m.Mode))
	if m.Permissions != "" {
		parts = append(parts, "perms="+m.Permissions)
	}
	if m.OwnerUID != nil {
		parts = append(parts, fmt.Sprintf("uid=%d", *m.OwnerUID))
	}
	if m.GroupGID != nil {
		parts = append(parts, fmt.Sprintf("gid=%d", *m.GroupGID))
	}
	if m.OwnerSID != "" {
		parts = append(parts, "owner_sid="+m.OwnerSID)
	}
	if m.OwnerUID == nil && m.GroupGID == nil && m.OwnerSID == "" {
		parts = append(parts, "owner=(empty in captured metadata)")
	}
	if !m.ModTime.IsZero() {
		parts = append(parts, "mtime="+m.ModTime.UTC().Format(time.RFC3339))
	}
	if !m.ChangeTime.IsZero() {
		parts = append(parts, "ctime="+m.ChangeTime.UTC().Format(time.RFC3339))
	}
	if m.Attributes != 0 {
		parts = append(parts, fmt.Sprintf("attributes=%#x", m.Attributes))
	}
	if m.ACLHash != "" {
		parts = append(parts, "acl_hash="+m.ACLHash)
	}
	if m.Inode != 0 {
		parts = append(parts, fmt.Sprintf("inode=%d", m.Inode))
	}
	if m.DeviceID != 0 {
		parts = append(parts, fmt.Sprintf("device=%d", m.DeviceID))
	}
	if m.FileIndex != "" {
		parts = append(parts, "file_index="+m.FileIndex)
	}
	return okf(label, strings.Join(parts, "  "), true)
}

func isRenameLike(op contracts.Operation) bool {
	return op == contracts.OpFileRename || op == contracts.OpFileMove || op == contracts.OpFileCopy
}

// buildEvidence lays out every evidence field the alert detail view requires. result is the
// correlated RESULT event for an ATTEMPT (nil when none was observed).
func buildEvidence(ev contracts.Event, alertID string, result *contracts.Event) []evidenceGroup {
	const notReported = "not reported by the platform collector"
	ids := evidenceGroup{Title: "Identifiers", Fields: []evidenceField{
		okf("Alert ID", alertID, true),
		valOr("Event ID", ev.EventID, true, notReported),
		valOr("Correlation ID", ev.CorrelationID, true, notReported),
		valOr("Source event ID", ev.SourceEventID, true, "the native API exposes no event identifier"),
	}}
	host := evidenceGroup{Title: "Host", Fields: []evidenceField{
		valOr("Host", ev.HostID, false, notReported),
		valOr("Operating system", ev.OS, false, notReported),
		valOr("OS version", ev.OSVersion, false, "not determined for this event"),
		valOr("Kernel version", ev.KernelVersion, false, "not determined for this event"),
		valOr("Collector backend", ev.SourceBackend, false, notReported),
		valOr("Protected root", ev.ProtectedRoot, true, "recorded before protected-root tagging was available"),
		valOr("Filesystem type", ev.FileSystemType, false, "the platform did not report the volume filesystem"),
		valOr("Mount point / volume", firstNonEmpty(ev.MountPoint, ev.VolumeID), true, "the platform did not report the volume"),
	}}

	actor := []evidenceField{
		valOr("User", ev.Actor.Username, false, "the actor could not be attributed"),
		okf("Actor type", orUnknownStr(string(ev.Actor.Type)), false),
	}
	if ev.Actor.UID != nil {
		actor = append(actor, okf("UID", strconv.FormatUint(uint64(*ev.Actor.UID), 10), true))
	} else if ev.Actor.WindowsSID == "" {
		actor = append(actor, evidenceField{Label: "UID", State: "unavailable", Note: notReported})
	}
	if ev.Actor.GID != nil {
		actor = append(actor, okf("GID", strconv.FormatUint(uint64(*ev.Actor.GID), 10), true))
	}
	if ev.Actor.WindowsSID != "" {
		actor = append(actor, okf("Windows SID", ev.Actor.WindowsSID, true))
	}
	if ev.Actor.Type == contracts.ActorServiceAccount || ev.Actor.ServiceIdentity != "" {
		actor = append(actor, valOr("Service", ev.Actor.ServiceIdentity, false, "service identity not reported"))
	} else {
		actor = append(actor, naf("Service", "actor is not a service account"))
	}

	proc := []evidenceField{
		valOr("Process", ev.Process.Executable, true, "process image not reported"),
		pidField("PID", ev.Process.PID),
		pidField("Parent PID", ev.Process.PPID),
		valOr("Executable SHA-256", ev.Process.ExecutableSHA256, true, "not computed (executable hashing disabled or image unreadable)"),
		valOr("Command line", ev.Process.CommandLine, true, notReported),
		valOr("Signing identifier", ev.Process.SigningID, true, "no code-signing identity reported"),
	}

	sess := []evidenceField{
		valOr("Session ID", firstNonEmpty(ev.Session.SessionID, ev.Session.LogonID), true, "no session identifier reported"),
		okf("Remote protocol", orUnknownStr(string(ev.Session.Protocol)), false),
	}
	if ev.Session.Correlated && ev.Session.RemoteIP != "" {
		sess = append(sess, okf("Remote IP", ev.Session.RemoteIP, true))
		if ev.Session.RemotePort > 0 {
			sess = append(sess, okf("Remote port", strconv.Itoa(int(ev.Session.RemotePort)), true))
		} else {
			sess = append(sess, evidenceField{Label: "Remote port", State: "unavailable", Note: notReported})
		}
	} else {
		sess = append(sess,
			evidenceField{Label: "Remote IP", State: "unavailable", Value: "UNKNOWN", Note: "no authenticated-session evidence links this event to a remote address"},
			evidenceField{Label: "Remote port", State: "unavailable", Value: "UNKNOWN", Note: "no authenticated-session evidence"})
	}
	sess = append(sess, valOr("Login username", ev.Session.LoginUsername, false, "not reported"))

	file := []evidenceField{
		valOr("File path", ev.CurrentPath, true, notReported),
		okf("Object type", orUnknownStr(string(ev.ObjectType)), false),
	}
	if isRenameLike(ev.Operation) {
		file = append(file, valOr("Previous path", ev.OldPath, true, notReported), valOr("New path", ev.NewPath, true, notReported))
	} else {
		file = append(file, naf("Previous path", "operation is not a rename/move/copy"), naf("New path", "operation is not a rename/move/copy"))
	}
	file = append(file, metadataField("File metadata before", ev.BeforeMetadata), metadataField("File metadata after", ev.AfterMetadata))

	op := []evidenceField{
		okf("Operation", string(ev.Operation), true),
		okf("Event phase", string(ev.EventPhase), false),
	}
	if len(ev.RequestedAccess) > 0 {
		op = append(op, okf("Requested access", strings.Join(ev.RequestedAccess, ", "), true))
	} else {
		op = append(op, evidenceField{Label: "Requested access", State: "unavailable", Note: "the native API did not report requested access rights"})
	}
	attempt := "not an access attempt record"
	if ev.EventPhase == contracts.PhaseAttempt || ev.Attempted {
		attempt = "attempted"
		if ev.ObservedDirectly {
			attempt += " (observed directly)"
		} else {
			attempt += " (inferred)"
		}
	}
	op = append(op, okf("Attempt status", attempt, false))
	switch {
	case ev.EventPhase == contracts.PhaseAttempt && result != nil:
		op = append(op, okf("Final result", fmt.Sprintf("%s (result event %s)", result.Outcome, result.EventID), false))
	case ev.EventPhase == contracts.PhaseAttempt:
		op = append(op, evidenceField{Label: "Final result", State: "unavailable", Value: "NO RESULT OBSERVED",
			Note: "no correlated RESULT event was recorded; the outcome is not assumed to be success"})
	default:
		op = append(op, okf("Final result", orUnknownStr(string(ev.Outcome)), false))
	}
	if ev.NativeStatus.System == "" || ev.NativeStatus.System == "none" {
		op = append(op, evidenceField{Label: "Native OS status", State: "unavailable", Note: "no native status code reported"})
	} else {
		ns := fmt.Sprintf("%s %s (code %d)", ev.NativeStatus.System, ev.NativeStatus.Name, ev.NativeStatus.Code)
		op = append(op, okf("Native OS status", strings.Join(strings.Fields(ns), " "), true))
	}
	if ev.Outcome == contracts.OutcomeDenied || ev.Outcome == contracts.OutcomeFailed {
		op = append(op, valOr("Denial reason", ev.DenialReason, false, "the platform did not report a reason"))
	} else {
		op = append(op, naf("Denial reason", "operation was not denied or failed"))
	}
	op = append(op,
		valOr("Attribution confidence", string(ev.AttributionConfidence), false, "not scored"),
		okf("Collection timestamp", ev.CollectionTimestamp.UTC().Format(time.RFC3339Nano), true),
		okf("Attempt timestamp", ev.AttemptTimestamp.UTC().Format(time.RFC3339Nano), true),
	)
	if ev.ResultTimestamp != nil {
		op = append(op, okf("Result timestamp", ev.ResultTimestamp.UTC().Format(time.RFC3339Nano), true))
	}

	return []evidenceGroup{ids, host, {Title: "Actor", Fields: actor}, {Title: "Process", Fields: proc},
		{Title: "Session & remote origin", Fields: sess}, {Title: "File", Fields: file}, {Title: "Operation & result", Fields: op}}
}

func pidField(label string, pid uint32) evidenceField {
	if pid == 0 {
		return evidenceField{Label: label, State: "unavailable", Note: "not reported"}
	}
	return okf(label, strconv.FormatUint(uint64(pid), 10), true)
}

func firstNonEmpty(vs ...string) string {
	for _, v := range vs {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}

func orUnknownStr(v string) string {
	if strings.TrimSpace(v) == "" {
		return "UNKNOWN"
	}
	return v
}

func (s *Server) handleAlertDetailPage(c *gin.Context) {
	sess := getSession(c)
	data := s.baseData(c, "Alert Detail", "sec-alerts")
	ctx, cancel := s.queryCtx(c)
	defer cancel()
	d, err := s.alertDetailForRole(ctx, c.Param("id"), sess.Role)
	if err != nil {
		data["FilterError"] = "alert not found"
		c.HTML(http.StatusNotFound, "alert_detail.html", data)
		return
	}
	results := map[string]*contracts.Event{}
	for i := range d.Events {
		if d.Events[i].EventPhase == contracts.PhaseResult && d.Events[i].CorrelationID != "" {
			results[d.Events[i].CorrelationID] = &d.Events[i]
		}
	}
	ev := make([]eventEvidence, 0, len(d.Events))
	for _, e := range d.Events {
		var res *contracts.Event
		if e.EventPhase == contracts.PhaseAttempt {
			res = results[e.CorrelationID]
		}
		ev = append(ev, eventEvidence{Event: e, Groups: buildEvidence(e, d.Alert.AlertID, res)})
	}
	data["D"] = d
	data["Evidence"] = ev
	if canOperate(sess.Role) {
		if users, err := s.repo.ListUsers(ctx); err == nil {
			var names []string
			for _, u := range users {
				if !u.Disabled {
					names = append(names, u.Username)
				}
			}
			data["Assignees"] = names
		}
	}
	c.HTML(http.StatusOK, "alert_detail.html", data)
}
