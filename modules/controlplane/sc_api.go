package controlplane

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/fswatch-agent/contracts"
	"github.com/fswatch-agent/core"
	"github.com/gin-gonic/gin"
)

// queryTimeout bounds every Security Center database query issued for one HTTP request.
const queryTimeout = 15 * time.Second

// redactedCommandLine replaces process command lines for roles without investigation rights:
// command lines routinely carry credentials and unrelated users' data.
const redactedCommandLine = "[redacted: requires operator role]"

func canOperate(role contracts.UserRole) bool {
	return role == contracts.RoleAdministrator || role == contracts.RoleOperator
}

func redactEventForRole(ev *contracts.Event, role contracts.UserRole) {
	if !canOperate(role) && ev.Process.CommandLine != "" {
		ev.Process.CommandLine = redactedCommandLine
	}
}

func (s *Server) queryCtx(c *gin.Context) (context.Context, context.CancelFunc) {
	return context.WithTimeout(c.Request.Context(), queryTimeout)
}

// filterOr400 parses the request filter, writing HTTP 400 on invalid input.
func (s *Server) filterOr400(c *gin.Context) (contracts.QueryFilter, bool) {
	f, _, err := s.parseQueryFilter(c)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return f, false
	}
	return f, true
}

func writeStoreError(c *gin.Context, err error) {
	switch {
	case errors.Is(err, core.ErrNotFound):
		c.JSON(http.StatusNotFound, gin.H{"error": "not found"})
	case errors.Is(err, core.ErrInvalidTransition):
		c.JSON(http.StatusConflict, gin.H{"error": err.Error()})
	case errors.Is(err, core.ErrForbidden):
		c.JSON(http.StatusForbidden, gin.H{"error": err.Error()})
	case errors.Is(err, context.DeadlineExceeded):
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "query timed out; narrow the filter or time range"})
	default:
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
	}
}

// pageOf trims the look-ahead row and sets pagination headers. Lists keep a plain JSON array
// body for compatibility with existing API clients.
func pageOf[T any](c *gin.Context, f contracts.QueryFilter, rows []T) []T {
	more := len(rows) > f.Limit
	if more {
		rows = rows[:f.Limit]
	}
	c.Header("X-Page-Offset", strconv.Itoa(f.Offset))
	c.Header("X-Page-Limit", strconv.Itoa(f.Limit))
	c.Header("X-Has-More", strconv.FormatBool(more))
	if more {
		c.Header("X-Next-Offset", strconv.Itoa(f.Offset+f.Limit))
	}
	if rows == nil {
		rows = []T{}
	}
	return rows
}

// lookahead requests one extra row so a page can report whether more results exist.
func lookahead(f contracts.QueryFilter) contracts.QueryFilter {
	f.Limit++
	return f
}

// ---- Events, attempts, sessions, principals, system changes ---------------------------------

func (s *Server) handleAPIEvents(c *gin.Context) {
	f, ok := s.filterOr400(c)
	if !ok {
		return
	}
	ctx, cancel := s.queryCtx(c)
	defer cancel()
	rows, err := s.store.QueryEventsByFilter(ctx, lookahead(f))
	if err != nil {
		writeStoreError(c, err)
		return
	}
	rows = pageOf(c, f, rows)
	role := getSession(c).Role
	events := make([]contracts.Event, len(rows))
	for i, r := range rows {
		events[i] = r.Event
		redactEventForRole(&events[i], role)
	}
	c.JSON(http.StatusOK, events)
}

func (s *Server) handleAPIEventByID(c *gin.Context) {
	ev, err := s.store.GetEventByID(c.Request.Context(), c.Param("id"))
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "event not found"})
		return
	}
	redactEventForRole(&ev, getSession(c).Role)
	c.JSON(http.StatusOK, ev)
}

func (s *Server) handleAPIAccessAttempts(c *gin.Context) {
	f, ok := s.filterOr400(c)
	if !ok {
		return
	}
	ctx, cancel := s.queryCtx(c)
	defer cancel()
	rows, err := s.store.QueryAccessAttempts(ctx, lookahead(f))
	if err != nil {
		writeStoreError(c, err)
		return
	}
	rows = pageOf(c, f, rows)
	role := getSession(c).Role
	for i := range rows {
		redactEventForRole(&rows[i].Attempt, role)
	}
	c.JSON(http.StatusOK, rows)
}

func (s *Server) handleAPIRemoteSessions(c *gin.Context) {
	f, ok := s.filterOr400(c)
	if !ok {
		return
	}
	ctx, cancel := s.queryCtx(c)
	defer cancel()
	rows, err := s.store.QueryRemoteSessions(ctx, lookahead(f))
	if err != nil {
		writeStoreError(c, err)
		return
	}
	c.JSON(http.StatusOK, pageOf(c, f, rows))
}

// handleAPIPrincipalActivity serves both /users/activity and /applications/activity: the same
// per-(process, actor) aggregation, so unrelated processes sharing a username are never merged.
func (s *Server) handleAPIPrincipalActivity(c *gin.Context) {
	f, ok := s.filterOr400(c)
	if !ok {
		return
	}
	ctx, cancel := s.queryCtx(c)
	defer cancel()
	rows, err := s.store.QueryPrincipalActivity(ctx, lookahead(f))
	if err != nil {
		writeStoreError(c, err)
		return
	}
	c.JSON(http.StatusOK, pageOf(c, f, rows))
}

func parseSystemChangeKinds(c *gin.Context) ([]contracts.SystemChangeKind, error) {
	var out []contracts.SystemChangeKind
	for _, raw := range c.QueryArray("kinds") {
		for _, part := range strings.Split(raw, ",") {
			k := contracts.SystemChangeKind(strings.ToUpper(strings.TrimSpace(part)))
			if k == "" {
				continue
			}
			switch k {
			case contracts.SystemChangeFileEvent, contracts.SystemChangePolicy, contracts.SystemChangeAgentLifecycle,
				contracts.SystemChangeCollectorFailure, contracts.SystemChangeMonitoringGap:
				out = append(out, k)
			default:
				return nil, fmt.Errorf("%w: unsupported kinds value %q", errBadFilter, part)
			}
		}
	}
	return out, nil
}

func (s *Server) handleAPISystemChanges(c *gin.Context) {
	f, ok := s.filterOr400(c)
	if !ok {
		return
	}
	kinds, err := parseSystemChangeKinds(c)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	ctx, cancel := s.queryCtx(c)
	defer cancel()
	rows, err := s.store.QuerySystemChanges(ctx, lookahead(f), kinds)
	if err != nil {
		writeStoreError(c, err)
		return
	}
	c.JSON(http.StatusOK, pageOf(c, f, rows))
}

// ---- Alerts ------------------------------------------------------------------------------------

func (s *Server) handleAPIAlerts(c *gin.Context) {
	f, ok := s.filterOr400(c)
	if !ok {
		return
	}
	ctx, cancel := s.queryCtx(c)
	defer cancel()
	rows, err := s.store.QueryAlertsByFilter(ctx, lookahead(f))
	if err != nil {
		writeStoreError(c, err)
		return
	}
	c.JSON(http.StatusOK, pageOf(c, f, rows))
}

// withDefaultWindow applies a 24h window to dashboard aggregates when no time range was given.
func withDefaultWindow(f contracts.QueryFilter) contracts.QueryFilter {
	if f.TimePreset == "" && f.Since == nil && f.Until == nil {
		f.TimePreset = "24h"
	}
	return f
}

func (s *Server) handleAPIAlertsSummary(c *gin.Context) {
	f, ok := s.filterOr400(c)
	if !ok {
		return
	}
	ctx, cancel := s.queryCtx(c)
	defer cancel()
	sum, err := s.store.QuerySecurityAlertsSummary(ctx, withDefaultWindow(f))
	if err != nil {
		writeStoreError(c, err)
		return
	}
	c.JSON(http.StatusOK, sum)
}

func (s *Server) handleAPIAlertHistory(c *gin.Context) {
	f, ok := s.filterOr400(c)
	if !ok {
		return
	}
	ctx, cancel := s.queryCtx(c)
	defer cancel()
	rows, err := s.store.QueryAlertHistory(ctx, lookahead(f))
	if err != nil {
		writeStoreError(c, err)
		return
	}
	c.JSON(http.StatusOK, pageOf(c, f, rows))
}

type alertDetailResponse struct {
	contracts.AlertDetailView
	// NotesRedacted is true when the caller's role may not read investigation notes.
	NotesRedacted bool `json:"notes_redacted,omitempty"`
}

func (s *Server) alertDetailForRole(ctx context.Context, id string, role contracts.UserRole) (alertDetailResponse, error) {
	d, err := s.store.GetAlertDetail(ctx, id)
	if err != nil {
		return alertDetailResponse{}, err
	}
	resp := alertDetailResponse{AlertDetailView: d}
	for i := range resp.Events {
		redactEventForRole(&resp.Events[i], role)
	}
	if !canOperate(role) {
		resp.Notes = nil
		resp.NotesRedacted = true
	}
	return resp, nil
}

func (s *Server) handleAPIAlertDetail(c *gin.Context) {
	ctx, cancel := s.queryCtx(c)
	defer cancel()
	d, err := s.alertDetailForRole(ctx, c.Param("id"), getSession(c).Role)
	if err != nil {
		writeStoreError(c, err)
		return
	}
	c.JSON(http.StatusOK, d)
}

// workflowRequest is the body of alert workflow actions (JSON, or form fields of the same names).
type workflowRequest struct {
	Reason          string `json:"reason" form:"reason"`
	Note            string `json:"note" form:"note"`
	Body            string `json:"body" form:"body"`
	Assignee        string `json:"assignee" form:"assignee"`
	DurationMinutes int    `json:"duration_minutes" form:"duration_minutes"`
}

const (
	maxReasonLen        = 2000
	maxSuppressMinutes  = 30 * 24 * 60
	defaultSuppressMins = 60
)

func bindWorkflow(c *gin.Context) (workflowRequest, error) {
	var req workflowRequest
	if c.Request.ContentLength == 0 {
		return req, nil
	}
	var err error
	if strings.HasPrefix(c.ContentType(), "application/json") {
		err = json.NewDecoder(io.LimitReader(c.Request.Body, 64<<10)).Decode(&req)
	} else {
		err = c.ShouldBind(&req)
	}
	if err != nil && !errors.Is(err, io.EOF) {
		return req, fmt.Errorf("invalid request body: %w", err)
	}
	req.Reason = strings.TrimSpace(req.Reason)
	req.Note = strings.TrimSpace(req.Note)
	if len(req.Reason) > maxReasonLen || len(req.Note) > 8000 {
		return req, errors.New("reason or note too long")
	}
	return req, nil
}

func (s *Server) audit(c *gin.Context, action, target, before, after, result string) {
	sess := getSession(c)
	if len(after) > 4000 {
		after = after[:4000] + "…"
	}
	_ = s.repo.InsertAuditRecord(context.WithoutCancel(c.Request.Context()), contracts.AuditRecord{
		Username: sess.Username, Role: sess.Role, Action: action, Target: target,
		Before: before, After: after, SourceIP: c.ClientIP(), Result: result,
	})
}

// handleAlertTransition returns a handler moving an alert to the given lifecycle status. The
// transition is validated inside the store transaction, so concurrent administrators cannot both
// apply conflicting changes: the loser receives HTTP 409.
func (s *Server) handleAlertTransition(to contracts.AlertStatus) gin.HandlerFunc {
	action := "ALERT_" + string(to)
	return func(c *gin.Context) {
		id := c.Param("id")
		req, err := bindWorkflow(c)
		if err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
			return
		}
		var suppressFor time.Duration
		if to == contracts.AlertStatusSuppressed {
			if req.Reason == "" {
				c.JSON(http.StatusBadRequest, gin.H{"error": "a reason is required to suppress an alert"})
				return
			}
			mins := req.DurationMinutes
			if mins == 0 {
				mins = defaultSuppressMins
			}
			if mins < 1 || mins > maxSuppressMinutes {
				c.JSON(http.StatusBadRequest, gin.H{"error": fmt.Sprintf("duration_minutes must be between 1 and %d", maxSuppressMinutes)})
				return
			}
			suppressFor = time.Duration(mins) * time.Minute
		}
		if to == contracts.AlertStatusReopened && req.Reason == "" {
			c.JSON(http.StatusBadRequest, gin.H{"error": "a reason is required to reopen an alert"})
			return
		}
		ctx, cancel := s.queryCtx(c)
		defer cancel()
		before := ""
		if cur, err := s.store.GetAlert(ctx, id); err == nil {
			before = string(cur.Status)
		}
		sess := getSession(c)
		item, err := s.store.TransitionAlertStatus(ctx, id, to, sess.Username, req.Reason, req.Note, suppressFor)
		if err != nil {
			s.audit(c, action, id, before, err.Error(), "FAILED")
			writeStoreError(c, err)
			return
		}
		after := string(item.Status)
		if req.Reason != "" {
			after += " reason=" + req.Reason
		}
		if suppressFor > 0 {
			after += " suppress_for=" + suppressFor.String()
		}
		s.audit(c, action, id, before, after, "SUCCESS")
		c.JSON(http.StatusOK, item)
	}
}

func (s *Server) knownAssignee(ctx context.Context, username string) bool {
	users, err := s.repo.ListUsers(ctx)
	if err != nil {
		return false
	}
	for _, u := range users {
		if u.Username == username && !u.Disabled {
			return true
		}
	}
	return false
}

func (s *Server) handleAPIAlertAssign(c *gin.Context) {
	id := c.Param("id")
	req, err := bindWorkflow(c)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	req.Assignee = strings.TrimSpace(req.Assignee)
	ctx, cancel := s.queryCtx(c)
	defer cancel()
	if !s.knownAssignee(ctx, req.Assignee) {
		c.JSON(http.StatusBadRequest, gin.H{"error": "assignee must be an existing, enabled control-plane user"})
		return
	}
	before := ""
	if cur, err := s.store.GetAlert(ctx, id); err == nil {
		before = cur.AssignedTo
	}
	item, err := s.store.AssignAlert(ctx, id, req.Assignee, getSession(c).Username, req.Note)
	if err != nil {
		s.audit(c, "ALERT_ASSIGN", id, before, err.Error(), "FAILED")
		writeStoreError(c, err)
		return
	}
	s.audit(c, "ALERT_ASSIGN", id, before, req.Assignee, "SUCCESS")
	c.JSON(http.StatusOK, item)
}

func (s *Server) handleAPIAlertNote(c *gin.Context) {
	id := c.Param("id")
	req, err := bindWorkflow(c)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	body := strings.TrimSpace(req.Body)
	if body == "" {
		body = req.Note
	}
	if body == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "note body is required"})
		return
	}
	ctx, cancel := s.queryCtx(c)
	defer cancel()
	note, err := s.store.AddAlertNote(ctx, id, getSession(c).Username, body)
	if err != nil {
		s.audit(c, "ALERT_NOTE", id, "", err.Error(), "FAILED")
		writeStoreError(c, err)
		return
	}
	s.audit(c, "ALERT_NOTE", id, "", fmt.Sprintf("note %s (%d chars)", note.NoteID, len(body)), "SUCCESS")
	c.JSON(http.StatusCreated, note)
}

// ---- Saved filters -----------------------------------------------------------------------------

type savedFilterRequest struct {
	Name        string                 `json:"name"`
	Description string                 `json:"description"`
	Scope       string                 `json:"scope"`
	Shared      bool                   `json:"shared"`
	IsDefault   bool                   `json:"is_default"`
	Query       string                 `json:"query"`
	Filter      *contracts.QueryFilter `json:"filter"`
}

// savedFilterFromRequest validates the filter body. A "query" string (URL parameters, as the UI
// filter bar produces) is parsed by the same parser as every list endpoint; a JSON "filter" object
// is validated field by field.
func savedFilterFromRequest(req savedFilterRequest) (contracts.SavedFilter, error) {
	var f contracts.QueryFilter
	switch {
	case strings.TrimSpace(req.Query) != "":
		vals, err := parseQueryValues(req.Query)
		if err != nil {
			return contracts.SavedFilter{}, err
		}
		f, err = parseFilterValues(vals, contracts.QueryFilter{}, time.Now().UTC())
		if err != nil {
			return contracts.SavedFilter{}, err
		}
	case req.Filter != nil:
		f = *req.Filter
		if err := validateFilterObject(f); err != nil {
			return contracts.SavedFilter{}, err
		}
	}
	// Relative and calendar presets are stored as presets so they stay relative when reused.
	if f.TimePreset != "" && f.TimePreset != "custom" {
		f.Since, f.Until = nil, nil
	}
	f.Limit, f.Offset, f.AfterID = 0, 0, 0
	return contracts.SavedFilter{
		Name:        strings.TrimSpace(req.Name),
		Description: strings.TrimSpace(req.Description),
		Scope:       strings.TrimSpace(req.Scope),
		Shared:      req.Shared,
		IsDefault:   req.IsDefault,
		Filter:      f,
	}, nil
}

func validateFilterObject(f contracts.QueryFilter) error {
	bad := func(kind string, v any) error { return fmt.Errorf("%w: unsupported %s %v", errBadFilter, kind, v) }
	for _, v := range f.ActorTypes {
		if !v.IsValid() {
			return bad("actor type", v)
		}
	}
	for _, v := range f.Protocols {
		if !v.IsValid() {
			return bad("protocol", v)
		}
	}
	for _, v := range f.Operations {
		if !v.IsValid() {
			return bad("operation", v)
		}
	}
	for _, v := range f.Outcomes {
		if !v.IsValid() {
			return bad("outcome", v)
		}
	}
	for _, v := range f.Severities {
		if !v.IsValid() {
			return bad("severity", v)
		}
	}
	for _, v := range f.AlertStatuses {
		if !v.IsValid() {
			return bad("alert status", v)
		}
	}
	if f.MinSeverity != "" && !f.MinSeverity.IsValid() {
		return bad("severity", f.MinSeverity)
	}
	if f.EventPhase != "" && !f.EventPhase.IsValid() {
		return bad("event phase", f.EventPhase)
	}
	if f.ObjectType != "" && !f.ObjectType.IsValid() {
		return bad("object type", f.ObjectType)
	}
	if f.EventCategory != "" && !core.IsValidEventCategory(f.EventCategory) {
		return bad("event category", f.EventCategory)
	}
	if f.TimePreset != "" && f.TimePreset != "custom" && !core.IsValidTimePreset(f.TimePreset) {
		return bad("time preset", f.TimePreset)
	}
	if f.Timezone != "" {
		if _, err := time.LoadLocation(f.Timezone); err != nil {
			return bad("timezone", f.Timezone)
		}
	}
	if err := core.ValidateQueryFilter(f); err != nil {
		return fmt.Errorf("%w: %v", errBadFilter, err)
	}
	return nil
}

func (s *Server) handleAPIListFilters(c *gin.Context) {
	sess := getSession(c)
	list, err := s.store.ListSavedFilters(c.Request.Context(), sess.Username)
	if err != nil {
		writeStoreError(c, err)
		return
	}
	scope := strings.TrimSpace(c.Query("scope"))
	out := make([]contracts.SavedFilter, 0, len(list))
	for _, sf := range list {
		if scope == "" || sf.Scope == scope {
			out = append(out, sf)
		}
	}
	c.JSON(http.StatusOK, out)
}

func (s *Server) handleAPIGetFilter(c *gin.Context) {
	sess := getSession(c)
	sf, err := s.store.GetSavedFilter(c.Request.Context(), c.Param("id"), sess.Username, sess.Role == contracts.RoleAdministrator)
	if err != nil {
		writeStoreError(c, err)
		return
	}
	c.JSON(http.StatusOK, sf)
}

func (s *Server) readSavedFilterBody(c *gin.Context) (contracts.SavedFilter, bool) {
	var req savedFilterRequest
	if err := json.NewDecoder(io.LimitReader(c.Request.Body, 64<<10)).Decode(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid saved filter JSON"})
		return contracts.SavedFilter{}, false
	}
	sf, err := savedFilterFromRequest(req)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return sf, false
	}
	if sf.Shared && getSession(c).Role != contracts.RoleAdministrator {
		c.JSON(http.StatusForbidden, gin.H{"error": "only administrators may share saved filters"})
		return sf, false
	}
	return sf, true
}

func (s *Server) handleAPICreateFilter(c *gin.Context) {
	sf, ok := s.readSavedFilterBody(c)
	if !ok {
		return
	}
	sess := getSession(c)
	saved, err := s.store.CreateSavedFilter(c.Request.Context(), sf, sess.Username, sess.Role == contracts.RoleAdministrator)
	if err != nil {
		s.audit(c, "FILTER_CREATE", sf.Name, "", err.Error(), "FAILED")
		if errors.Is(err, core.ErrForbidden) || errors.Is(err, core.ErrNotFound) {
			writeStoreError(c, err)
			return
		}
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	s.audit(c, "FILTER_CREATE", saved.FilterID, "", fmt.Sprintf("name=%q scope=%s shared=%t default=%t", saved.Name, saved.Scope, saved.Shared, saved.IsDefault), "SUCCESS")
	c.JSON(http.StatusCreated, saved)
}

func (s *Server) handleAPIUpdateFilter(c *gin.Context) {
	sf, ok := s.readSavedFilterBody(c)
	if !ok {
		return
	}
	sf.FilterID = c.Param("id")
	sess := getSession(c)
	saved, err := s.store.UpdateSavedFilter(c.Request.Context(), sf, sess.Username, sess.Role == contracts.RoleAdministrator)
	if err != nil {
		s.audit(c, "FILTER_UPDATE", sf.FilterID, "", err.Error(), "FAILED")
		if errors.Is(err, core.ErrForbidden) || errors.Is(err, core.ErrNotFound) {
			writeStoreError(c, err)
			return
		}
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	s.audit(c, "FILTER_UPDATE", saved.FilterID, "", fmt.Sprintf("name=%q scope=%s shared=%t default=%t", saved.Name, saved.Scope, saved.Shared, saved.IsDefault), "SUCCESS")
	c.JSON(http.StatusOK, saved)
}

func (s *Server) handleAPIDeleteFilter(c *gin.Context) {
	sess := getSession(c)
	id := c.Param("id")
	if err := s.store.DeleteSavedFilter(c.Request.Context(), id, sess.Username, sess.Role == contracts.RoleAdministrator); err != nil {
		s.audit(c, "FILTER_DELETE", id, "", err.Error(), "FAILED")
		writeStoreError(c, err)
		return
	}
	s.audit(c, "FILTER_DELETE", id, "", "", "SUCCESS")
	c.JSON(http.StatusOK, gin.H{"deleted": true})
}

// ---- Alert rules -------------------------------------------------------------------------------

func (s *Server) handleAPIListRules(c *gin.Context) {
	rules, err := s.store.ListAlertRules(c.Request.Context())
	if err != nil {
		writeStoreError(c, err)
		return
	}
	c.JSON(http.StatusOK, rules)
}

func (s *Server) handleAPIGetRule(c *gin.Context) {
	r, err := s.store.GetAlertRule(c.Request.Context(), c.Param("id"))
	if err != nil {
		writeStoreError(c, err)
		return
	}
	c.JSON(http.StatusOK, r)
}

// reloadRulesOnService asks the privileged service to rebuild its policy from SQLite. The UI never
// sends rule content over IPC; the service reads what was persisted.
func (s *Server) reloadRulesOnService(ctx context.Context) gin.H {
	resp, err := s.callIPC(ctx, contracts.ControlRequest{Action: "ReloadAlertRules"})
	if err != nil || !resp.OK {
		return gin.H{"applied": false, "error": errString(err, resp.Error), "note": "rule saved; the monitoring service applies it when it next connects or restarts"}
	}
	var payload map[string]any
	_ = json.Unmarshal(resp.Payload, &payload)
	return gin.H{"applied": true, "service": payload}
}

func (s *Server) saveRule(c *gin.Context, ruleID string) {
	var r contracts.ConfigurableAlertRule
	if err := json.NewDecoder(io.LimitReader(c.Request.Body, 256<<10)).Decode(&r); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid alert rule JSON: " + err.Error()})
		return
	}
	r.RuleID = ruleID
	action := "ALERT_RULE_CREATE"
	before := ""
	if ruleID != "" {
		action = "ALERT_RULE_UPDATE"
		cur, err := s.store.GetAlertRule(c.Request.Context(), ruleID)
		if err != nil {
			writeStoreError(c, err)
			return
		}
		raw, _ := json.Marshal(cur)
		before = string(raw)
	}
	saved, err := s.store.SaveAlertRule(c.Request.Context(), r, getSession(c).Username)
	if err != nil {
		s.audit(c, action, r.Name, before, err.Error(), "FAILED")
		if errors.Is(err, core.ErrNotFound) {
			writeStoreError(c, err)
			return
		}
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	raw, _ := json.Marshal(saved)
	s.audit(c, action, saved.RuleID, before, string(raw), "SUCCESS")
	status := http.StatusOK
	if ruleID == "" {
		status = http.StatusCreated
	}
	c.JSON(status, gin.H{"rule": saved, "reload": s.reloadRulesOnService(c.Request.Context())})
}

func (s *Server) handleAPICreateRule(c *gin.Context) { s.saveRule(c, "") }

func (s *Server) handleAPIUpdateRule(c *gin.Context) { s.saveRule(c, c.Param("id")) }

func (s *Server) handleAPIDeleteRule(c *gin.Context) {
	id := c.Param("id")
	if err := s.store.DeleteAlertRule(c.Request.Context(), id); err != nil {
		s.audit(c, "ALERT_RULE_DELETE", id, "", err.Error(), "FAILED")
		writeStoreError(c, err)
		return
	}
	s.audit(c, "ALERT_RULE_DELETE", id, "", "", "SUCCESS")
	c.JSON(http.StatusOK, gin.H{"deleted": true, "reload": s.reloadRulesOnService(c.Request.Context())})
}
