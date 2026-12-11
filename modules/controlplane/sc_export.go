package controlplane

import (
	"bytes"
	"context"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/fswatch-agent/contracts"
	"github.com/fswatch-agent/core"
	"github.com/gin-gonic/gin"
)

// exportChunk is the page size used to walk a view for export; core.MaxExportRows bounds the total.
const exportChunk = 1000

// exportTable is a view rendered for export: headers and string cells for CSV/PDF, and the typed
// records for JSON.
type exportTable struct {
	Title     string
	Headers   []string
	Rows      [][]string
	Records   []any
	Truncated bool
}

type exportView struct {
	title   string
	headers []string
	// page returns up to f.Limit records at f.Offset, each as (record, cells).
	page func(ctx context.Context, f contracts.QueryFilter) ([]any, [][]string, error)
}

func fmtTime(t time.Time, loc *time.Location) string {
	if t.IsZero() {
		return ""
	}
	return t.In(loc).Format("2006-01-02 15:04:05 MST")
}

func fmtTimePtr(t *time.Time, loc *time.Location) string {
	if t == nil {
		return ""
	}
	return fmtTime(*t, loc)
}

func u32(v uint32) string {
	if v == 0 {
		return ""
	}
	return strconv.FormatUint(uint64(v), 10)
}

func (s *Server) exportViews(loc *time.Location, kinds []contracts.SystemChangeKind) map[string]exportView {
	return map[string]exportView{
		"events": {
			title:   "Filesystem Activity",
			headers: []string{"seq", "timestamp_utc", "timestamp_local", "host", "os", "username", "actor_type", "process", "pid", "service", "remote_ip", "protocol", "operation", "path", "phase", "outcome", "severity", "confidence", "event_id", "correlation_id"},
			page: func(ctx context.Context, f contracts.QueryFilter) ([]any, [][]string, error) {
				rows, err := s.store.QueryEventsLimited(ctx, f, exportChunk)
				recs, cells := make([]any, 0, len(rows)), make([][]string, 0, len(rows))
				for _, r := range rows {
					ev := r.Event
					recs = append(recs, r)
					cells = append(cells, []string{strconv.FormatInt(r.SeqID, 10), ev.AttemptTimestamp.UTC().Format(time.RFC3339Nano), fmtTime(ev.AttemptTimestamp, loc),
						ev.HostID, ev.OS, ev.Actor.Username, string(ev.Actor.Type), ev.Process.Executable, u32(ev.Process.PID), ev.Actor.ServiceIdentity,
						ev.Session.RemoteIP, string(ev.Session.Protocol), string(ev.Operation), ev.CurrentPath, string(ev.EventPhase), string(ev.Outcome),
						string(ev.Severity), string(ev.AttributionConfidence), ev.EventID, ev.CorrelationID})
				}
				return recs, cells, err
			},
		},
		"attempts": {
			title:   "Access Attempts",
			headers: []string{"seq", "timestamp_utc", "timestamp_local", "host", "username", "process", "pid", "operation", "path", "attempt_outcome", "result", "result_outcome", "result_time_local", "remote_ip", "correlation_id"},
			page: func(ctx context.Context, f contracts.QueryFilter) ([]any, [][]string, error) {
				rows, err := s.store.QueryAccessAttempts(ctx, f)
				recs, cells := make([]any, 0, len(rows)), make([][]string, 0, len(rows))
				for _, r := range rows {
					ev := r.Attempt
					recs = append(recs, r)
					cells = append(cells, []string{strconv.FormatInt(r.SeqID, 10), ev.AttemptTimestamp.UTC().Format(time.RFC3339Nano), fmtTime(ev.AttemptTimestamp, loc),
						ev.HostID, ev.Actor.Username, ev.Process.Executable, u32(ev.Process.PID), string(ev.Operation), ev.CurrentPath, string(ev.Outcome),
						r.ResultStatus, string(r.ResultOutcome), fmtTimePtr(r.ResultTimestamp, loc), ev.Session.RemoteIP, ev.CorrelationID})
				}
				return recs, cells, err
			},
		},
		"alerts": {
			title:   "Security Alerts",
			headers: []string{"created_utc", "created_local", "alert_id", "rule", "severity", "status", "assigned_to", "host", "os", "actor", "remote_ip", "operation", "outcome", "path", "grouped_count", "delivery", "summary"},
			page: func(ctx context.Context, f contracts.QueryFilter) ([]any, [][]string, error) {
				rows, err := s.store.QueryAlertsLimited(ctx, f, exportChunk)
				recs, cells := make([]any, 0, len(rows)), make([][]string, 0, len(rows))
				for _, a := range rows {
					recs = append(recs, a)
					cells = append(cells, []string{a.CreatedAt.UTC().Format(time.RFC3339Nano), fmtTime(a.CreatedAt, loc), a.AlertID, a.RuleName, string(a.Severity), string(a.Status),
						a.AssignedTo, a.HostID, a.OS, a.Actor, a.RemoteIP, string(a.Operation), string(a.Outcome), a.Path, strconv.Itoa(a.GroupedCount),
						a.DeliveryChan + ":" + a.DeliveryStatus, a.Summary})
				}
				return recs, cells, err
			},
		},
		"alert_history": {
			title:   "Alert History",
			headers: []string{"seq", "time_utc", "time_local", "alert_id", "rule", "severity", "from", "to", "changed_by", "assigned_to", "reason", "path"},
			page: func(ctx context.Context, f contracts.QueryFilter) ([]any, [][]string, error) {
				rows, err := s.store.QueryAlertHistory(ctx, f)
				recs, cells := make([]any, 0, len(rows)), make([][]string, 0, len(rows))
				for _, h := range rows {
					recs = append(recs, h)
					cells = append(cells, []string{strconv.FormatInt(h.SeqID, 10), h.CreatedAt.UTC().Format(time.RFC3339Nano), fmtTime(h.CreatedAt, loc), h.AlertID, h.RuleName,
						string(h.Severity), string(h.FromStatus), string(h.ToStatus), h.ChangedBy, h.AssignedTo, h.Reason, h.Path})
				}
				return recs, cells, err
			},
		},
		"sessions": {
			title:   "Remote Access Sessions",
			headers: []string{"login_username", "session_id", "remote_ip", "remote_port", "protocol", "host", "started_local", "start_source", "last_seen_local", "ended_local", "end_source", "status", "correlated", "processes", "events", "denied"},
			page: func(ctx context.Context, f contracts.QueryFilter) ([]any, [][]string, error) {
				rows, err := s.store.QueryRemoteSessions(ctx, f)
				recs, cells := make([]any, 0, len(rows)), make([][]string, 0, len(rows))
				for _, r := range rows {
					port := ""
					if r.RemotePort > 0 {
						port = strconv.Itoa(int(r.RemotePort))
					}
					recs = append(recs, r)
					cells = append(cells, []string{r.LoginUsername, r.SessionID, r.RemoteIP, port, string(r.Protocol), r.HostID, fmtTime(r.StartedAt, loc), r.StartSource,
						fmtTime(r.LastSeenAt, loc), fmtTimePtr(r.EndedAt, loc), r.EndSource, r.Status, strconv.FormatBool(r.Correlated),
						strconv.FormatInt(r.ProcessCount, 10), strconv.FormatInt(r.EventCount, 10), strconv.FormatInt(r.DeniedCount, 10)})
				}
				return recs, cells, err
			},
		},
		"principals": {
			title:   "User & Application Activity",
			headers: []string{"username", "actor_type", "service", "executable", "pid", "host", "files", "dirs", "reads", "writes", "creates", "deletes", "perm_changes", "owner_changes", "failed", "denied", "sessions", "last_activity_local"},
			page: func(ctx context.Context, f contracts.QueryFilter) ([]any, [][]string, error) {
				rows, err := s.store.QueryPrincipalActivity(ctx, f)
				recs, cells := make([]any, 0, len(rows)), make([][]string, 0, len(rows))
				n := func(v int64) string { return strconv.FormatInt(v, 10) }
				for _, r := range rows {
					recs = append(recs, r)
					cells = append(cells, []string{r.Username, string(r.ActorType), r.ServiceName, r.Executable, u32(r.PID), r.HostID, n(r.FilesAccessed), n(r.DirsAccessed),
						n(r.ReadOps), n(r.WriteOps), n(r.CreateOps), n(r.DeleteOps), n(r.PermChanges), n(r.OwnerChanges), n(r.FailedOps), n(r.DeniedOps),
						n(r.SessionCount), fmtTime(r.LastActivityAt, loc)})
				}
				return recs, cells, err
			},
		},
		"system_changes": {
			title:   "System Changes",
			headers: []string{"time_utc", "time_local", "kind", "category", "severity", "host", "os", "username", "process", "pid", "operation", "outcome", "path", "summary", "source_ref"},
			page: func(ctx context.Context, f contracts.QueryFilter) ([]any, [][]string, error) {
				rows, err := s.store.QuerySystemChanges(ctx, f, kinds)
				recs, cells := make([]any, 0, len(rows)), make([][]string, 0, len(rows))
				for _, r := range rows {
					recs = append(recs, r)
					cells = append(cells, []string{r.Timestamp.UTC().Format(time.RFC3339Nano), fmtTime(r.Timestamp, loc), string(r.Kind), r.Category, string(r.Severity), r.HostID, r.OS,
						r.Username, r.Process, u32(r.PID), r.Operation, r.Outcome, r.Path, r.Summary, r.SourceRef})
				}
				return recs, cells, err
			},
		},
	}
}

// collectExport walks the view in pages, stopping at core.MaxExportRows.
func collectExport(ctx context.Context, v exportView, f contracts.QueryFilter) (exportTable, error) {
	t := exportTable{Title: v.title, Headers: v.headers}
	f.Offset, f.AfterID, f.Desc = 0, 0, true
	for len(t.Rows) < core.MaxExportRows {
		f.Limit = min(exportChunk, core.MaxExportRows-len(t.Rows)+1)
		recs, cells, err := v.page(ctx, f)
		if err != nil {
			return t, err
		}
		t.Records = append(t.Records, recs...)
		t.Rows = append(t.Rows, cells...)
		if len(recs) < f.Limit {
			break
		}
		f.Offset += len(recs)
	}
	if len(t.Rows) > core.MaxExportRows {
		t.Rows, t.Records, t.Truncated = t.Rows[:core.MaxExportRows], t.Records[:core.MaxExportRows], true
	}
	return t, nil
}

// csvSafe neutralizes spreadsheet formula injection in exported cells.
func csvSafe(v string) string {
	if v != "" && strings.ContainsRune("=+-@\t\r", rune(v[0])) {
		return "'" + v
	}
	return v
}

// handleAPIExport exports the active filter's results for one view. RBAC: operator+ (routed),
// bounded to core.MaxExportRows, saved filters resolved with the caller's visibility, and every
// export (successful or not) is written to the audit history.
func (s *Server) handleAPIExport(c *gin.Context) {
	view := strings.TrimSpace(c.Query("view"))
	if view == "" {
		view = c.PostForm("view")
	}
	format := strings.ToLower(strings.TrimSpace(c.Query("format")))
	if format == "" {
		format = strings.ToLower(c.PostForm("format"))
	}
	if format != "csv" && format != "json" && format != "pdf" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "format must be csv, json or pdf"})
		return
	}
	f, ok := s.filterOr400(c)
	if !ok {
		return
	}
	kinds, err := parseSystemChangeKinds(c)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	loc := time.UTC
	if f.Timezone != "" {
		if l, err := time.LoadLocation(f.Timezone); err == nil {
			loc = l
		}
	}
	v, known := s.exportViews(loc, kinds)[view]
	if !known {
		c.JSON(http.StatusBadRequest, gin.H{"error": "unknown export view"})
		return
	}
	filterDesc := filterQueryString(c.Request.URL.Query(), "view", "format")

	ctx, cancel := context.WithTimeout(c.Request.Context(), 60*time.Second)
	defer cancel()
	tbl, err := collectExport(ctx, v, f)
	if err != nil {
		s.audit(c, "EXPORT", view, "", fmt.Sprintf("format=%s error=%v filter=%s", format, err, filterDesc), "FAILED")
		writeStoreError(c, err)
		return
	}
	sess := getSession(c)
	generated := time.Now().UTC()
	var body []byte
	var ctype string
	switch format {
	case "csv":
		var buf bytes.Buffer
		cw := csv.NewWriter(&buf)
		_ = cw.Write(tbl.Headers)
		for _, r := range tbl.Rows {
			safe := make([]string, len(r))
			for i, v := range r {
				safe[i] = csvSafe(v)
			}
			_ = cw.Write(safe)
		}
		cw.Flush()
		body, ctype = buf.Bytes(), "text/csv; charset=utf-8"
	case "json":
		records := tbl.Records
		if records == nil {
			records = []any{}
		}
		body, _ = json.MarshalIndent(gin.H{
			"view": view, "title": tbl.Title, "generated_at": generated, "generated_by": sess.Username,
			"timezone": loc.String(), "filter": f, "row_count": len(records), "truncated": tbl.Truncated,
			"max_rows": core.MaxExportRows, "rows": records,
		}, "", "  ")
		ctype = "application/json; charset=utf-8"
	case "pdf":
		meta := []string{
			fmt.Sprintf("Generated %s by %s (%s)", fmtTime(generated, loc), sess.Username, sess.Role),
			fmt.Sprintf("Rows: %d%s   Timezone: %s", len(tbl.Rows), map[bool]string{true: fmt.Sprintf(" (truncated at %d)", core.MaxExportRows), false: ""}[tbl.Truncated], loc.String()),
			"Filter: " + orDash(filterDesc),
		}
		body, ctype = renderPDFReport("fswatch-agent - "+tbl.Title, meta, tbl.Headers, tbl.Rows), "application/pdf"
	}
	s.audit(c, "EXPORT", view, "", fmt.Sprintf("format=%s rows=%d truncated=%t filter=%s", format, len(tbl.Rows), tbl.Truncated, filterDesc), "SUCCESS")
	name := fmt.Sprintf("fswatch-%s-%s.%s", view, generated.Format("20060102-150405"), format)
	c.Header("Content-Disposition", `attachment; filename="`+name+`"`)
	c.Header("X-Export-Rows", strconv.Itoa(len(tbl.Rows)))
	c.Header("X-Export-Truncated", strconv.FormatBool(tbl.Truncated))
	c.Data(http.StatusOK, ctype, body)
}

func orDash(s string) string {
	if s == "" {
		return "(none)"
	}
	return s
}
