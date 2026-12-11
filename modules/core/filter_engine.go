package core

import (
	"errors"
	"strconv"
	"strings"
	"time"

	"github.com/fswatch-agent/contracts"
)

// This file is the single reusable filtering engine shared by every Security Center view
// (Security Alerts, Live Activity, Access Attempts, Remote Sessions, User & Application Activity,
// System Changes, Saved Filters, SSE streams and Export). All values are bound as SQL parameters;
// user input is never concatenated into SQL text, and LIKE wildcards in input are escaped.

// ErrFileHashNotCollected is returned when a filter requests file content hashes, which no
// collector in this build records. The filter is rejected instead of silently matching nothing.
var ErrFileHashNotCollected = errors.New("file content hashes are not collected by this agent build; use executable_hash for process image hashes")

// ValidateQueryFilter rejects filter values the engine cannot evaluate truthfully.
func ValidateQueryFilter(f contracts.QueryFilter) error {
	if strings.TrimSpace(f.FileHash) != "" {
		return ErrFileHashNotCollected
	}
	if l := strings.TrimSpace(f.Logic); l != "" && !strings.EqualFold(l, "AND") && !strings.EqualFold(l, "OR") {
		return errors.New("logic must be AND or OR")
	}
	if f.Since != nil && f.Until != nil && f.Until.Before(*f.Since) {
		return errors.New("until must not be before since")
	}
	if f.MinFileSize != nil && f.MaxFileSize != nil && *f.MaxFileSize < *f.MinFileSize {
		return errors.New("max_file_size must not be smaller than min_file_size")
	}
	return nil
}

// ResolveTimeRange converts relative presets (5m..30d, today, yesterday) or explicit UTC timestamps
// into normalized UTC [since, until] bounds without duplicating time parsing across pages.
// "today"/"yesterday" are UTC calendar days unless the caller already resolved them to explicit
// bounds in the presentation timezone (the API does this when a timezone is supplied).
func ResolveTimeRange(f contracts.QueryFilter, now time.Time) (since, until *time.Time) {
	now = now.UTC()
	if f.Since != nil {
		t := f.Since.UTC()
		since = &t
	}
	if f.Until != nil {
		t := f.Until.UTC()
		until = &t
	}
	if since != nil || f.TimePreset == "" || f.TimePreset == "custom" {
		return since, until
	}
	rel := func(d time.Duration) *time.Time {
		t := now.Add(-d)
		return &t
	}
	switch strings.ToLower(strings.TrimSpace(f.TimePreset)) {
	case "5m":
		since = rel(5 * time.Minute)
	case "15m":
		since = rel(15 * time.Minute)
	case "1h":
		since = rel(time.Hour)
	case "6h":
		since = rel(6 * time.Hour)
	case "12h":
		since = rel(12 * time.Hour)
	case "24h":
		since = rel(24 * time.Hour)
	case "7d":
		since = rel(7 * 24 * time.Hour)
	case "30d":
		since = rel(30 * 24 * time.Hour)
	case "today":
		y, m, d := now.Date()
		t := time.Date(y, m, d, 0, 0, 0, 0, time.UTC)
		since = &t
	case "yesterday":
		y, m, d := now.Add(-24 * time.Hour).Date()
		t0 := time.Date(y, m, d, 0, 0, 0, 0, time.UTC)
		t1 := t0.Add(24*time.Hour - time.Nanosecond)
		since = &t0
		if until == nil {
			until = &t1
		}
	}
	return since, until
}

// IsValidTimePreset reports whether p is a supported relative time preset.
func IsValidTimePreset(p string) bool {
	switch strings.ToLower(strings.TrimSpace(p)) {
	case "", "5m", "15m", "1h", "6h", "12h", "24h", "7d", "30d", "today", "yesterday", "custom":
		return true
	}
	return false
}

// SanitizeLimit bounds query result sets to prevent unbounded memory/SQL scans.
func SanitizeLimit(limit, defLimit, maxLimit int) int {
	if limit <= 0 {
		return defLimit
	}
	if limit > maxLimit {
		return maxLimit
	}
	return limit
}

// predicateBuilder accumulates parameterized predicates.
type predicateBuilder struct {
	preds []string
	args  []any
}

func (b *predicateBuilder) add(sql string, args ...any) {
	if sql == "" {
		return
	}
	b.preds = append(b.preds, sql)
	b.args = append(b.args, args...)
}

func (b *predicateBuilder) contains(col, val string) {
	if val = strings.TrimSpace(val); val != "" {
		b.add(col+` LIKE ? ESCAPE '!'`, "%"+escapeLike(val)+"%")
	}
}

func (b *predicateBuilder) eq(col, val string) {
	if val = strings.TrimSpace(val); val != "" {
		b.add(col+` = ?`, val)
	}
}

func (b *predicateBuilder) eqFold(col, val string) {
	if val = strings.TrimSpace(val); val != "" {
		b.add(col+` = ? COLLATE NOCASE`, val)
	}
}

func (b *predicateBuilder) intEq(col, raw string) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return
	}
	n, err := strconv.ParseInt(raw, 10, 64)
	if err != nil {
		// Non-numeric input for a numeric filter can never match; keep the result truthful.
		b.add(`0 = 1`)
		return
	}
	b.add(col+` = ?`, n)
}

func (b *predicateBuilder) prefix(col, val string) {
	if val = strings.TrimSpace(val); val != "" {
		clause, args := sqlPrefixClause(col, []string{val})
		b.add(clause, args...)
	}
}

func (b *predicateBuilder) in(col string, vals []string) {
	if len(vals) == 0 {
		return
	}
	ph, vs := inStrings(vals)
	b.add(col+` IN (`+ph+`)`, vs...)
}

func (b *predicateBuilder) remoteIP(col, ip string) {
	ip = strings.TrimSpace(ip)
	if ip == "" {
		return
	}
	if IsIPOrCIDR(ip) {
		b.add(`fsw_ip_match(`+col+`, ?) = 1`, ip)
		return
	}
	// Partial address text (e.g. "10.0.") keeps a literal prefix search.
	b.add(col+` LIKE ? ESCAPE '!'`, escapeLike(ip)+"%")
}

func (b *predicateBuilder) ipVersion(col, v string) {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "ipv4":
		b.add(`(` + col + ` LIKE '%.%' AND ` + col + ` NOT LIKE '%:%')`)
	case "ipv6":
		b.add(`(` + col + ` LIKE '%:%' AND ` + col + ` NOT LIKE '::ffff:%.%')`)
	}
}

func (b *predicateBuilder) join(logic string) (string, []any) {
	if len(b.preds) == 0 {
		return "", nil
	}
	joiner := " AND "
	if strings.EqualFold(strings.TrimSpace(logic), "OR") {
		joiner = " OR "
	}
	return "(" + strings.Join(b.preds, joiner) + ")", b.args
}

// eventPredicates builds every non-time predicate against the normalized event join
// (events e, actors a, processes p, sessions s). skipAlertNative omits predicates that alerts
// evaluate on their own columns, so BuildAlertWhere can reuse the remainder inside EXISTS.
func eventPredicates(f contracts.QueryFilter, skipAlertNative bool) *predicateBuilder {
	b := &predicateBuilder{}

	// User filters
	if !skipAlertNative {
		b.contains("a.username", f.Username)
	}
	b.intEq("a.uid", f.UID)
	b.intEq("a.gid", f.GID)
	b.eqFold("a.windows_sid", f.WindowsSID)
	b.in("a.actor_type", enumStrs(f.ActorTypes))
	b.eq("e.actor_id", f.ActorKey)

	// Process filters
	if v := strings.TrimSpace(f.ProcessName); v != "" {
		like := "%" + escapeLike(v) + "%"
		b.add(`(p.executable LIKE ? ESCAPE '!' OR p.command_line LIKE ? ESCAPE '!' OR a.service_identity LIKE ? ESCAPE '!')`, like, like, like)
	}
	b.intEq("p.pid", f.PID)
	b.intEq("p.ppid", f.PPID)
	b.contains("p.executable", f.Executable)
	b.eqFold("p.executable_sha256", f.ExecutableHash)
	b.contains("p.signing_id", f.SigningID)
	b.contains("a.service_identity", f.ServiceName)
	b.eq("a.actor_type", f.ApplicationType)
	b.eq("e.process_id", f.ProcessKey)

	// Remote connection filters
	if !skipAlertNative {
		b.remoteIP("s.remote_ip", f.RemoteIP)
		b.ipVersion("s.remote_ip", f.IPVersion)
	}
	b.intEq("s.remote_port", f.RemotePort)
	if len(f.Protocols) > 0 {
		ph, vs := inStrings(enumStrs(f.Protocols))
		b.add(`(s.protocol IN (`+ph+`) OR a.auth_type IN (`+ph+`))`, append(append([]any{}, vs...), vs...)...)
	}
	if v := strings.ToUpper(strings.TrimSpace(f.AuthService)); v != "" {
		b.add(`(a.auth_type = ? OR s.protocol = ?)`, v, v)
	}
	b.eq("s.session_id", f.SessionID)
	b.eq("e.session_row_id", f.SessionKey)
	switch strings.ToLower(strings.TrimSpace(f.Origin)) {
	case "remote":
		b.add(`(s.correlated = 1 AND s.remote_ip <> '')`)
	case "local":
		b.add(`(s.remote_ip = '' AND s.protocol NOT IN ('SSH','RDP','SMB','VPN','REMOTE_MGMT') AND a.actor_type <> 'UNKNOWN')`)
	case "unknown":
		// Remote protocol claimed without correlated IP evidence, or no attribution at all.
		b.add(`((s.remote_ip = '' AND s.protocol IN ('SSH','RDP','SMB','VPN','REMOTE_MGMT')) OR (s.remote_ip = '' AND a.actor_type = 'UNKNOWN') OR s.protocol = 'UNKNOWN')`)
	}

	// System filters
	if !skipAlertNative {
		b.eqFold("e.host_id", f.HostID)
		b.eqFold("e.os", f.OS)
	}
	b.eq("e.agent_id", f.AgentID)
	b.contains("e.os_version", f.OSVersion)
	b.contains("e.kernel_version", f.KernelVersion)
	b.contains("e.source_backend", f.SourceBackend)
	b.eqFold("e.filesystem_type", f.FileSystem)
	b.eq("e.volume_id", f.VolumeID)
	b.prefix("e.mount_point", f.MountPoint)

	// Filesystem filters
	b.prefix("e.protected_root", f.ProtectedRoot)
	if !skipAlertNative {
		b.prefix("e.current_path", f.Directory)
		b.prefix("e.current_path", f.PathPrefix)
		b.contains("e.current_path", f.PathContains)
	}
	if ext := strings.ToLower(strings.TrimPrefix(strings.TrimSpace(f.FileExtension), ".")); ext != "" {
		b.add(`e.file_extension = ?`, ext)
	}
	if f.ObjectType != "" {
		b.eq("e.object_type", string(f.ObjectType))
	}
	if f.MinFileSize != nil {
		b.add(`e.file_size >= ?`, *f.MinFileSize)
	}
	if f.MaxFileSize != nil {
		b.add(`(e.file_size >= 0 AND e.file_size <= ?)`, *f.MaxFileSize)
	}

	// Operation, phase, category, outcome, severity, identifiers, free-text search
	if !skipAlertNative {
		b.in("e.operation", enumStrs(f.Operations))
	}
	if f.EventPhase != "" {
		b.eq("e.event_phase", string(f.EventPhase))
	}
	if clause, args := eventCategorySQL(f.EventCategory); clause != "" {
		b.add(clause, args...)
	}
	if !skipAlertNative {
		b.in("e.outcome", enumStrs(f.Outcomes))
		b.in("e.severity", enumStrs(f.Severities))
		if f.MinSeverity != "" {
			b.in("e.severity", severitiesAtOrAbove(f.MinSeverity))
		}
		b.eq("e.correlation_id", f.CorrelationID)
	}
	b.eq("e.event_id", f.EventID)
	if q := strings.TrimSpace(f.Search); q != "" && !skipAlertNative {
		like := "%" + escapeLike(q) + "%"
		b.add(`(e.current_path LIKE ? ESCAPE '!' OR a.username LIKE ? ESCAPE '!' OR p.executable LIKE ? ESCAPE '!' OR e.operation LIKE ? ESCAPE '!' OR s.remote_ip LIKE ? ESCAPE '!' OR e.denial_reason LIKE ? ESCAPE '!' OR a.service_identity LIKE ? ESCAPE '!')`,
			like, like, like, like, like, like, like)
	}
	return b
}

// BuildEventWhere builds a strictly parameterized SQL WHERE fragment & args slice shared by all
// event-driven endpoints. Predicate clauses join using f.Logic ("OR" or default "AND") inside
// parentheses, while time-window and keyset-cursor constraints always intersect with AND so
// OR logic can never widen a query beyond its time bounds.
func BuildEventWhere(f contracts.QueryFilter, now time.Time) (whereSQL string, args []any) {
	var clauses []string
	if predSQL, predArgs := eventPredicates(f, false).join(f.Logic); predSQL != "" {
		clauses = append(clauses, predSQL)
		args = append(args, predArgs...)
	}
	if f.AfterID > 0 {
		clauses = append(clauses, `e.id > ?`)
		args = append(args, f.AfterID)
	}
	since, until := ResolveTimeRange(f, now)
	if since != nil {
		clauses = append(clauses, `e.attempt_timestamp >= ?`)
		args = append(args, since.Format(time.RFC3339Nano))
	}
	if until != nil {
		clauses = append(clauses, `e.attempt_timestamp <= ?`)
		args = append(args, until.Format(time.RFC3339Nano))
	}
	if len(clauses) == 0 {
		return "1=1", nil
	}
	return strings.Join(clauses, " AND "), args
}

// BuildAlertWhere builds parameterized predicates against the alerts table (alias al). Fields
// stored on alerts are evaluated directly; event-only fields (process, UID, SID, protocol,
// session, backend, filesystem...) reuse eventPredicates inside an EXISTS over the alert's linked
// events, so alert and event filtering share one implementation.
func BuildAlertWhere(f contracts.QueryFilter, now time.Time) (whereSQL string, args []any) {
	b := &predicateBuilder{}
	b.contains("al.actor", f.Username)
	b.remoteIP("al.remote_ip", f.RemoteIP)
	b.ipVersion("al.remote_ip", f.IPVersion)
	b.eqFold("al.host_id", f.HostID)
	b.eqFold("al.os", f.OS)
	b.prefix("al.path", f.Directory)
	b.prefix("al.path", f.PathPrefix)
	b.contains("al.path", f.PathContains)
	b.in("al.operation", enumStrs(f.Operations))
	b.in("al.outcome", enumStrs(f.Outcomes))
	b.in("al.severity", enumStrs(f.Severities))
	if f.MinSeverity != "" {
		b.in("al.severity", severitiesAtOrAbove(f.MinSeverity))
	}
	b.in("COALESCE(al.status,'NEW')", enumStrs(f.AlertStatuses))
	b.contains("al.rule_name", f.RuleName)
	b.eq("al.correlation_id", f.CorrelationID)
	if q := strings.TrimSpace(f.Search); q != "" {
		like := "%" + escapeLike(q) + "%"
		b.add(`(al.summary LIKE ? ESCAPE '!' OR al.path LIKE ? ESCAPE '!' OR al.actor LIKE ? ESCAPE '!' OR al.rule_name LIKE ? ESCAPE '!' OR al.alert_id = ?)`,
			like, like, like, like, q)
	}

	// Remaining event-level predicates are evaluated against the alert's own evidence events.
	evPreds := eventPredicates(f, true)
	if evSQL, evArgs := evPreds.join(f.Logic); evSQL != "" {
		b.add(`EXISTS (SELECT 1 FROM json_each(al.event_ids_json) j
			JOIN events e ON e.event_id = j.value
			JOIN actors a ON e.actor_id = a.actor_id
			JOIN processes p ON e.process_id = p.process_id
			JOIN sessions s ON e.session_row_id = s.session_row_id
			WHERE `+evSQL+`)`, evArgs...)
	}

	var clauses []string
	if predSQL, predArgs := b.join(f.Logic); predSQL != "" {
		clauses = append(clauses, predSQL)
		args = append(args, predArgs...)
	}
	since, until := ResolveTimeRange(f, now)
	if since != nil {
		clauses = append(clauses, `al.created_at >= ?`)
		args = append(args, since.Format(time.RFC3339Nano))
	}
	if until != nil {
		clauses = append(clauses, `al.created_at <= ?`)
		args = append(args, until.Format(time.RFC3339Nano))
	}
	if len(clauses) == 0 {
		return "1=1", nil
	}
	return strings.Join(clauses, " AND "), args
}

// EventCategories lists the supported event category filter values with display labels.
func EventCategories() [][2]string {
	return [][2]string{
		{"attempt", "Access attempt"},
		{"result", "Access result"},
		{"mod", "Filesystem modification"},
		{"file_create", "File creation"},
		{"file_delete", "File deletion"},
		{"folder_create", "Folder creation"},
		{"folder_delete", "Folder deletion"},
		{"perm", "Permission change"},
		{"owner", "Ownership change"},
		{"system_config", "System configuration change"},
		{"system_file", "System file change"},
		{"exec_change", "Executable change"},
		{"gap", "Monitoring gap (reconciliation)"},
		{"collector_failure", "Collector failure"},
		{"admin_config", "Administrative configuration change"},
	}
}

// eventCategorySQL maps a category to a predicate over stored events. Categories that are not
// represented by filesystem events (collector failures, administrative changes) return a
// predicate matching nothing; those records are served by the System Changes view.
func eventCategorySQL(cat string) (string, []any) {
	opsIn := func(ops []contracts.Operation) (string, []any) {
		ph, vs := inStrings(enumStrs(ops))
		return `e.operation IN (` + ph + `)`, vs
	}
	switch strings.ToLower(strings.TrimSpace(cat)) {
	case "":
		return "", nil
	case "attempt":
		return `e.event_phase = 'ATTEMPT'`, nil
	case "result":
		return `e.event_phase = 'RESULT'`, nil
	case "mod", "modification":
		return opsIn(modificationOperations)
	case "create":
		return opsIn([]contracts.Operation{contracts.OpFileCreate, contracts.OpDirectoryCreate, contracts.OpSymlinkCreate, contracts.OpHardlinkCreate})
	case "file_create":
		return `(e.operation = 'FILE_CREATE')`, nil
	case "folder_create":
		return `(e.operation = 'DIRECTORY_CREATE' OR (e.operation = 'FILE_CREATE' AND e.object_type = 'DIRECTORY'))`, nil
	case "delete":
		return opsIn([]contracts.Operation{contracts.OpFileDelete, contracts.OpDirectoryDelete})
	case "file_delete":
		return `(e.operation = 'FILE_DELETE' AND e.object_type <> 'DIRECTORY')`, nil
	case "folder_delete":
		return `(e.operation = 'DIRECTORY_DELETE' OR (e.operation = 'FILE_DELETE' AND e.object_type = 'DIRECTORY'))`, nil
	case "perm", "permission":
		return opsIn([]contracts.Operation{contracts.OpPermissionChange, contracts.OpACLChange, contracts.OpGroupChange, contracts.OpFileAttributeChange})
	case "owner", "ownership":
		return `e.operation = 'OWNER_CHANGE'`, nil
	case "system_config", "config", "system":
		opSQL, opArgs := opsIn(modificationOperations)
		pSQL, pArgs := sqlPrefixClause("e.current_path", systemConfigPrefixes)
		return "(" + opSQL + " AND " + pSQL + ")", append(opArgs, pArgs...)
	case "system_file":
		opSQL, opArgs := opsIn(modificationOperations)
		pSQL, pArgs := sqlPrefixClause("e.current_path", systemPathPrefixes)
		return "(" + opSQL + " AND " + pSQL + ")", append(opArgs, pArgs...)
	case "exec_change":
		opSQL, opArgs := opsIn(replacementOperations)
		extPH, extArgs := inStrings(executableExtensions)
		pSQL, pArgs := sqlPrefixClause("e.current_path", binaryDirPrefixes)
		args := append(append(opArgs, extArgs...), pArgs...)
		return "(" + opSQL + " AND (e.file_extension IN (" + extPH + ") OR " + pSQL + "))", args
	case "gap", "monitoring_gap":
		// Events recovered by reconciliation after a coverage gap.
		return `e.event_phase = 'RECONCILIATION'`, nil
	case "collector_failure", "admin_config":
		return `0 = 1`, nil
	default:
		return `0 = 1`, nil
	}
}

// IsValidEventCategory reports whether cat is a supported category value.
func IsValidEventCategory(cat string) bool {
	cat = strings.ToLower(strings.TrimSpace(cat))
	if cat == "" {
		return true
	}
	for _, c := range EventCategories() {
		if c[0] == cat {
			return true
		}
	}
	switch cat {
	case "create", "delete", "modification", "permission", "ownership", "config", "system", "monitoring_gap":
		return true
	}
	return false
}

func severitiesAtOrAbove(min contracts.Severity) []string {
	rank := min.Rank()
	var out []string
	for _, s := range contracts.AllSeverities() {
		if s.Rank() >= rank && rank > 0 {
			out = append(out, string(s))
		}
	}
	if len(out) == 0 {
		return []string{"__none__"}
	}
	return out
}

func inStrings(vals []string) (string, []any) {
	ph := make([]string, len(vals))
	args := make([]any, len(vals))
	for i, v := range vals {
		ph[i] = "?"
		args[i] = v
	}
	return strings.Join(ph, ","), args
}

// enumStrs converts a slice of string-backed enums to []string.
func enumStrs[T ~string](in []T) []string {
	out := make([]string, len(in))
	for i, v := range in {
		out[i] = string(v)
	}
	return out
}
