package core

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/fswatch-agent/contracts"
	"github.com/google/uuid"
)

// Security Center persistence: alert workflow, investigation queries, saved filters and
// administrator-configured alert rules. Every query is built by the shared filter engine
// (filter_engine.go) and is bounded by explicit limits.

var (
	// ErrNotFound reports a missing alert, rule or saved filter.
	ErrNotFound = errors.New("not found")
	// ErrInvalidTransition reports an alert lifecycle move the workflow does not permit
	// (including a concurrent administrator having already changed the alert).
	ErrInvalidTransition = errors.New("invalid alert status transition")
	// ErrForbidden reports an ownership violation (e.g. editing another user's private filter).
	ErrForbidden = errors.New("forbidden")
)

// Query bounds shared by API handlers and exports.
const (
	DefaultPageSize  = 100
	MaxPageSize      = 1000
	MaxExportRows    = 10000
	maxDetailEvents  = 200
	maxReplayPerPoll = 200
)

func seedSecurityCenterDefaults(db *sql.DB) error {
	now := time.Now().UTC().Format(time.RFC3339Nano)

	predefined := []struct {
		id, name, scope string
		filter          contracts.QueryFilter
	}{
		{"predef-critical-alerts", "All Critical Alerts", "alerts", contracts.QueryFilter{Severities: []contracts.Severity{contracts.SeverityCritical}}},
		{"predef-denied-attempts", "Denied Access Attempts", "attempts", contracts.QueryFilter{EventPhase: contracts.PhaseAttempt, Outcomes: []contracts.Outcome{contracts.OutcomeDenied}}},
		{"predef-remote-ssh", "Remote SSH Activity", "events", contracts.QueryFilter{Protocols: []contracts.AuthType{contracts.AuthSSH}, Origin: "remote"}},
		{"predef-rdp-changes", "RDP File Changes", "events", contracts.QueryFilter{Protocols: []contracts.AuthType{contracts.AuthRDP}, EventCategory: "mod"}},
		{"predef-smb-access", "SMB Access", "events", contracts.QueryFilter{Protocols: []contracts.AuthType{contracts.AuthSMB}}},
		{"predef-owner-changes", "Ownership Changes", "events", contracts.QueryFilter{Operations: []contracts.Operation{contracts.OpOwnerChange}}},
		{"predef-perm-changes", "Permission Changes", "events", contracts.QueryFilter{Operations: []contracts.Operation{contracts.OpPermissionChange, contracts.OpACLChange, contracts.OpGroupChange}}},
		{"predef-deleted-files", "Deleted Files", "events", contracts.QueryFilter{Operations: []contracts.Operation{contracts.OpFileDelete, contracts.OpDirectoryDelete}}},
		{"predef-exec-changes", "Executable Changes", "events", contracts.QueryFilter{EventCategory: "exec_change"}},
		{"predef-unknown-actors", "Unknown Actors", "events", contracts.QueryFilter{ActorTypes: []contracts.ActorType{contracts.ActorUnknown}}},
		{"predef-monitoring-gaps", "Monitoring Gaps", "system_changes", contracts.QueryFilter{EventCategory: "gap"}},
	}
	for _, pf := range predefined {
		raw, _ := json.Marshal(pf.filter)
		if _, err := db.Exec(`
			INSERT INTO saved_filters (
				filter_id, name, owner, shared, is_default, built_in, scope, filter_json, created_at, updated_at
			) VALUES (?,?,?,?,?,?,?,?,?,?)
			ON CONFLICT(filter_id) DO UPDATE SET name=excluded.name, scope=excluded.scope, filter_json=excluded.filter_json
			WHERE saved_filters.built_in = 1`,
			pf.id, pf.name, "system", 1, 0, 1, pf.scope, string(raw), now, now,
		); err != nil {
			return fmt.Errorf("seed predefined filter %s: %w", pf.id, err)
		}
	}

	for _, r := range builtInAlertRules() {
		raw, _ := json.Marshal(r.AlertRuleConfig)
		// Built-ins are inserted once; administrator edits (enable/disable/tuning) are preserved.
		// Rows from pre-release drafts without criteria JSON are repaired.
		if _, err := db.Exec(`
			INSERT INTO alert_rules (
				rule_id, name, description, severity, enabled, built_in, rule_json,
				suppress_duration_sec, created_by, created_at, updated_at
			) VALUES (?,?,?,?,?,1,?,?,?,?,?)
			ON CONFLICT(rule_id) DO UPDATE SET rule_json=excluded.rule_json, description=excluded.description
			WHERE alert_rules.rule_json = '{}'`,
			r.RuleID, r.Name, r.Description, string(r.Severity), boolInt(r.Enabled), string(raw),
			r.SuppressDurationSec, "system", now, now,
		); err != nil {
			return fmt.Errorf("seed alert rule %s: %w", r.RuleID, err)
		}
	}
	return nil
}

// builtInAlertRules returns the default detection rules. Classification lives here, in the common
// core policy layer, never in platform collectors. Administrators may disable or tune them.
func builtInAlertRules() []contracts.ConfigurableAlertRule {
	mk := func(id, name, desc string, sev contracts.Severity, enabled bool, cfg contracts.AlertRuleConfig) contracts.ConfigurableAlertRule {
		cfg.RuleID, cfg.Name, cfg.Severity, cfg.Enabled = id, name, sev, enabled
		if cfg.GroupWindowSec == 0 {
			cfg.GroupWindowSec = 5
		}
		if cfg.DedupWindowSec == 0 {
			cfg.DedupWindowSec = 60
		}
		if cfg.RateLimitPerMin == 0 {
			cfg.RateLimitPerMin = 60
		}
		return contracts.ConfigurableAlertRule{AlertRuleConfig: cfg, Description: desc, BuiltIn: true}
	}
	minute := contracts.Duration{Duration: time.Minute}
	denied := []contracts.Outcome{contracts.OutcomeDenied, contracts.OutcomeFailed}
	mods := modificationOperations
	return []contracts.ConfigurableAlertRule{
		// CRITICAL
		mk("builtin-crit-denied-system", "Unauthorized access attempt to sensitive system files",
			"Denied or failed access attempts against sensitive system configuration and credential stores", contracts.SeverityCritical, true,
			contracts.AlertRuleConfig{Detection: contracts.DetectSystemFileChange, Outcomes: denied,
				PathPrefixes: []string{"/etc/shadow", "/etc/gshadow", "/etc/sudoers", "/etc/sudoers.d", "/etc/pam.d", `C:\Windows\System32\config`, "/private/etc/sudoers", "/Library/Keychains"}}),
		mk("builtin-crit-denied-keys", "Denied access to protected private keys",
			"Denied or failed access to SSH host keys, TLS private keys and keychains", contracts.SeverityCritical, true,
			contracts.AlertRuleConfig{Outcomes: denied,
				PathPrefixes: []string{"/etc/ssh", "/etc/ssl/private", "/etc/pki/tls/private", "/root/.ssh", "/Library/Keychains", `C:\ProgramData\Microsoft\Crypto`, `C:\ProgramData\ssh`}}),
		mk("builtin-crit-owner-change", "Unexpected owner change",
			"Ownership changes on monitored files (successful or attempted)", contracts.SeverityCritical, true,
			contracts.AlertRuleConfig{Operations: []contracts.Operation{contracts.OpOwnerChange}}),
		mk("builtin-crit-acl-change", "Unauthorized ACL modification",
			"ACL modifications on monitored files (successful or attempted)", contracts.SeverityCritical, true,
			contracts.AlertRuleConfig{Operations: []contracts.Operation{contracts.OpACLChange}}),
		mk("builtin-crit-exec-replace", "Executable replacement",
			"Executable files written, truncated, renamed, moved or linked over", contracts.SeverityCritical, true,
			contracts.AlertRuleConfig{Detection: contracts.DetectExecutableReplacement}),
		mk("builtin-crit-tamper", "Monitoring service tampering",
			"Modification of the agent's own state directory, database, configuration or executable by another process", contracts.SeverityCritical, true,
			contracts.AlertRuleConfig{Detection: contracts.DetectMonitoringTamper}),
		// HIGH
		mk("builtin-high-repeated-denied", "Repeated failed access",
			"Five or more denied/failed attempts by the same actor and process within one minute", contracts.SeverityHigh, true,
			contracts.AlertRuleConfig{Outcomes: denied, FrequencyThreshold: 5, FrequencyWindow: minute}),
		mk("builtin-high-remote-mod", "Unexpected remote modification",
			"Content, name or security changes performed from a correlated remote session", contracts.SeverityHigh, true,
			contracts.AlertRuleConfig{Operations: mods, UnexpectedRemote: true}),
		mk("builtin-high-unexpected-delete", "Unexpected deletion",
			"File or folder deletion by a remote or unattributed actor", contracts.SeverityHigh, true,
			contracts.AlertRuleConfig{Operations: []contracts.Operation{contracts.OpFileDelete, contracts.OpDirectoryDelete},
				ActorTypes: []contracts.ActorType{contracts.ActorRemoteUser, contracts.ActorUnknown}}),
		mk("builtin-high-bulk-changes", "Bulk file changes",
			"50 or more writes/creates/renames by the same actor and process within one minute", contracts.SeverityHigh, true,
			contracts.AlertRuleConfig{Operations: []contracts.Operation{contracts.OpFileWrite, contracts.OpFileCreate, contracts.OpFileRename, contracts.OpFileMove, contracts.OpFileTruncate},
				FrequencyThreshold: 50, FrequencyWindow: minute}),
		mk("builtin-high-mass-delete", "Mass deletions",
			"25 or more deletions by the same actor and process within one minute", contracts.SeverityHigh, true,
			contracts.AlertRuleConfig{Operations: []contracts.Operation{contracts.OpFileDelete, contracts.OpDirectoryDelete},
				FrequencyThreshold: 25, FrequencyWindow: minute}),
		mk("builtin-high-service-mod", "Unexpected service modification",
			"Service accounts modifying system files", contracts.SeverityHigh, true,
			contracts.AlertRuleConfig{Detection: contracts.DetectSystemFileChange, ActorTypes: []contracts.ActorType{contracts.ActorServiceAccount}}),
		// MEDIUM
		mk("builtin-med-app-mod", "Unexpected application modification",
			"Applications (non-interactive processes) modifying protected files", contracts.SeverityMedium, true,
			contracts.AlertRuleConfig{Operations: []contracts.Operation{contracts.OpFileWrite, contracts.OpFileTruncate, contracts.OpFileDelete, contracts.OpFileRename},
				ActorTypes: []contracts.ActorType{contracts.ActorApplication}}),
		mk("builtin-med-unusual-session", "Access from an unusual session",
			"First observed combination of user, remote IP and protocol with correlated session evidence", contracts.SeverityMedium, true,
			contracts.AlertRuleConfig{Detection: contracts.DetectFirstSeenRemoteOrigin}),
		mk("builtin-med-repeated-dir-denied", "Repeated failed directory access",
			"Five or more denied directory listing/traversal attempts within one minute", contracts.SeverityMedium, true,
			contracts.AlertRuleConfig{Operations: []contracts.Operation{contracts.OpDirectoryList, contracts.OpDirectoryTraverse},
				Outcomes: denied, FrequencyThreshold: 5, FrequencyWindow: minute}),
		mk("builtin-med-perm-change", "Permission or attribute modification",
			"chmod / attribute changes on monitored files", contracts.SeverityMedium, true,
			contracts.AlertRuleConfig{Operations: []contracts.Operation{contracts.OpPermissionChange, contracts.OpGroupChange, contracts.OpFileAttributeChange}}),
		// LOW / INFO (disabled by default to avoid noise)
		mk("builtin-low-file-mod", "Ordinary configured file modifications",
			"Low-severity tracking of successful modifications within protected roots", contracts.SeverityLow, false,
			contracts.AlertRuleConfig{Operations: []contracts.Operation{contracts.OpFileWrite, contracts.OpFileCreate, contracts.OpFileRename},
				Outcomes: []contracts.Outcome{contracts.OutcomeAllowed, contracts.OutcomeCompleted}}),
		mk("builtin-info-activity", "Informational activity",
			"Informational record of read/open activity on protected roots", contracts.SeverityInfo, false,
			contracts.AlertRuleConfig{Operations: []contracts.Operation{contracts.OpFileOpen, contracts.OpFileRead},
				Outcomes: []contracts.Outcome{contracts.OutcomeAllowed, contracts.OutcomeCompleted}}),
	}
}

// ---------------------------------------------------------------------------------------------
// Events
// ---------------------------------------------------------------------------------------------

const eventSelectCols = `e.id, e.event_id, e.correlation_id, e.agent_id, e.host_id, e.os, e.boot_id, e.source_backend, e.source_event_id,
	e.event_phase, e.operation, e.object_type, e.object_id, e.volume_id, e.current_path, e.old_path, e.new_path,
	e.requested_access_json, a.actor_type, a.username, a.uid, a.gid, a.euid, a.egid, a.windows_sid, a.service_identity, a.auth_type,
	p.pid, p.ppid, p.start_time, p.executable, p.executable_sha256, p.command_line, p.signing_id, p.team_id, p.signed, p.signature_status,
	s.session_id, s.logon_id, s.terminal, s.protocol, s.remote_ip, s.remote_port, s.login_username, s.auth_time, s.correlated,
	e.attempted, e.outcome, e.native_status_system, e.native_status_code, e.native_status_name, e.native_status_raw,
	e.denial_reason, e.attempt_timestamp, e.result_timestamp, e.collection_timestamp, e.ingestion_timestamp,
	e.attribution_confidence, e.observed_directly, e.notes,
	e.severity, e.protected_root, e.filesystem_type, e.mount_point, e.os_version, e.kernel_version,
	e.process_id, e.actor_id, e.session_row_id`

const eventJoins = ` FROM events e
	JOIN actors a ON e.actor_id = a.actor_id
	JOIN processes p ON e.process_id = p.process_id
	JOIN sessions s ON e.session_row_id = s.session_row_id `

func scanEventRow(sc interface{ Scan(dest ...any) error }) (EventRow, error) {
	var (
		row                                                       EventRow
		ev                                                        contracts.Event
		srcEvID, objID, volID, oldP, newP, reqJSON                sql.NullString
		actorType, uname, sid, svcID, authType                    sql.NullString
		procStart, exe, sha, cmdLine, signID, teamID, sigStatus   sql.NullString
		sessID, logonID, term, proto, remIP, logUser, authTime    sql.NullString
		sysName, stName, stRaw, denyReason, notes, resTS          sql.NullString
		sysStatus                                                 sql.NullString
		uidVal, gidVal, euidVal, egidVal, remPort, stCode, signed sql.NullInt64
		attTS, colTS, ingTS                                       string
		sessCorr, attempted, obsDir                               int
		sev, root, fsType, mount, osVer, kernVer                  sql.NullString
		pid, ppid                                                 int64
	)
	if err := sc.Scan(
		&row.SeqID, &ev.EventID, &ev.CorrelationID, &ev.AgentID, &ev.HostID, &ev.OS, &ev.BootID,
		&ev.SourceBackend, &srcEvID, &ev.EventPhase, &ev.Operation, &ev.ObjectType,
		&objID, &volID, &ev.CurrentPath, &oldP, &newP, &reqJSON,
		&actorType, &uname, &uidVal, &gidVal, &euidVal, &egidVal, &sid, &svcID, &authType,
		&pid, &ppid, &procStart, &exe, &sha, &cmdLine, &signID, &teamID, &signed, &sigStatus,
		&sessID, &logonID, &term, &proto, &remIP, &remPort, &logUser, &authTime, &sessCorr,
		&attempted, &ev.Outcome, &sysStatus, &stCode, &stName, &stRaw,
		&denyReason, &attTS, &resTS, &colTS, &ingTS,
		&ev.AttributionConfidence, &obsDir, &notes,
		&sev, &root, &fsType, &mount, &osVer, &kernVer,
		&row.ProcessKey, &row.ActorKey, &row.SessionKey,
	); err != nil {
		return row, err
	}
	_ = sysName
	ev.SourceEventID = srcEvID.String
	ev.ObjectID = objID.String
	ev.VolumeID = volID.String
	ev.OldPath = oldP.String
	ev.NewPath = newP.String
	if reqJSON.String != "" && reqJSON.String != "null" {
		_ = json.Unmarshal([]byte(reqJSON.String), &ev.RequestedAccess)
	}
	ev.Actor.Type = contracts.ActorType(actorType.String)
	ev.Actor.Username = uname.String
	ev.Actor.UID = u32Ptr(uidVal)
	ev.Actor.GID = u32Ptr(gidVal)
	ev.Actor.EffectiveUID = u32Ptr(euidVal)
	ev.Actor.EffectiveGID = u32Ptr(egidVal)
	ev.Actor.WindowsSID = sid.String
	ev.Actor.ServiceIdentity = svcID.String
	ev.Actor.AuthType = contracts.AuthType(authType.String)
	ev.Process.PID = uint32(pid)
	ev.Process.PPID = uint32(ppid)
	ev.Process.StartTime = parseTS(procStart.String)
	ev.Process.Executable = exe.String
	ev.Process.ExecutableSHA256 = sha.String
	ev.Process.CommandLine = cmdLine.String
	ev.Process.SigningID = signID.String
	ev.Process.TeamID = teamID.String
	ev.Process.Signed = signed.Int64 != 0
	ev.Process.SignatureStatus = sigStatus.String
	ev.Session.SessionID = sessID.String
	ev.Session.LogonID = logonID.String
	ev.Session.Terminal = term.String
	ev.Session.Protocol = contracts.AuthType(proto.String)
	ev.Session.RemoteIP = remIP.String
	ev.Session.RemotePort = uint16(remPort.Int64)
	ev.Session.LoginUsername = logUser.String
	ev.Session.AuthTime = parseTS(authTime.String)
	ev.Session.Correlated = sessCorr != 0
	ev.Attempted = attempted != 0
	ev.NativeStatus.System = sysStatus.String
	ev.NativeStatus.Code = stCode.Int64
	ev.NativeStatus.Name = stName.String
	ev.NativeStatus.Raw = stRaw.String
	ev.DenialReason = denyReason.String
	ev.AttemptTimestamp = parseTS(attTS)
	if resTS.Valid && resTS.String != "" {
		t := parseTS(resTS.String)
		ev.ResultTimestamp = &t
	}
	ev.CollectionTimestamp = parseTS(colTS)
	ev.IngestionTimestamp = parseTS(ingTS)
	ev.ObservedDirectly = obsDir != 0
	ev.Notes = notes.String
	ev.Severity = contracts.Severity(sev.String)
	ev.ProtectedRoot = root.String
	ev.FileSystemType = fsType.String
	ev.MountPoint = mount.String
	ev.OSVersion = osVer.String
	ev.KernelVersion = kernVer.String
	row.Event = ev
	return row, nil
}

func u32Ptr(v sql.NullInt64) *uint32 {
	if !v.Valid || v.Int64 < 0 {
		return nil
	}
	u := uint32(v.Int64)
	return &u
}

func parseTS(s string) time.Time {
	if s == "" {
		return time.Time{}
	}
	t, err := time.Parse(time.RFC3339Nano, s)
	if err != nil {
		return time.Time{}
	}
	return t
}

// QueryEventsByFilter retrieves stored events using the shared parameterized filter engine
// (page size bounded by MaxPageSize).
func (s *Store) QueryEventsByFilter(ctx context.Context, f contracts.QueryFilter) ([]EventRow, error) {
	return s.QueryEventsLimited(ctx, f, MaxPageSize)
}

// QueryEventsLimited retrieves filtered events with an explicit upper bound (exports use MaxExportRows).
func (s *Store) QueryEventsLimited(ctx context.Context, f contracts.QueryFilter, maxRows int) ([]EventRow, error) {
	whereSQL, args := BuildEventWhere(f, time.Now().UTC())
	limit := SanitizeLimit(f.Limit, DefaultPageSize, maxRows)
	offset := max(f.Offset, 0)
	orderDir := "ASC"
	if f.Desc && f.AfterID == 0 {
		orderDir = "DESC"
	}
	q := `SELECT ` + eventSelectCols + eventJoins + ` WHERE ` + whereSQL +
		` ORDER BY e.id ` + orderDir + ` LIMIT ? OFFSET ?`
	args = append(args, limit, offset)
	rows, err := s.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]EventRow, 0, min(limit, 256))
	for rows.Next() {
		r, err := scanEventRow(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// MaxEventSeq returns the highest stored event sequence (events.id).
func (s *Store) MaxEventSeq(ctx context.Context) int64 {
	var seq sql.NullInt64
	_ = s.db.QueryRowContext(ctx, `SELECT MAX(id) FROM events`).Scan(&seq)
	return seq.Int64
}

// ---------------------------------------------------------------------------------------------
// Access attempts
// ---------------------------------------------------------------------------------------------

// QueryAccessAttempts lists ATTEMPT-phase events with their correlated RESULT (same CorrelationID).
// Attempts are recorded regardless of final outcome; a missing result is reported as such.
func (s *Store) QueryAccessAttempts(ctx context.Context, f contracts.QueryFilter) ([]contracts.AccessAttemptView, error) {
	// The page scope (ATTEMPT phase) always intersects with AND, so OR filter logic can never
	// widen this view to non-attempt events.
	whereSQL, args := BuildEventWhere(f, time.Now().UTC())
	limit := SanitizeLimit(f.Limit, DefaultPageSize, MaxPageSize)
	q := `SELECT ` + eventSelectCols + `,
		(SELECT r.event_id || '|' || r.outcome || '|' || COALESCE(r.result_timestamp, r.attempt_timestamp)
		   FROM events r WHERE r.correlation_id = e.correlation_id AND r.event_phase = 'RESULT'
		   ORDER BY r.id DESC LIMIT 1)` + eventJoins + ` WHERE e.event_phase = 'ATTEMPT' AND (` + whereSQL + `) ORDER BY e.id DESC LIMIT ? OFFSET ?`
	args = append(args, limit, max(f.Offset, 0))
	rows, err := s.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []contracts.AccessAttemptView
	for rows.Next() {
		var res sql.NullString
		var row EventRow
		var scanErr error
		row, scanErr = scanEventRowWithExtra(rows, &res)
		if scanErr != nil {
			return nil, scanErr
		}
		v := contracts.AccessAttemptView{SeqID: row.SeqID, Attempt: row.Event, ResultStatus: "NO RESULT OBSERVED"}
		if res.Valid && res.String != "" {
			parts := strings.SplitN(res.String, "|", 3)
			if len(parts) == 3 {
				v.ResultObserved = true
				v.ResultEventID = parts[0]
				v.ResultOutcome = contracts.Outcome(parts[1])
				if t := parseTS(parts[2]); !t.IsZero() {
					v.ResultTimestamp = &t
				}
				v.ResultStatus = parts[1]
			}
		}
		out = append(out, v)
	}
	return out, rows.Err()
}

// scanEventRowWithExtra scans the standard event columns followed by one extra column.
func scanEventRowWithExtra(rows *sql.Rows, extra any) (EventRow, error) {
	var row EventRow
	scanner := scanFunc(func(dest ...any) error {
		return rows.Scan(append(dest, extra)...)
	})
	row, err := scanEventRow(scanner)
	return row, err
}

type scanFunc func(dest ...any) error

func (f scanFunc) Scan(dest ...any) error { return f(dest...) }

// ---------------------------------------------------------------------------------------------
// Alerts
// ---------------------------------------------------------------------------------------------

const alertSelectCols = `al.rowid, al.alert_id, al.rule_name, al.alert_category, al.severity, al.created_at,
	COALESCE(al.correlation_id,''), al.event_ids_json, al.grouped_count, al.summary, al.path,
	al.operation, al.outcome, al.actor, COALESCE(al.remote_ip,''), COALESCE(al.host_id,''), COALESCE(al.os,''),
	COALESCE(al.rule_id,''), COALESCE(al.status,'NEW'), COALESCE(al.assigned_to,''), al.suppress_until,
	COALESCE(al.reopened_count,0), COALESCE(NULLIF(al.updated_at,''), al.created_at),
	COALESCE((SELECT d.channel FROM notification_deliveries d WHERE d.alert_id = al.alert_id ORDER BY d.updated_at DESC LIMIT 1), 'in_app'),
	COALESCE((SELECT d.status FROM notification_deliveries d WHERE d.alert_id = al.alert_id ORDER BY d.updated_at DESC LIMIT 1), 'RECORDED')`

func scanAlertWorkflowItem(sc interface{ Scan(dest ...any) error }) (contracts.AlertWorkflowItem, error) {
	var item contracts.AlertWorkflowItem
	var created, idsJSON, updated string
	var suppressStr sql.NullString
	if err := sc.Scan(
		&item.SeqID, &item.AlertID, &item.RuleName, &item.Category, &item.Severity, &created,
		&item.CorrelationID, &idsJSON, &item.GroupedCount, &item.Summary, &item.Path,
		&item.Operation, &item.Outcome, &item.Actor, &item.RemoteIP, &item.HostID, &item.OS,
		&item.RuleID, &item.Status, &item.AssignedTo, &suppressStr, &item.ReopenedCount, &updated,
		&item.DeliveryChan, &item.DeliveryStatus,
	); err != nil {
		return item, err
	}
	item.CreatedAt = parseTS(created)
	item.UpdatedAt = parseTS(updated)
	_ = json.Unmarshal([]byte(idsJSON), &item.EventIDs)
	if suppressStr.Valid && suppressStr.String != "" {
		t := parseTS(suppressStr.String)
		item.SuppressUntil = &t
	}
	if !item.Status.IsValid() {
		item.Status = contracts.AlertStatusNew
	}
	return item, nil
}

// QueryAlertsByFilter returns filtered alerts (newest first) with workflow state and delivery status.
func (s *Store) QueryAlertsByFilter(ctx context.Context, f contracts.QueryFilter) ([]contracts.AlertWorkflowItem, error) {
	return s.QueryAlertsLimited(ctx, f, MaxPageSize)
}

// QueryAlertsLimited returns filtered alerts with an explicit upper bound.
func (s *Store) QueryAlertsLimited(ctx context.Context, f contracts.QueryFilter, maxRows int) ([]contracts.AlertWorkflowItem, error) {
	whereSQL, args := BuildAlertWhere(f, time.Now().UTC())
	limit := SanitizeLimit(f.Limit, DefaultPageSize, maxRows)
	q := `SELECT ` + alertSelectCols + ` FROM alerts al WHERE ` + whereSQL + ` ORDER BY al.rowid DESC LIMIT ? OFFSET ?`
	args = append(args, limit, max(f.Offset, 0))
	rows, err := s.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []contracts.AlertWorkflowItem
	for rows.Next() {
		item, err := scanAlertWorkflowItem(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, item)
	}
	return out, rows.Err()
}

// GetAlert returns one alert with workflow state.
func (s *Store) GetAlert(ctx context.Context, alertID string) (contracts.AlertWorkflowItem, error) {
	item, err := scanAlertWorkflowItem(s.db.QueryRowContext(ctx, `SELECT `+alertSelectCols+` FROM alerts al WHERE al.alert_id = ?`, alertID))
	if errors.Is(err, sql.ErrNoRows) {
		return item, ErrNotFound
	}
	return item, err
}

// AlertStreamRow is one durable alert-stream entry: an alert lifecycle history row (creation or
// status change) with the alert's current state. SeqID is the alert_status_history rowid and is
// used as the SSE event id for Last-Event-ID replay.
type AlertStreamRow struct {
	SeqID      int64                           `json:"seq_id"`
	Transition contracts.AlertStatusTransition `json:"transition"`
	Alert      contracts.AlertWorkflowItem     `json:"alert"`
}

// QueryAlertStreamAfter returns alert lifecycle entries after seq, applying the shared alert filter
// so each SSE subscriber only receives alerts matching its active filter.
func (s *Store) QueryAlertStreamAfter(ctx context.Context, afterSeq int64, f contracts.QueryFilter, limit int) ([]AlertStreamRow, error) {
	limit = SanitizeLimit(limit, 50, maxReplayPerPoll)
	f.TimePreset, f.Since, f.Until = "", nil, nil // stream cursor replaces time bounds
	whereSQL, args := BuildAlertWhere(f, time.Now().UTC())
	q := `SELECT h.rowid, h.history_id, h.from_status, h.to_status, h.changed_by, h.assigned_to, h.reason, h.created_at, ` +
		alertSelectCols + ` FROM alert_status_history h JOIN alerts al ON al.alert_id = h.alert_id
		WHERE h.rowid > ? AND ` + whereSQL + ` ORDER BY h.rowid ASC LIMIT ?`
	allArgs := append([]any{afterSeq}, args...)
	allArgs = append(allArgs, limit)
	rows, err := s.db.QueryContext(ctx, q, allArgs...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []AlertStreamRow
	for rows.Next() {
		var r AlertStreamRow
		var ts string
		scanner := scanFunc(func(dest ...any) error {
			head := []any{&r.SeqID, &r.Transition.HistoryID, &r.Transition.FromStatus, &r.Transition.ToStatus,
				&r.Transition.ChangedBy, &r.Transition.AssignedTo, &r.Transition.Reason, &ts}
			return rows.Scan(append(head, dest...)...)
		})
		item, err := scanAlertWorkflowItem(scanner)
		if err != nil {
			return nil, err
		}
		r.Transition.AlertID = item.AlertID
		r.Transition.CreatedAt = parseTS(ts)
		r.Alert = item
		out = append(out, r)
	}
	return out, rows.Err()
}

// MaxAlertStreamSeq returns the highest alert lifecycle sequence for starting live tailing.
func (s *Store) MaxAlertStreamSeq(ctx context.Context) int64 {
	var seq sql.NullInt64
	_ = s.db.QueryRowContext(ctx, `SELECT MAX(rowid) FROM alert_status_history`).Scan(&seq)
	return seq.Int64
}

// GetAlertDetail fetches complete evidence for one alert: workflow state, linked events with
// before/after metadata, notes, lifecycle history, delivery attempts and evidence-based relations.
func (s *Store) GetAlertDetail(ctx context.Context, alertID string) (contracts.AlertDetailView, error) {
	var detail contracts.AlertDetailView
	al, err := s.GetAlert(ctx, alertID)
	if err != nil {
		return detail, err
	}
	detail.Alert = al

	seen := make(map[string]bool)
	var rows []EventRow
	ids := al.EventIDs
	if len(ids) > maxDetailEvents {
		ids = ids[:maxDetailEvents]
		detail.EvidenceTruncated = true
	}
	if len(ids) > 0 {
		ph, vs := inStrings(ids)
		r, err := s.db.QueryContext(ctx, `SELECT `+eventSelectCols+eventJoins+` WHERE e.event_id IN (`+ph+`) ORDER BY e.id ASC`, vs...)
		if err == nil {
			for r.Next() {
				if row, err := scanEventRow(r); err == nil {
					rows = append(rows, row)
				}
			}
			_ = r.Close()
		}
	}
	if al.CorrelationID != "" && len(rows) < maxDetailEvents {
		if more, err := s.QueryEventsByFilter(ctx, contracts.QueryFilter{CorrelationID: al.CorrelationID, Limit: 25}); err == nil {
			rows = append(rows, more...)
		}
	}
	for _, r := range rows {
		if seen[r.Event.EventID] {
			continue
		}
		seen[r.Event.EventID] = true
		ev := r.Event
		s.attachEventMetadata(ctx, &ev)
		detail.Events = append(detail.Events, ev)
	}
	detail.Related = s.relatedEvidence(ctx, al, rows)

	if nRows, err := s.db.QueryContext(ctx, `SELECT note_id, alert_id, author, note, created_at FROM alert_notes WHERE alert_id=? ORDER BY created_at DESC LIMIT 500`, alertID); err == nil {
		for nRows.Next() {
			var n contracts.AlertNote
			var ts string
			if nRows.Scan(&n.NoteID, &n.AlertID, &n.Author, &n.Body, &ts) == nil {
				n.CreatedAt = parseTS(ts)
				detail.Notes = append(detail.Notes, n)
			}
		}
		_ = nRows.Close()
	}
	if hRows, err := s.db.QueryContext(ctx, `SELECT history_id, alert_id, from_status, to_status, changed_by, assigned_to, reason, created_at FROM alert_status_history WHERE alert_id=? ORDER BY rowid ASC LIMIT 1000`, alertID); err == nil {
		for hRows.Next() {
			var h contracts.AlertStatusTransition
			var ts string
			if hRows.Scan(&h.HistoryID, &h.AlertID, &h.FromStatus, &h.ToStatus, &h.ChangedBy, &h.AssignedTo, &h.Reason, &ts) == nil {
				h.CreatedAt = parseTS(ts)
				detail.History = append(detail.History, h)
			}
		}
		_ = hRows.Close()
	}
	if dRows, err := s.db.QueryContext(ctx, `SELECT delivery_id, alert_id, channel, status, attempts, COALESCE(last_error,''), delivered_at, updated_at FROM notification_deliveries WHERE alert_id=? ORDER BY updated_at DESC`, alertID); err == nil {
		for dRows.Next() {
			var d contracts.DeliveryRecord
			var delTS sql.NullString
			var updTS string
			if dRows.Scan(&d.DeliveryID, &d.AlertID, &d.Channel, &d.Status, &d.Attempts, &d.LastError, &delTS, &updTS) == nil {
				if delTS.Valid && delTS.String != "" {
					t := parseTS(delTS.String)
					d.DeliveredAt = &t
				}
				d.UpdatedAt = parseTS(updTS)
				detail.Deliveries = append(detail.Deliveries, d)
			}
		}
		_ = dRows.Close()
	}
	return detail, nil
}

// relatedEvidence counts other recorded events sharing an identical normalized identity with the
// alert's evidence. Only exact key equality is used (never time proximity).
func (s *Store) relatedEvidence(ctx context.Context, al contracts.AlertWorkflowItem, rows []EventRow) []contracts.RelatedEvidence {
	var out []contracts.RelatedEvidence
	seen := map[string]bool{}
	add := func(rel, col, key, label, basis string) {
		if key == "" || seen[rel+key] {
			return
		}
		seen[rel+key] = true
		var n int64
		_ = s.db.QueryRowContext(ctx, `SELECT COUNT(1) FROM events WHERE `+col+` = ?`, key).Scan(&n)
		out = append(out, contracts.RelatedEvidence{Relation: rel, Key: key, Label: label, EventCount: n, Basis: basis})
	}
	add("same_correlation", "correlation_id", al.CorrelationID, al.CorrelationID,
		"Identical collector correlation ID (attempt and result of the same operation)")
	for _, r := range rows {
		if len(out) >= 16 {
			break
		}
		ev := r.Event
		add("same_process", "process_id", r.ProcessKey, fmt.Sprintf("pid %d %s", ev.Process.PID, ev.Process.Executable),
			"Identical process identity (PID, parent PID, start time, executable and hash)")
		add("same_actor", "actor_id", r.ActorKey, actorLabel(ev),
			"Identical actor identity (type, username, UID/GID or SID, service identity)")
		if ev.Session.Correlated || ev.Session.SessionID != "" || ev.Session.LogonID != "" {
			add("same_session", "session_row_id", r.SessionKey,
				strings.TrimSpace(fmt.Sprintf("%s %s %s", ev.Session.Protocol, ev.Session.SessionID, ev.Session.RemoteIP)),
				"Identical authenticated session record (session/logon ID, terminal, protocol, remote endpoint)")
		}
	}
	return out
}

const fileMetadataCols = `event_id, phase_role, COALESCE(size,0), COALESCE(mode,0), owner_uid, group_gid,
		       COALESCE(owner_sid,''), COALESCE(permissions,''), mod_time, change_time,
		       COALESCE(attributes,0), COALESCE(acl_hash,''), COALESCE(inode,0), COALESCE(device_id,0), COALESCE(file_index,''), COALESCE(usn,0)`

// scanFileMetadata reads rows selected with fileMetadataCols and hands each to apply.
func scanFileMetadata(rows *sql.Rows, apply func(eventID, role string, m *contracts.FileMetadata)) error {
	defer rows.Close()
	for rows.Next() {
		var eventID, role string
		var uid, gid sql.NullInt64
		var m contracts.FileMetadata
		var modNull, chgNull sql.NullString
		if err := rows.Scan(&eventID, &role, &m.Size, &m.Mode, &uid, &gid, &m.OwnerSID, &m.Permissions,
			&modNull, &chgNull, &m.Attributes, &m.ACLHash, &m.Inode, &m.DeviceID, &m.FileIndex, &m.USN); err != nil {
			return err
		}
		m.OwnerUID = u32Ptr(uid)
		m.GroupGID = u32Ptr(gid)
		m.ModTime = parseTS(modNull.String)
		m.ChangeTime = parseTS(chgNull.String)
		apply(eventID, role, &m)
	}
	return rows.Err()
}

func setFileMetadata(ev *contracts.Event, role string, m *contracts.FileMetadata) {
	if role == "before" {
		ev.BeforeMetadata = m
	} else {
		ev.AfterMetadata = m
	}
}

func (s *Store) attachEventMetadata(ctx context.Context, ev *contracts.Event) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+fileMetadataCols+` FROM file_metadata WHERE event_id=?`, ev.EventID)
	if err != nil {
		return
	}
	_ = scanFileMetadata(rows, func(_ string, role string, m *contracts.FileMetadata) { setFileMetadata(ev, role, m) })
}

// attachEventMetadataBatch loads before/after metadata for many events with bounded IN lookups.
// Unlike the best-effort single-event variant it reports errors, because a caller shipping events
// off the host must not silently send them without metadata that exists.
func (s *Store) attachEventMetadataBatch(ctx context.Context, evRows []EventRow) error {
	idx := make(map[string]*contracts.Event, len(evRows))
	ids := make([]any, 0, len(evRows))
	for i := range evRows {
		idx[evRows[i].Event.EventID] = &evRows[i].Event
		ids = append(ids, evRows[i].Event.EventID)
	}
	const chunk = 500
	for start := 0; start < len(ids); start += chunk {
		part := ids[start:min(start+chunk, len(ids))]
		ph := strings.TrimSuffix(strings.Repeat("?,", len(part)), ",")
		rows, err := s.db.QueryContext(ctx, `SELECT `+fileMetadataCols+` FROM file_metadata WHERE event_id IN (`+ph+`)`, part...)
		if err != nil {
			return fmt.Errorf("load file metadata: %w", err)
		}
		if err := scanFileMetadata(rows, func(eventID, role string, m *contracts.FileMetadata) {
			if ev := idx[eventID]; ev != nil {
				setFileMetadata(ev, role, m)
			}
		}); err != nil {
			return fmt.Errorf("scan file metadata: %w", err)
		}
	}
	return nil
}

// TransitionAlertStatus atomically validates and applies an alert lifecycle change, recording the
// transition (and optional note) in alert_status_history. The current status is read inside the
// same IMMEDIATE transaction, so concurrent administrators cannot apply conflicting transitions:
// the loser receives ErrInvalidTransition. Underlying events are never deleted.
func (s *Store) TransitionAlertStatus(ctx context.Context, alertID string, toStatus contracts.AlertStatus,
	actor, reason, note string, suppressFor time.Duration) (contracts.AlertWorkflowItem, error) {
	if !toStatus.IsValid() || toStatus == contracts.AlertStatusNew {
		return contracts.AlertWorkflowItem{}, fmt.Errorf("%w: target %q", ErrInvalidTransition, toStatus)
	}
	now := time.Now().UTC()
	nowStr := now.Format(time.RFC3339Nano)

	s.mu.Lock()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		s.mu.Unlock()
		return contracts.AlertWorkflowItem{}, err
	}
	err = func() error {
		var curStatusStr, assignee string
		var reopened int
		if err := tx.QueryRowContext(ctx, `SELECT COALESCE(status,'NEW'), COALESCE(assigned_to,''), COALESCE(reopened_count,0) FROM alerts WHERE alert_id=?`, alertID).
			Scan(&curStatusStr, &assignee, &reopened); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return ErrNotFound
			}
			return err
		}
		from := contracts.AlertStatus(curStatusStr)
		if !from.CanTransitionTo(toStatus) {
			return fmt.Errorf("%w: %s -> %s", ErrInvalidTransition, from, toStatus)
		}
		if toStatus == contracts.AlertStatusReopened {
			reopened++
		}
		var suppressVal any
		if toStatus == contracts.AlertStatusSuppressed {
			if suppressFor <= 0 {
				suppressFor = time.Hour
			}
			suppressVal = now.Add(suppressFor).Format(time.RFC3339Nano)
		}
		if _, err := tx.ExecContext(ctx, `UPDATE alerts SET status=?, suppress_until=?, reopened_count=?, updated_at=? WHERE alert_id=?`,
			string(toStatus), suppressVal, reopened, nowStr, alertID); err != nil {
			return err
		}
		if strings.TrimSpace(note) != "" {
			if _, err := tx.ExecContext(ctx, `INSERT INTO alert_notes (note_id, alert_id, author, note, created_at) VALUES (?,?,?,?,?)`,
				uuid.NewString(), alertID, actor, strings.TrimSpace(note), nowStr); err != nil {
				return err
			}
		}
		_, err := tx.ExecContext(ctx, `INSERT INTO alert_status_history (history_id, alert_id, from_status, to_status, changed_by, assigned_to, reason, created_at) VALUES (?,?,?,?,?,?,?,?)`,
			uuid.NewString(), alertID, string(from), string(toStatus), actor, assignee, reason, nowStr)
		return err
	}()
	if err == nil {
		err = tx.Commit()
	} else {
		_ = tx.Rollback()
	}
	s.mu.Unlock()
	if err != nil {
		return contracts.AlertWorkflowItem{}, err
	}
	return s.GetAlert(ctx, alertID)
}

// AssignAlert records an assignment (status unchanged) in alert_assignments and the lifecycle
// history. Resolved alerts must be reopened before reassignment.
func (s *Store) AssignAlert(ctx context.Context, alertID, assignee, actor, note string) (contracts.AlertWorkflowItem, error) {
	assignee = strings.TrimSpace(assignee)
	if assignee == "" {
		return contracts.AlertWorkflowItem{}, errors.New("assignee is required")
	}
	nowStr := time.Now().UTC().Format(time.RFC3339Nano)
	s.mu.Lock()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		s.mu.Unlock()
		return contracts.AlertWorkflowItem{}, err
	}
	err = func() error {
		var status string
		if err := tx.QueryRowContext(ctx, `SELECT COALESCE(status,'NEW') FROM alerts WHERE alert_id=?`, alertID).Scan(&status); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return ErrNotFound
			}
			return err
		}
		if contracts.AlertStatus(status) == contracts.AlertStatusResolved {
			return fmt.Errorf("%w: reopen a RESOLVED alert before assigning it", ErrInvalidTransition)
		}
		if _, err := tx.ExecContext(ctx, `UPDATE alerts SET assigned_to=?, updated_at=? WHERE alert_id=?`, assignee, nowStr, alertID); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO alert_assignments (assignment_id, alert_id, assigned_to, assigned_by, created_at) VALUES (?,?,?,?,?)`,
			uuid.NewString(), alertID, assignee, actor, nowStr); err != nil {
			return err
		}
		if strings.TrimSpace(note) != "" {
			if _, err := tx.ExecContext(ctx, `INSERT INTO alert_notes (note_id, alert_id, author, note, created_at) VALUES (?,?,?,?,?)`,
				uuid.NewString(), alertID, actor, strings.TrimSpace(note), nowStr); err != nil {
				return err
			}
		}
		_, err := tx.ExecContext(ctx, `INSERT INTO alert_status_history (history_id, alert_id, from_status, to_status, changed_by, assigned_to, reason, created_at) VALUES (?,?,?,?,?,?,?,?)`,
			uuid.NewString(), alertID, status, status, actor, assignee, "assigned to "+assignee, nowStr)
		return err
	}()
	if err == nil {
		err = tx.Commit()
	} else {
		_ = tx.Rollback()
	}
	s.mu.Unlock()
	if err != nil {
		return contracts.AlertWorkflowItem{}, err
	}
	return s.GetAlert(ctx, alertID)
}

// AddAlertNote appends an investigation note to an alert.
func (s *Store) AddAlertNote(ctx context.Context, alertID, author, body string) (contracts.AlertNote, error) {
	body = strings.TrimSpace(body)
	if body == "" {
		return contracts.AlertNote{}, errors.New("note body is required")
	}
	if len(body) > 8000 {
		return contracts.AlertNote{}, errors.New("note body must be at most 8000 characters")
	}
	if _, err := s.GetAlert(ctx, alertID); err != nil {
		return contracts.AlertNote{}, err
	}
	n := contracts.AlertNote{NoteID: uuid.NewString(), AlertID: alertID, Author: author, Body: body, CreatedAt: time.Now().UTC()}
	s.mu.Lock()
	defer s.mu.Unlock()
	_, err := s.db.ExecContext(ctx, `INSERT INTO alert_notes (note_id, alert_id, author, note, created_at) VALUES (?,?,?,?,?)`,
		n.NoteID, n.AlertID, n.Author, n.Body, n.CreatedAt.Format(time.RFC3339Nano))
	return n, err
}

// ---------------------------------------------------------------------------------------------
// Dashboards and investigation views
// ---------------------------------------------------------------------------------------------

// trendBucketWidth picks a chart bucket size (minute/hour/day) from the filtered time range.
func trendBucketWidth(since, until *time.Time, now time.Time) (substrLen int, suffix string) {
	if since == nil {
		return 10, "T00:00:00Z"
	}
	end := now
	if until != nil {
		end = *until
	}
	switch span := end.Sub(*since); {
	case span <= 3*time.Hour:
		return 16, ":00Z"
	case span <= 72*time.Hour:
		return 13, ":00:00Z"
	default:
		return 10, "T00:00:00Z"
	}
}

// QuerySecurityAlertsSummary aggregates alert lifecycle, severity, outcome counters and activity
// trends from real SQLite records for the selected filter and time range.
func (s *Store) QuerySecurityAlertsSummary(ctx context.Context, f contracts.QueryFilter) (contracts.SecurityAlertsSummary, error) {
	now := time.Now().UTC()
	alWhere, alArgs := BuildAlertWhere(f, now)
	evWhere, evArgs := BuildEventWhere(f, now)

	var out contracts.SecurityAlertsSummary
	if err := s.db.QueryRowContext(ctx, `
		SELECT COUNT(1),
		       COALESCE(SUM(CASE WHEN COALESCE(al.status,'NEW')='NEW' THEN 1 ELSE 0 END), 0),
		       COALESCE(SUM(CASE WHEN al.status='ACKNOWLEDGED' THEN 1 ELSE 0 END), 0),
		       COALESCE(SUM(CASE WHEN al.status='INVESTIGATING' THEN 1 ELSE 0 END), 0),
		       COALESCE(SUM(CASE WHEN al.status='RESOLVED' THEN 1 ELSE 0 END), 0),
		       COALESCE(SUM(CASE WHEN al.status='SUPPRESSED' THEN 1 ELSE 0 END), 0),
		       COALESCE(SUM(CASE WHEN al.status='REOPENED' THEN 1 ELSE 0 END), 0),
		       COALESCE(SUM(CASE WHEN al.severity='CRITICAL' THEN 1 ELSE 0 END), 0),
		       COALESCE(SUM(CASE WHEN al.severity='HIGH' THEN 1 ELSE 0 END), 0),
		       COALESCE(SUM(CASE WHEN al.severity='MEDIUM' THEN 1 ELSE 0 END), 0),
		       COALESCE(SUM(CASE WHEN al.severity='LOW' THEN 1 ELSE 0 END), 0),
		       COALESCE(SUM(CASE WHEN al.severity='INFO' THEN 1 ELSE 0 END), 0)
		FROM alerts al WHERE `+alWhere, alArgs...).
		Scan(&out.TotalAlerts, &out.NewAlerts, &out.AcknowledgedAlerts, &out.Investigating,
			&out.ResolvedAlerts, &out.SuppressedAlerts, &out.ReopenedAlerts,
			&out.CriticalAlerts, &out.HighAlerts, &out.MediumAlerts, &out.LowAlerts, &out.InfoAlerts); err != nil {
		return out, fmt.Errorf("alert summary: %w", err)
	}
	if err := s.db.QueryRowContext(ctx, `
		SELECT COALESCE(SUM(CASE WHEN e.outcome IN ('ALLOWED','COMPLETED') THEN 1 ELSE 0 END), 0),
		       COALESCE(SUM(CASE WHEN e.outcome='DENIED' THEN 1 ELSE 0 END), 0),
		       COALESCE(SUM(CASE WHEN e.outcome='FAILED' THEN 1 ELSE 0 END), 0),
		       COALESCE(SUM(CASE WHEN e.outcome='UNKNOWN' THEN 1 ELSE 0 END), 0)`+eventJoins+`WHERE `+evWhere, evArgs...).
		Scan(&out.AllowedAttempts, &out.DeniedAttempts, &out.FailedOperations, &out.UnknownOutcomes); err != nil {
		return out, fmt.Errorf("outcome summary: %w", err)
	}

	since, until := ResolveTimeRange(f, now)
	n, suffix := trendBucketWidth(since, until, now)
	bucketExpr := func(col string) string { return fmt.Sprintf("substr(%s, 1, %d) || '%s'", col, n, suffix) }
	alMap := map[string]int64{}
	if aRows, err := s.db.QueryContext(ctx, `SELECT `+bucketExpr("al.created_at")+` AS bucket, COUNT(1) FROM alerts al WHERE `+alWhere+` GROUP BY bucket`, alArgs...); err == nil {
		for aRows.Next() {
			var b string
			var cnt int64
			if aRows.Scan(&b, &cnt) == nil {
				alMap[b] = cnt
			}
		}
		_ = aRows.Close()
	}
	tRows, err := s.db.QueryContext(ctx, `
		SELECT `+bucketExpr("e.attempt_timestamp")+` AS bucket, COUNT(1),
		       COALESCE(SUM(CASE WHEN e.outcome IN ('ALLOWED','COMPLETED') THEN 1 ELSE 0 END), 0),
		       COALESCE(SUM(CASE WHEN e.outcome='DENIED' THEN 1 ELSE 0 END), 0),
		       COALESCE(SUM(CASE WHEN e.outcome='FAILED' THEN 1 ELSE 0 END), 0)`+eventJoins+`
		WHERE `+evWhere+` GROUP BY bucket ORDER BY bucket DESC LIMIT 240`, evArgs...)
	if err != nil {
		return out, fmt.Errorf("trend summary: %w", err)
	}
	defer tRows.Close()
	byBucket := map[string]*contracts.ActivityTrendPoint{}
	for tRows.Next() {
		var pt contracts.ActivityTrendPoint
		if tRows.Scan(&pt.Bucket, &pt.TotalEvents, &pt.Allowed, &pt.Denied, &pt.Failed) == nil {
			cp := pt
			byBucket[pt.Bucket] = &cp
		}
	}
	for b, cnt := range alMap {
		if p, ok := byBucket[b]; ok {
			p.Alerts = cnt
		} else {
			byBucket[b] = &contracts.ActivityTrendPoint{Bucket: b, Alerts: cnt}
		}
	}
	for _, p := range byBucket {
		out.Trends = append(out.Trends, *p)
	}
	sort.Slice(out.Trends, func(i, j int) bool { return out.Trends[i].Bucket < out.Trends[j].Bucket })
	if len(out.Trends) > 240 {
		out.Trends = out.Trends[len(out.Trends)-240:]
	}
	return out, nil
}

// QueryRemoteSessions aggregates authenticated sessions with their processes and filesystem events.
// Remote IPs are shown only with correlated session evidence (the Enricher clears uncorrelated
// IPs); otherwise UNKNOWN is reported. Session end is reported only when evidence exists.
func (s *Store) QueryRemoteSessions(ctx context.Context, f contracts.QueryFilter) ([]contracts.RemoteSessionSummary, error) {
	whereSQL, args := BuildEventWhere(f, time.Now().UTC())
	limit := SanitizeLimit(f.Limit, DefaultPageSize, MaxPageSize)
	rows, err := s.db.QueryContext(ctx, `
		SELECT s.session_row_id, COALESCE(NULLIF(s.session_id,''), 'UNKNOWN'), COALESCE(s.logon_id,''),
		       e.host_id, e.os, COALESCE(NULLIF(s.login_username,''), COALESCE(NULLIF(MAX(a.username),''), 'UNKNOWN')),
		       COALESCE(NULLIF(s.remote_ip,''), 'UNKNOWN'), COALESCE(s.remote_port,0),
		       COALESCE(NULLIF(s.protocol,''), 'UNKNOWN'), COALESCE(s.terminal,''), COALESCE(s.auth_time,''), s.correlated,
		       MIN(e.attempt_timestamp), MAX(e.attempt_timestamp),
		       COUNT(DISTINCT e.process_id), COUNT(1),
		       COALESCE(SUM(CASE WHEN e.outcome IN ('DENIED','FAILED') THEN 1 ELSE 0 END), 0),
		       GROUP_CONCAT(DISTINCT p.executable),
		       MIN(CASE e.attribution_confidence WHEN 'HIGH' THEN 4 WHEN 'MEDIUM' THEN 3 WHEN 'LOW' THEN 2 ELSE 1 END)`+eventJoins+`
		WHERE `+whereSQL+`
		GROUP BY s.session_row_id, e.host_id, e.os
		ORDER BY MAX(e.attempt_timestamp) DESC LIMIT ? OFFSET ?`, append(args, limit, max(f.Offset, 0))...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []contracts.RemoteSessionSummary
	for rows.Next() {
		var rs contracts.RemoteSessionSummary
		var authTS, startTS, lastTS string
		var procs sql.NullString
		var portInt, corr, confRank int
		if err := rows.Scan(
			&rs.SessionKey, &rs.SessionID, &rs.LogonID, &rs.HostID, &rs.OS, &rs.LoginUsername,
			&rs.RemoteIP, &portInt, &rs.Protocol, &rs.Terminal, &authTS, &corr, &startTS, &lastTS,
			&rs.ProcessCount, &rs.EventCount, &rs.DeniedCount, &procs, &confRank,
		); err != nil {
			return nil, err
		}
		rs.RemotePort = uint16(portInt)
		rs.Correlated = corr != 0
		if !rs.Correlated && rs.RemoteIP != "UNKNOWN" {
			rs.RemoteIP = "UNKNOWN"
			rs.RemotePort = 0
		}
		if t := parseTS(authTS); !t.IsZero() {
			rs.StartedAt, rs.StartSource = t, "auth_time"
		} else {
			rs.StartedAt, rs.StartSource = parseTS(startTS), "first_observed_event"
		}
		rs.LastSeenAt = parseTS(lastTS)
		rs.EndSource = "not_observed"
		if time.Since(rs.LastSeenAt) <= 15*time.Minute {
			rs.Status = "ACTIVE"
		} else {
			rs.Status = "NO_RECENT_ACTIVITY"
		}
		rs.Attribution = map[int]contracts.AttributionConfidence{4: contracts.ConfidenceHigh, 3: contracts.ConfidenceMedium, 2: contracts.ConfidenceLow}[confRank]
		if rs.Attribution == "" {
			rs.Attribution = contracts.ConfidenceUnknown
		}
		if procs.Valid && procs.String != "" {
			for _, pr := range strings.Split(procs.String, ",") {
				if pr = strings.TrimSpace(pr); pr != "" && len(rs.Processes) < 50 {
					rs.Processes = append(rs.Processes, pr)
				}
			}
		}
		out = append(out, rs)
	}
	return out, rows.Err()
}

// QueryPrincipalActivity breaks down activity per (process identity, actor) pair so unrelated
// processes sharing a username are never combined.
func (s *Store) QueryPrincipalActivity(ctx context.Context, f contracts.QueryFilter) ([]contracts.PrincipalActivitySummary, error) {
	whereSQL, args := BuildEventWhere(f, time.Now().UTC())
	limit := SanitizeLimit(f.Limit, DefaultPageSize, MaxPageSize)
	rows, err := s.db.QueryContext(ctx, `
		SELECT p.process_id, a.actor_id,
		       COALESCE(NULLIF(a.username,''), 'UNKNOWN'), a.actor_type, COALESCE(a.service_identity,''),
		       p.pid, p.ppid, COALESCE(p.executable,''), COALESCE(p.executable_sha256,''), COALESCE(p.signing_id,''),
		       e.host_id, e.os,
		       COUNT(DISTINCT CASE WHEN e.object_type <> 'DIRECTORY' THEN e.current_path END),
		       COUNT(DISTINCT CASE WHEN e.object_type = 'DIRECTORY' THEN e.current_path END),
		       COALESCE(SUM(CASE WHEN e.operation IN ('FILE_READ','FILE_OPEN') THEN 1 ELSE 0 END), 0),
		       COALESCE(SUM(CASE WHEN e.operation IN ('FILE_WRITE','FILE_TRUNCATE') THEN 1 ELSE 0 END), 0),
		       COALESCE(SUM(CASE WHEN e.operation IN ('FILE_CREATE','DIRECTORY_CREATE') THEN 1 ELSE 0 END), 0),
		       COALESCE(SUM(CASE WHEN e.operation IN ('FILE_DELETE','DIRECTORY_DELETE') THEN 1 ELSE 0 END), 0),
		       COALESCE(SUM(CASE WHEN e.operation IN ('PERMISSION_CHANGE','ACL_CHANGE','GROUP_CHANGE') THEN 1 ELSE 0 END), 0),
		       COALESCE(SUM(CASE WHEN e.operation='OWNER_CHANGE' THEN 1 ELSE 0 END), 0),
		       COALESCE(SUM(CASE WHEN e.outcome='FAILED' THEN 1 ELSE 0 END), 0),
		       COALESCE(SUM(CASE WHEN e.outcome='DENIED' THEN 1 ELSE 0 END), 0),
		       COUNT(DISTINCT CASE WHEN s.session_id <> '' OR s.logon_id <> '' OR s.remote_ip <> '' THEN s.session_row_id END),
		       GROUP_CONCAT(DISTINCT CASE WHEN s.correlated = 1 THEN NULLIF(s.remote_ip,'') END),
		       MAX(e.attempt_timestamp)`+eventJoins+`
		WHERE `+whereSQL+`
		GROUP BY p.process_id, a.actor_id, e.host_id, e.os
		ORDER BY MAX(e.attempt_timestamp) DESC LIMIT ? OFFSET ?`, append(args, limit, max(f.Offset, 0))...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []contracts.PrincipalActivitySummary
	for rows.Next() {
		var pa contracts.PrincipalActivitySummary
		var remIPs sql.NullString
		var lastTS string
		if err := rows.Scan(
			&pa.ProcessKey, &pa.ActorKey, &pa.Username, &pa.ActorType, &pa.ServiceName,
			&pa.PID, &pa.PPID, &pa.Executable, &pa.ExecutableHash, &pa.SigningID,
			&pa.HostID, &pa.OS,
			&pa.FilesAccessed, &pa.DirsAccessed, &pa.ReadOps, &pa.WriteOps,
			&pa.CreateOps, &pa.DeleteOps, &pa.PermChanges, &pa.OwnerChanges,
			&pa.FailedOps, &pa.DeniedOps, &pa.SessionCount, &remIPs, &lastTS,
		); err != nil {
			return nil, err
		}
		pa.PrincipalKey = pa.ProcessKey + "|" + pa.ActorKey
		pa.LastActivityAt = parseTS(lastTS)
		if remIPs.Valid && remIPs.String != "" {
			for _, ip := range strings.Split(remIPs.String, ",") {
				if ip = strings.TrimSpace(ip); ip != "" {
					pa.RemoteIPs = append(pa.RemoteIPs, ip)
				}
			}
		}
		out = append(out, pa)
	}
	return out, rows.Err()
}

// SystemChangeKinds lists System Changes sources in display order.
func SystemChangeKinds() []contracts.SystemChangeKind {
	return []contracts.SystemChangeKind{contracts.SystemChangeFileEvent, contracts.SystemChangePolicy,
		contracts.SystemChangeAgentLifecycle, contracts.SystemChangeCollectorFailure, contracts.SystemChangeMonitoringGap}
}

// QuerySystemChanges builds the System Changes security timeline from authoritative sources:
// security-relevant file events, monitoring policy audit records, agent lifecycle records,
// collector health transitions and monitoring gaps. kinds restricts sources (nil = all). Filters
// that only apply to file events (process, path, operation, ...) exclude non-event sources.
func (s *Store) QuerySystemChanges(ctx context.Context, f contracts.QueryFilter, kinds []contracts.SystemChangeKind) ([]contracts.SystemChangeRecord, error) {
	now := time.Now().UTC()
	limit := SanitizeLimit(f.Limit, DefaultPageSize, MaxPageSize)
	want := func(k contracts.SystemChangeKind) bool {
		if len(kinds) == 0 {
			return true
		}
		for _, x := range kinds {
			if x == k {
				return true
			}
		}
		return false
	}
	since, until := ResolveTimeRange(f, now)
	timeArgs := func(col string) (string, []any) {
		var c []string
		var a []any
		if since != nil {
			c = append(c, col+" >= ?")
			a = append(a, since.Format(time.RFC3339Nano))
		}
		if until != nil {
			c = append(c, col+" <= ?")
			a = append(a, until.Format(time.RFC3339Nano))
		}
		if len(c) == 0 {
			return "1=1", nil
		}
		return strings.Join(c, " AND "), a
	}
	sevOK := func(sev contracts.Severity) bool {
		if len(f.Severities) > 0 {
			found := false
			for _, x := range f.Severities {
				if x == sev {
					found = true
				}
			}
			if !found {
				return false
			}
		}
		return f.MinSeverity == "" || sev.Rank() >= f.MinSeverity.Rank()
	}
	eventOnly := f.ProcessName != "" || f.PID != "" || f.PPID != "" || f.Executable != "" || f.ExecutableHash != "" ||
		f.PathContains != "" || f.PathPrefix != "" || f.Directory != "" || len(f.Operations) > 0 || len(f.Outcomes) > 0 ||
		f.RemoteIP != "" || len(f.Protocols) > 0 || len(f.ActorTypes) > 0 || f.ServiceName != "" || f.ProtectedRoot != "" ||
		f.EventCategory != ""
	hostOK := func(host, osName string) bool {
		return (f.HostID == "" || strings.EqualFold(f.HostID, host)) && (f.OS == "" || strings.EqualFold(f.OS, osName))
	}
	host := hostIdentity()
	var out []contracts.SystemChangeRecord

	if want(contracts.SystemChangeFileEvent) {
		ef := f
		ef.Limit = limit
		ef.Desc = true
		// Security-relevant changes: system files, executables, security metadata, service activity.
		sysSQL, sysArgs := eventCategorySQL("system_file")
		exeSQL, exeArgs := eventCategorySQL("exec_change")
		permOps := []contracts.Operation{contracts.OpPermissionChange, contracts.OpOwnerChange, contracts.OpGroupChange, contracts.OpACLChange}
		ph, permArgs := inStrings(enumStrs(permOps))
		modPH, modArgs := inStrings(enumStrs(modificationOperations))
		scope := "(" + sysSQL + " OR " + exeSQL + " OR e.operation IN (" + ph + ") OR (a.actor_type = 'SERVICE_ACCOUNT' AND e.operation IN (" + modPH + ")))"
		scopeArgs := append(append(append(sysArgs, exeArgs...), permArgs...), modArgs...)
		whereSQL, args := BuildEventWhere(ef, now)
		q := `SELECT ` + eventSelectCols + eventJoins + ` WHERE ` + whereSQL + ` AND ` + scope + ` ORDER BY e.id DESC LIMIT ?`
		rows, err := s.db.QueryContext(ctx, q, append(append(args, scopeArgs...), limit)...)
		if err != nil {
			return nil, err
		}
		for rows.Next() {
			r, err := scanEventRow(rows)
			if err != nil {
				_ = rows.Close()
				return nil, err
			}
			ev := r.Event
			cat := "permission_change"
			switch {
			case IsExecutablePath(ev.CurrentPath) && opIn(ev.Operation, replacementOperations):
				cat = "executable_change"
			case IsSystemConfigPath(ev.CurrentPath):
				cat = "system_configuration_change"
			case IsSystemPath(ev.CurrentPath):
				cat = "system_file_change"
			case ev.Actor.Type == contracts.ActorServiceAccount:
				cat = "service_file_change"
			case ev.Operation == contracts.OpOwnerChange:
				cat = "owner_change"
			case ev.Operation == contracts.OpGroupChange:
				cat = "group_change"
			case ev.Operation == contracts.OpACLChange:
				cat = "acl_change"
			}
			out = append(out, contracts.SystemChangeRecord{
				Kind: contracts.SystemChangeFileEvent, Category: cat, SourceRef: ev.EventID,
				Timestamp: ev.AttemptTimestamp, HostID: ev.HostID, OS: ev.OS, Username: ev.Actor.Username,
				Process: ev.Process.Executable, PID: ev.Process.PID, Severity: ev.Severity,
				Operation: string(ev.Operation), Outcome: string(ev.Outcome), Path: ev.CurrentPath,
				Summary: fmt.Sprintf("%s %s on %s by %s", ev.Operation, ev.Outcome, ev.CurrentPath, actorLabel(ev)),
			})
		}
		_ = rows.Close()
	}

	if !eventOnly && want(contracts.SystemChangePolicy) {
		tw, ta := timeArgs("created_at")
		q := `SELECT audit_id, username, role, action, target, result, created_at FROM configuration_audit WHERE ` + tw
		if f.Username != "" {
			q += ` AND username LIKE ? ESCAPE '!'`
			ta = append(ta, "%"+escapeLike(f.Username)+"%")
		}
		rows, err := s.db.QueryContext(ctx, q+` ORDER BY created_at DESC LIMIT ?`, append(ta, limit)...)
		if err == nil {
			for rows.Next() {
				var id, user, role, action, target, result, ts string
				if rows.Scan(&id, &user, &role, &action, &target, &result, &ts) != nil {
					continue
				}
				sev := contracts.SeverityMedium
				up := strings.ToUpper(action)
				if strings.Contains(up, "DELETE") || strings.Contains(up, "DISABLE") || strings.Contains(up, "ROLLBACK") || !strings.EqualFold(result, "SUCCESS") {
					sev = contracts.SeverityHigh
				}
				if strings.HasPrefix(up, "EXPORT") || strings.HasPrefix(up, "ALERT_") {
					sev = contracts.SeverityLow
				}
				rec := contracts.SystemChangeRecord{Kind: contracts.SystemChangePolicy, Category: strings.ToLower(action), SourceRef: id,
					Timestamp: parseTS(ts), HostID: host.HostID, OS: host.OS, Username: user, Severity: sev,
					Outcome: result, Summary: fmt.Sprintf("%s (%s) %s %s: %s", user, role, action, target, result)}
				if sevOK(sev) && hostOK(rec.HostID, rec.OS) {
					out = append(out, rec)
				}
			}
			_ = rows.Close()
		} else if !isMissingTable(err) {
			return nil, err
		}
	}

	if !eventOnly && f.Username == "" && want(contracts.SystemChangeAgentLifecycle) {
		tw, ta := timeArgs("created_at")
		rows, err := s.db.QueryContext(ctx, `SELECT record_id, action, host_id, os, backend, detail, created_at FROM agent_lifecycle WHERE `+tw+` ORDER BY created_at DESC LIMIT ?`, append(ta, limit)...)
		if err != nil {
			return nil, err
		}
		for rows.Next() {
			var r contracts.AgentLifecycleRecord
			var ts string
			if rows.Scan(&r.RecordID, &r.Action, &r.HostID, &r.OS, &r.Backend, &r.Detail, &ts) != nil {
				continue
			}
			sev := contracts.SeverityLow
			switch r.Action {
			case "SERVICE_STOP":
				sev = contracts.SeverityHigh
			case "SERVICE_START":
				sev = contracts.SeverityInfo
			}
			rec := contracts.SystemChangeRecord{Kind: contracts.SystemChangeAgentLifecycle, Category: strings.ToLower(r.Action), SourceRef: r.RecordID,
				Timestamp: parseTS(ts), HostID: r.HostID, OS: r.OS, Process: r.Backend, Severity: sev,
				Summary: strings.TrimSpace(r.Action + " " + r.Detail)}
			if sevOK(sev) && hostOK(rec.HostID, rec.OS) {
				out = append(out, rec)
			}
		}
		_ = rows.Close()
	}

	if !eventOnly && f.Username == "" && want(contracts.SystemChangeCollectorFailure) {
		tw, ta := timeArgs("captured_at")
		// Only state transitions into an unhealthy state (not every heartbeat sample).
		rows, err := s.db.QueryContext(ctx, `
			SELECT id, state, backend, COALESCE(message,''), captured_at FROM (
				SELECT id, state, backend, message, captured_at, LAG(state) OVER (ORDER BY id) AS prev_state
				FROM monitoring_health WHERE `+tw+`
			) WHERE state <> 'HEALTHY' AND state <> 'STOPPED' AND (prev_state IS NULL OR prev_state <> state)
			ORDER BY id DESC LIMIT ?`, append(ta, limit)...)
		if err != nil {
			return nil, err
		}
		for rows.Next() {
			var id int64
			var state, backend, msg, ts string
			if rows.Scan(&id, &state, &backend, &msg, &ts) != nil {
				continue
			}
			sev := contracts.SeverityHigh
			if state == string(contracts.HealthDisconnected) {
				sev = contracts.SeverityCritical
			}
			rec := contracts.SystemChangeRecord{Kind: contracts.SystemChangeCollectorFailure, Category: strings.ToLower(state),
				SourceRef: fmt.Sprintf("monitoring_health:%d", id), Timestamp: parseTS(ts), HostID: host.HostID, OS: host.OS,
				Process: backend, Severity: sev, Summary: fmt.Sprintf("Collector %s entered %s: %s", backend, state, msg)}
			if sevOK(sev) && hostOK(rec.HostID, rec.OS) {
				out = append(out, rec)
			}
		}
		_ = rows.Close()
	}

	if !eventOnly && f.Username == "" && want(contracts.SystemChangeMonitoringGap) {
		tw, ta := timeArgs("started_at")
		rows, err := s.db.QueryContext(ctx, `SELECT gap_id, backend, reason, started_at, COALESCE(ended_at,''), estimated_lost, reconciled FROM event_loss_records WHERE `+tw+` ORDER BY started_at DESC LIMIT ?`, append(ta, limit)...)
		if err != nil {
			return nil, err
		}
		for rows.Next() {
			var id, backend, reason, start, end string
			var lost int64
			var reconciled int
			if rows.Scan(&id, &backend, &reason, &start, &end, &lost, &reconciled) != nil {
				continue
			}
			endTxt := "ongoing"
			if end != "" {
				endTxt = "ended " + end
			}
			rec := contracts.SystemChangeRecord{Kind: contracts.SystemChangeMonitoringGap, Category: "monitoring_gap", SourceRef: id,
				Timestamp: parseTS(start), HostID: host.HostID, OS: host.OS, Process: backend, Severity: contracts.SeverityCritical,
				Summary: fmt.Sprintf("Coverage gap on %s (%s, est. lost %d, reconciled=%t): %s", backend, endTxt, lost, reconciled != 0, reason)}
			if sevOK(rec.Severity) && hostOK(rec.HostID, rec.OS) {
				out = append(out, rec)
			}
		}
		_ = rows.Close()
	}

	sort.SliceStable(out, func(i, j int) bool { return out[i].Timestamp.After(out[j].Timestamp) })
	offset := max(f.Offset, 0)
	if offset >= len(out) {
		return []contracts.SystemChangeRecord{}, nil
	}
	out = out[offset:]
	if len(out) > limit {
		out = out[:limit]
	}
	return out, nil
}

func isMissingTable(err error) bool {
	return err != nil && strings.Contains(err.Error(), "no such table")
}

// hostIdentity reports this host's identity for records that do not carry one (audit, gaps).
func hostIdentity() struct{ HostID, OS string } {
	h, _ := hostnameCached()
	return struct{ HostID, OS string }{h, runtimeGOOS}
}

// QueryAlertHistory lists alert lifecycle transitions (newest first) filtered by time, actor
// (changed_by), target status and severity.
func (s *Store) QueryAlertHistory(ctx context.Context, f contracts.QueryFilter) ([]contracts.AlertHistoryEntry, error) {
	limit := SanitizeLimit(f.Limit, DefaultPageSize, MaxPageSize)
	since, until := ResolveTimeRange(f, time.Now().UTC())
	var clauses []string
	var args []any
	if since != nil {
		clauses = append(clauses, "h.created_at >= ?")
		args = append(args, since.Format(time.RFC3339Nano))
	}
	if until != nil {
		clauses = append(clauses, "h.created_at <= ?")
		args = append(args, until.Format(time.RFC3339Nano))
	}
	if f.Username != "" {
		clauses = append(clauses, "(h.changed_by LIKE ? ESCAPE '!' OR h.assigned_to LIKE ? ESCAPE '!')")
		like := "%" + escapeLike(f.Username) + "%"
		args = append(args, like, like)
	}
	if len(f.AlertStatuses) > 0 {
		ph, vs := inStrings(enumStrs(f.AlertStatuses))
		clauses = append(clauses, "h.to_status IN ("+ph+")")
		args = append(args, vs...)
	}
	if len(f.Severities) > 0 {
		ph, vs := inStrings(enumStrs(f.Severities))
		clauses = append(clauses, "al.severity IN ("+ph+")")
		args = append(args, vs...)
	}
	if f.RuleName != "" {
		clauses = append(clauses, "al.rule_name LIKE ? ESCAPE '!'")
		args = append(args, "%"+escapeLike(f.RuleName)+"%")
	}
	if f.Search != "" {
		clauses = append(clauses, "(h.alert_id = ? OR h.reason LIKE ? ESCAPE '!' OR al.path LIKE ? ESCAPE '!')")
		like := "%" + escapeLike(f.Search) + "%"
		args = append(args, f.Search, like, like)
	}
	where := "1=1"
	if len(clauses) > 0 {
		where = strings.Join(clauses, " AND ")
	}
	rows, err := s.db.QueryContext(ctx, `
		SELECT h.rowid, h.history_id, h.alert_id, h.from_status, h.to_status, h.changed_by, h.assigned_to, h.reason, h.created_at,
		       al.rule_name, al.severity, al.path
		FROM alert_status_history h JOIN alerts al ON al.alert_id = h.alert_id
		WHERE `+where+` ORDER BY h.rowid DESC LIMIT ? OFFSET ?`, append(args, limit, max(f.Offset, 0))...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []contracts.AlertHistoryEntry
	for rows.Next() {
		var h contracts.AlertHistoryEntry
		var ts string
		if err := rows.Scan(&h.SeqID, &h.HistoryID, &h.AlertID, &h.FromStatus, &h.ToStatus, &h.ChangedBy, &h.AssignedTo, &h.Reason, &ts,
			&h.RuleName, &h.Severity, &h.Path); err != nil {
			return nil, err
		}
		h.CreatedAt = parseTS(ts)
		out = append(out, h)
	}
	return out, rows.Err()
}

// QueryAlertStatusHistory returns recent lifecycle transitions (kept for existing callers).
func (s *Store) QueryAlertStatusHistory(ctx context.Context, limit int) ([]contracts.AlertStatusTransition, error) {
	entries, err := s.QueryAlertHistory(ctx, contracts.QueryFilter{Limit: limit})
	if err != nil {
		return nil, err
	}
	out := make([]contracts.AlertStatusTransition, len(entries))
	for i, e := range entries {
		out[i] = e.AlertStatusTransition
	}
	return out, nil
}

// LoadKnownRemoteOrigins returns previously observed correlated (user, remote IP, protocol) keys
// used to seed first-seen remote origin detection after restarts.
func (s *Store) LoadKnownRemoteOrigins(ctx context.Context, limit int) []string {
	rows, err := s.db.QueryContext(ctx, `
		SELECT DISTINCT a.username, s.remote_ip, s.protocol FROM events e
		JOIN actors a ON e.actor_id = a.actor_id JOIN sessions s ON e.session_row_id = s.session_row_id
		WHERE s.correlated = 1 AND s.remote_ip <> '' LIMIT ?`, limit)
	if err != nil {
		return nil
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var u, ip, proto sql.NullString
		if rows.Scan(&u, &ip, &proto) == nil {
			out = append(out, remoteOriginKey(u.String, ip.String, proto.String))
		}
	}
	return out
}

// ---------------------------------------------------------------------------------------------
// Saved filters
// ---------------------------------------------------------------------------------------------

// ListSavedFilters returns built-in, shared and the caller's private filters.
func (s *Store) ListSavedFilters(ctx context.Context, username string) ([]contracts.SavedFilter, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT filter_id, name, COALESCE(description,''), owner, shared, is_default, built_in, scope, filter_json, created_at, updated_at
		FROM saved_filters
		WHERE built_in=1 OR shared=1 OR owner=?
		ORDER BY built_in DESC, is_default DESC, name ASC LIMIT 500`, username)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []contracts.SavedFilter
	for rows.Next() {
		sf, err := scanSavedFilter(rows)
		if err != nil {
			return nil, err
		}
		// Default flags are per owner; never expose another user's default as the caller's.
		if sf.OwnerUsername != username {
			sf.IsDefault = false
		}
		out = append(out, sf)
	}
	return out, rows.Err()
}

func scanSavedFilter(sc interface{ Scan(dest ...any) error }) (contracts.SavedFilter, error) {
	var sf contracts.SavedFilter
	var sh, def, bi int
	var fJSON, cr, up string
	if err := sc.Scan(&sf.FilterID, &sf.Name, &sf.Description, &sf.OwnerUsername, &sh, &def, &bi, &sf.Scope, &fJSON, &cr, &up); err != nil {
		return sf, err
	}
	sf.Shared = sh != 0
	sf.IsDefault = def != 0
	sf.IsPredefined = bi != 0
	_ = json.Unmarshal([]byte(fJSON), &sf.Filter)
	sf.CreatedAt = parseTS(cr)
	sf.UpdatedAt = parseTS(up)
	return sf, nil
}

// GetSavedFilter returns a filter visible to username (built-in, shared or owned).
func (s *Store) GetSavedFilter(ctx context.Context, filterID, username string, isAdmin bool) (contracts.SavedFilter, error) {
	sf, err := scanSavedFilter(s.db.QueryRowContext(ctx, `
		SELECT filter_id, name, COALESCE(description,''), owner, shared, is_default, built_in, scope, filter_json, created_at, updated_at
		FROM saved_filters WHERE filter_id = ?`, filterID))
	if errors.Is(err, sql.ErrNoRows) {
		return sf, ErrNotFound
	}
	if err != nil {
		return sf, err
	}
	if !sf.IsPredefined && !sf.Shared && sf.OwnerUsername != username && !isAdmin {
		return contracts.SavedFilter{}, ErrNotFound
	}
	return sf, nil
}

// CreateSavedFilter stores a new filter owned by caller. Only administrators may share filters.
func (s *Store) CreateSavedFilter(ctx context.Context, sf contracts.SavedFilter, caller string, isAdmin bool) (contracts.SavedFilter, error) {
	sf.FilterID = uuid.NewString()
	sf.OwnerUsername = caller
	sf.IsPredefined = false
	sf.CreatedAt = time.Now().UTC()
	return s.writeSavedFilter(ctx, sf, isAdmin)
}

// UpdateSavedFilter modifies an existing filter; built-ins are immutable and only owners or
// administrators may edit.
func (s *Store) UpdateSavedFilter(ctx context.Context, sf contracts.SavedFilter, caller string, isAdmin bool) (contracts.SavedFilter, error) {
	cur, err := s.GetSavedFilter(ctx, sf.FilterID, caller, isAdmin)
	if err != nil {
		return sf, err
	}
	if cur.IsPredefined {
		return sf, fmt.Errorf("%w: built-in predefined filters cannot be modified", ErrForbidden)
	}
	if cur.OwnerUsername != caller && !isAdmin {
		return sf, fmt.Errorf("%w: cannot modify another user's saved filter", ErrForbidden)
	}
	sf.OwnerUsername = cur.OwnerUsername
	sf.CreatedAt = cur.CreatedAt
	return s.writeSavedFilter(ctx, sf, isAdmin)
}

func (s *Store) writeSavedFilter(ctx context.Context, sf contracts.SavedFilter, isAdmin bool) (contracts.SavedFilter, error) {
	sf.Name = strings.TrimSpace(sf.Name)
	if sf.Name == "" || len(sf.Name) > 120 {
		return sf, errors.New("filter name is required and must be at most 120 characters")
	}
	if len(sf.Description) > 1000 {
		return sf, errors.New("filter description must be at most 1000 characters")
	}
	if err := ValidateQueryFilter(sf.Filter); err != nil {
		return sf, err
	}
	switch sf.Scope {
	case "":
		sf.Scope = "events"
	case "events", "alerts", "attempts", "sessions", "principals", "system_changes", "alert_history", "security":
	default:
		return sf, fmt.Errorf("invalid filter scope %q", sf.Scope)
	}
	if !isAdmin {
		sf.Shared = false
	}
	// Pagination and cursors are not part of a reusable filter definition.
	sf.Filter.Limit, sf.Filter.Offset, sf.Filter.AfterID = 0, 0, 0
	fJSON, _ := json.Marshal(sf.Filter)
	if len(fJSON) > 16*1024 {
		return sf, errors.New("filter definition is too large")
	}
	sf.UpdatedAt = time.Now().UTC()

	s.mu.Lock()
	defer s.mu.Unlock()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return sf, err
	}
	defer func() { _ = tx.Rollback() }()
	if sf.IsDefault {
		if _, err := tx.ExecContext(ctx, `UPDATE saved_filters SET is_default=0 WHERE owner=? AND scope=?`, sf.OwnerUsername, sf.Scope); err != nil {
			return sf, err
		}
	}
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO saved_filters (filter_id, name, description, owner, shared, is_default, built_in, scope, filter_json, created_at, updated_at)
		VALUES (?,?,?,?,?,?,0,?,?,?,?)
		ON CONFLICT(filter_id) DO UPDATE SET
			name=excluded.name, description=excluded.description, shared=excluded.shared, is_default=excluded.is_default,
			scope=excluded.scope, filter_json=excluded.filter_json, updated_at=excluded.updated_at`,
		sf.FilterID, sf.Name, sf.Description, sf.OwnerUsername, boolInt(sf.Shared), boolInt(sf.IsDefault), sf.Scope,
		string(fJSON), sf.CreatedAt.Format(time.RFC3339Nano), sf.UpdatedAt.Format(time.RFC3339Nano),
	); err != nil {
		return sf, err
	}
	return sf, tx.Commit()
}

// DeleteSavedFilter removes a filter owned by caller (or any non-built-in filter for administrators).
func (s *Store) DeleteSavedFilter(ctx context.Context, filterID, caller string, isAdmin bool) error {
	cur, err := s.GetSavedFilter(ctx, filterID, caller, isAdmin)
	if err != nil {
		return err
	}
	if cur.IsPredefined {
		return fmt.Errorf("%w: built-in predefined filters cannot be deleted", ErrForbidden)
	}
	if cur.OwnerUsername != caller && !isAdmin {
		return fmt.Errorf("%w: cannot delete another user's saved filter", ErrForbidden)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	_, err = s.db.ExecContext(ctx, `DELETE FROM saved_filters WHERE filter_id=?`, filterID)
	return err
}

// ---------------------------------------------------------------------------------------------
// Alert rules
// ---------------------------------------------------------------------------------------------

const ruleSelectCols = `rule_id, name, description, severity, enabled, built_in, rule_json, suppress_duration_sec, created_by, created_at, updated_at`

func scanAlertRule(sc interface{ Scan(dest ...any) error }) (contracts.ConfigurableAlertRule, error) {
	var r contracts.ConfigurableAlertRule
	var id, name, sev, ruleJSON, cr, up string
	var en, bi int
	if err := sc.Scan(&id, &name, &r.Description, &sev, &en, &bi, &ruleJSON, &r.SuppressDurationSec, &r.CreatedBy, &cr, &up); err != nil {
		return r, err
	}
	_ = json.Unmarshal([]byte(ruleJSON), &r.AlertRuleConfig)
	// Indexed columns are authoritative for identity, name, severity and enablement.
	r.RuleID, r.Name, r.Severity, r.Enabled, r.BuiltIn = id, name, contracts.Severity(sev), en != 0, bi != 0
	r.CreatedAt, r.UpdatedAt = parseTS(cr), parseTS(up)
	return r, nil
}

// ListAlertRules returns all configured detection rules.
func (s *Store) ListAlertRules(ctx context.Context) ([]contracts.ConfigurableAlertRule, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+ruleSelectCols+` FROM alert_rules
		ORDER BY CASE severity WHEN 'CRITICAL' THEN 0 WHEN 'HIGH' THEN 1 WHEN 'MEDIUM' THEN 2 WHEN 'LOW' THEN 3 ELSE 4 END, name ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []contracts.ConfigurableAlertRule
	for rows.Next() {
		r, err := scanAlertRule(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// GetAlertRule returns one rule.
func (s *Store) GetAlertRule(ctx context.Context, ruleID string) (contracts.ConfigurableAlertRule, error) {
	r, err := scanAlertRule(s.db.QueryRowContext(ctx, `SELECT `+ruleSelectCols+` FROM alert_rules WHERE rule_id = ?`, ruleID))
	if errors.Is(err, sql.ErrNoRows) {
		return r, ErrNotFound
	}
	return r, err
}

// SaveAlertRule validates and creates or updates a rule. Built-in rules keep their identity and
// built-in flag but may be tuned or disabled.
func (s *Store) SaveAlertRule(ctx context.Context, r contracts.ConfigurableAlertRule, actor string) (contracts.ConfigurableAlertRule, error) {
	r.Name = strings.TrimSpace(r.Name)
	if r.Severity == "" {
		r.Severity = contracts.SeverityHigh
	}
	if err := r.AlertRuleConfig.Validate(); err != nil {
		return r, err
	}
	if r.SuppressDurationSec < 0 || r.SuppressDurationSec > 30*86400 {
		return r, errors.New("suppress_duration_sec must be between 0 and 2592000")
	}
	if len(r.Description) > 2000 {
		return r, errors.New("description must be at most 2000 characters")
	}
	now := time.Now().UTC()
	isNew := r.RuleID == ""
	if isNew {
		r.RuleID = uuid.NewString()
		r.CreatedAt = now
		r.CreatedBy = actor
		r.BuiltIn = false
	} else {
		cur, err := s.GetAlertRule(ctx, r.RuleID)
		if err != nil {
			return r, err
		}
		r.CreatedAt, r.CreatedBy, r.BuiltIn = cur.CreatedAt, cur.CreatedBy, cur.BuiltIn
	}
	r.UpdatedAt = now
	r.AlertRuleConfig.RuleID = r.RuleID
	raw, _ := json.Marshal(r.AlertRuleConfig)

	s.mu.Lock()
	defer s.mu.Unlock()
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO alert_rules (rule_id, name, description, severity, enabled, built_in, rule_json, suppress_duration_sec, created_by, created_at, updated_at)
		VALUES (?,?,?,?,?,?,?,?,?,?,?)
		ON CONFLICT(rule_id) DO UPDATE SET
			name=excluded.name, description=excluded.description, severity=excluded.severity, enabled=excluded.enabled,
			rule_json=excluded.rule_json, suppress_duration_sec=excluded.suppress_duration_sec, updated_at=excluded.updated_at`,
		r.RuleID, r.Name, r.Description, string(r.Severity), boolInt(r.Enabled), boolInt(r.BuiltIn), string(raw),
		r.SuppressDurationSec, r.CreatedBy, r.CreatedAt.Format(time.RFC3339Nano), r.UpdatedAt.Format(time.RFC3339Nano),
	)
	if err != nil && strings.Contains(err.Error(), "UNIQUE") {
		return r, fmt.Errorf("an alert rule named %q already exists", r.Name)
	}
	return r, err
}

// DeleteAlertRule removes a custom rule; built-in rules may only be disabled.
func (s *Store) DeleteAlertRule(ctx context.Context, ruleID string) error {
	cur, err := s.GetAlertRule(ctx, ruleID)
	if err != nil {
		return err
	}
	if cur.BuiltIn {
		return fmt.Errorf("%w: built-in security rules can be disabled but not deleted", ErrForbidden)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	_, err = s.db.ExecContext(ctx, `DELETE FROM alert_rules WHERE rule_id=?`, ruleID)
	return err
}

// EnabledAlertRuleConfigs returns enabled rules as PolicyEngine configurations.
func (s *Store) EnabledAlertRuleConfigs(ctx context.Context) ([]contracts.AlertRuleConfig, error) {
	rules, err := s.ListAlertRules(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]contracts.AlertRuleConfig, 0, len(rules))
	for _, r := range rules {
		if r.Enabled {
			cfg := r.AlertRuleConfig
			cfg.RuleID, cfg.Name, cfg.Severity, cfg.Enabled = r.RuleID, r.Name, r.Severity, true
			out = append(out, cfg)
		}
	}
	return out, nil
}

// RuleSuppressDurations returns per-rule automatic suppression durations keyed by rule ID.
func (s *Store) RuleSuppressDurations(ctx context.Context) map[string]time.Duration {
	out := map[string]time.Duration{}
	rows, err := s.db.QueryContext(ctx, `SELECT rule_id, suppress_duration_sec FROM alert_rules WHERE suppress_duration_sec > 0`)
	if err != nil {
		return out
	}
	defer rows.Close()
	for rows.Next() {
		var id string
		var sec int
		if rows.Scan(&id, &sec) == nil {
			out[id] = time.Duration(sec) * time.Second
		}
	}
	return out
}
