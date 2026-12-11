package contracts

import "time"

// AlertStatus represents the operational investigation lifecycle state of a security alert.
type AlertStatus string

const (
	AlertStatusNew           AlertStatus = "NEW"
	AlertStatusAcknowledged  AlertStatus = "ACKNOWLEDGED"
	AlertStatusInvestigating AlertStatus = "INVESTIGATING"
	AlertStatusResolved      AlertStatus = "RESOLVED"
	AlertStatusSuppressed    AlertStatus = "SUPPRESSED"
	AlertStatusReopened      AlertStatus = "REOPENED"
)

// IsValid reports whether AlertStatus is recognized.
func (s AlertStatus) IsValid() bool {
	switch s {
	case AlertStatusNew, AlertStatusAcknowledged, AlertStatusInvestigating,
		AlertStatusResolved, AlertStatusSuppressed, AlertStatusReopened:
		return true
	default:
		return false
	}
}

// alertTransitions lists the permitted alert lifecycle moves. Assignment and notes do not
// change status and are therefore always permitted on existing alerts.
var alertTransitions = map[AlertStatus][]AlertStatus{
	AlertStatusNew:           {AlertStatusAcknowledged, AlertStatusInvestigating, AlertStatusResolved, AlertStatusSuppressed},
	AlertStatusAcknowledged:  {AlertStatusInvestigating, AlertStatusResolved, AlertStatusSuppressed},
	AlertStatusInvestigating: {AlertStatusAcknowledged, AlertStatusResolved, AlertStatusSuppressed},
	AlertStatusReopened:      {AlertStatusAcknowledged, AlertStatusInvestigating, AlertStatusResolved, AlertStatusSuppressed},
	AlertStatusSuppressed:    {AlertStatusReopened, AlertStatusResolved},
	AlertStatusResolved:      {AlertStatusReopened},
}

// CanTransitionTo reports whether the lifecycle permits moving from s to next.
func (s AlertStatus) CanTransitionTo(next AlertStatus) bool {
	for _, allowed := range alertTransitions[s] {
		if allowed == next {
			return true
		}
	}
	return false
}

// IsValid reports whether Outcome is a canonical outcome.
func (o Outcome) IsValid() bool {
	switch o {
	case OutcomePending, OutcomeAllowed, OutcomeDenied, OutcomeFailed, OutcomeCompleted, OutcomeUnknown:
		return true
	}
	return false
}

// IsValid reports whether ActorType is canonical.
func (a ActorType) IsValid() bool {
	switch a {
	case ActorLocalUser, ActorRemoteUser, ActorServiceAccount, ActorApplication, ActorSystemProcess, ActorUnknown:
		return true
	}
	return false
}

// IsValid reports whether AuthType is canonical.
func (a AuthType) IsValid() bool {
	switch a {
	case AuthInteractive, AuthSSH, AuthRDP, AuthSMB, AuthVPN, AuthRemoteMgmt, AuthService,
		AuthScheduledTask, AuthSystem, AuthUnknown:
		return true
	}
	return false
}

// IsValid reports whether Severity is canonical.
func (s Severity) IsValid() bool {
	switch s {
	case SeverityInfo, SeverityLow, SeverityMedium, SeverityHigh, SeverityCritical:
		return true
	}
	return false
}

// Rank orders severities from INFO (1) to CRITICAL (5); unknown values rank 0.
func (s Severity) Rank() int {
	switch s {
	case SeverityInfo:
		return 1
	case SeverityLow:
		return 2
	case SeverityMedium:
		return 3
	case SeverityHigh:
		return 4
	case SeverityCritical:
		return 5
	}
	return 0
}

// AllSeverities lists severities from most to least urgent.
func AllSeverities() []Severity {
	return []Severity{SeverityCritical, SeverityHigh, SeverityMedium, SeverityLow, SeverityInfo}
}

// IsValid reports whether EventPhase is canonical.
func (p EventPhase) IsValid() bool {
	return p == PhaseAttempt || p == PhaseResult || p == PhaseReconciliation
}

// IsValid reports whether ObjectType is canonical.
func (o ObjectType) IsValid() bool {
	switch o {
	case ObjectFile, ObjectDirectory, ObjectSymlink, ObjectJunction, ObjectReparsePoint,
		ObjectAlternateDataStream, ObjectUnknown:
		return true
	}
	return false
}

// ConfigurableAlertRule is an administrator-managed detection rule persisted in SQLite. It embeds
// the single authoritative AlertRuleConfig evaluated by the core PolicyEngine and adds metadata only.
type ConfigurableAlertRule struct {
	AlertRuleConfig
	Description         string    `json:"description,omitempty"`
	BuiltIn             bool      `json:"built_in"`
	SuppressDurationSec int       `json:"suppress_duration_sec,omitempty"`
	CreatedBy           string    `json:"created_by,omitempty"`
	CreatedAt           time.Time `json:"created_at"`
	UpdatedAt           time.Time `json:"updated_at"`
}

// AlertWorkflowItem represents an alert persisted in SQLite with investigation state and delivery tracking.
type AlertWorkflowItem struct {
	Alert
	SeqID          int64       `json:"seq_id,omitempty"`
	Status         AlertStatus `json:"status"`
	AssignedTo     string      `json:"assigned_to,omitempty"`
	SuppressUntil  *time.Time  `json:"suppress_until,omitempty"`
	ReopenedCount  int         `json:"reopened_count"`
	UpdatedAt      time.Time   `json:"updated_at"`
	DeliveryChan   string      `json:"delivery_channel"`
	DeliveryStatus string      `json:"delivery_status"`
}

// AlertNote captures an analyst investigation note attached to an alert.
type AlertNote struct {
	NoteID    string    `json:"note_id"`
	AlertID   string    `json:"alert_id"`
	Author    string    `json:"author"`
	Body      string    `json:"body"`
	CreatedAt time.Time `json:"created_at"`
}

// AlertStatusTransition records an immutable audit trail entry for alert lifecycle changes.
type AlertStatusTransition struct {
	HistoryID  string      `json:"history_id"`
	AlertID    string      `json:"alert_id"`
	FromStatus AlertStatus `json:"from_status"`
	ToStatus   AlertStatus `json:"to_status"`
	ChangedBy  string      `json:"changed_by"`
	AssignedTo string      `json:"assigned_to,omitempty"`
	Reason     string      `json:"reason,omitempty"`
	CreatedAt  time.Time   `json:"created_at"`
}

// AlertDetailView provides complete evidence for /alerts/:id without fabricating unavailable fields.
type AlertDetailView struct {
	Alert      AlertWorkflowItem       `json:"alert"`
	Events     []Event                 `json:"events"`
	Notes      []AlertNote             `json:"notes"`
	History    []AlertStatusTransition `json:"history"`
	Deliveries []DeliveryRecord        `json:"deliveries"`
	Related    []RelatedEvidence       `json:"related"`
	// EvidenceTruncated reports that more linked events exist than were loaded into Events.
	EvidenceTruncated bool `json:"evidence_truncated"`
}

// RelatedEvidence links an alert to other recorded activity sharing an identical identity key.
// Relations are evidence-based (same normalized process/actor/session/correlation record); time
// proximity alone is never used. Basis explains exactly what was matched.
type RelatedEvidence struct {
	Relation   string `json:"relation"` // same_correlation | same_process | same_actor | same_session
	Key        string `json:"key"`
	Label      string `json:"label"`
	EventCount int64  `json:"event_count"`
	Basis      string `json:"basis"`
	Inferred   bool   `json:"inferred"`
}

// AlertHistoryEntry is one alert lifecycle transition joined with alert context for the
// Alert History page.
type AlertHistoryEntry struct {
	SeqID int64 `json:"seq_id"`
	AlertStatusTransition
	RuleName string   `json:"rule_name"`
	Severity Severity `json:"severity"`
	Path     string   `json:"path"`
}

// QueryFilter is the single reusable filter contract shared across Security Alerts, Live Activity,
// Access Attempts, Remote Sessions, User/Application Activity, System Changes, Saved Filters, and Export.
type QueryFilter struct {
	// Boolean combinator ("AND" default, or "OR") for non-time predicate clauses
	Logic string `json:"logic,omitempty"`

	// User filters
	Username   string      `json:"username,omitempty"`
	UID        string      `json:"uid,omitempty"`
	GID        string      `json:"gid,omitempty"`
	WindowsSID string      `json:"windows_sid,omitempty"`
	ActorTypes []ActorType `json:"actor_types,omitempty"`

	// Process filters
	ProcessName     string `json:"process_name,omitempty"`
	PID             string `json:"pid,omitempty"`
	PPID            string `json:"ppid,omitempty"`
	Executable      string `json:"executable,omitempty"`
	ExecutableHash  string `json:"executable_hash,omitempty"`
	SigningID       string `json:"signing_id,omitempty"`
	ServiceName     string `json:"service_name,omitempty"`
	ApplicationType string `json:"application_type,omitempty"`

	// Remote connection filters
	RemoteIP    string     `json:"remote_ip,omitempty"`
	IPVersion   string     `json:"ip_version,omitempty"` // "", "ipv4", "ipv6"
	RemotePort  string     `json:"remote_port,omitempty"`
	Protocols   []AuthType `json:"protocols,omitempty"`
	AuthService string     `json:"auth_service,omitempty"`
	SessionID   string     `json:"session_id,omitempty"`
	Origin      string     `json:"origin,omitempty"` // "", "local", "remote", "unknown"
	// MinSeverity keeps events/alerts at or above this severity (legacy "severity" query parameter).
	MinSeverity Severity `json:"min_severity,omitempty"`

	// System filters
	HostID        string `json:"host_id,omitempty"`
	AgentID       string `json:"agent_id,omitempty"`
	OS            string `json:"os,omitempty"`
	OSVersion     string `json:"os_version,omitempty"`
	KernelVersion string `json:"kernel_version,omitempty"`
	SourceBackend string `json:"source_backend,omitempty"`
	FileSystem    string `json:"filesystem_type,omitempty"`
	VolumeID      string `json:"volume_id,omitempty"`

	// Filesystem filters
	ProtectedRoot string     `json:"protected_root,omitempty"`
	Directory     string     `json:"directory,omitempty"`
	PathContains  string     `json:"path_contains,omitempty"`
	PathPrefix    string     `json:"path_prefix,omitempty"`
	FileExtension string     `json:"file_extension,omitempty"`
	ObjectType    ObjectType `json:"object_type,omitempty"`
	MinFileSize   *int64     `json:"min_file_size,omitempty"`
	MaxFileSize   *int64     `json:"max_file_size,omitempty"`
	FileHash      string     `json:"file_hash,omitempty"`
	MountPoint    string     `json:"mount_point,omitempty"`

	// Stable drill-down keys (normalized SQLite row identities) so investigations never merge
	// unrelated processes, actors or sessions that merely share a username or PID.
	ProcessKey string `json:"process_key,omitempty"`
	ActorKey   string `json:"actor_key,omitempty"`
	SessionKey string `json:"session_key,omitempty"`

	// Operation, Event Category, Result, Severity, Alert Workflow
	Operations    []Operation   `json:"operations,omitempty"`
	EventPhase    EventPhase    `json:"event_phase,omitempty"`
	EventCategory string        `json:"event_category,omitempty"` // attempt|result|mod|create|delete|perm|owner|config|collector_failure|gap|admin_config
	Outcomes      []Outcome     `json:"outcomes,omitempty"`
	Severities    []Severity    `json:"severities,omitempty"`
	AlertStatuses []AlertStatus `json:"alert_statuses,omitempty"`
	RuleName      string        `json:"rule_name,omitempty"`
	CorrelationID string        `json:"correlation_id,omitempty"`
	EventID       string        `json:"event_id,omitempty"`
	Search        string        `json:"search,omitempty"`

	// Time & Pagination filters (stored UTC; Timezone used for browser display/export)
	TimePreset string     `json:"time_preset,omitempty"` // 5m,15m,1h,6h,12h,24h,7d,30d,today,yesterday,custom
	Since      *time.Time `json:"since,omitempty"`
	Until      *time.Time `json:"until,omitempty"`
	Timezone   string     `json:"timezone,omitempty"`
	AfterID    int64      `json:"after_id,omitempty"`
	Desc       bool       `json:"desc,omitempty"`
	Limit      int        `json:"limit,omitempty"`
	Offset     int        `json:"offset,omitempty"`
}

// SavedFilter persists named user/shared/predefined filters in SQLite.
type SavedFilter struct {
	FilterID      string `json:"filter_id"`
	Name          string `json:"name"`
	Description   string `json:"description,omitempty"`
	OwnerUsername string `json:"owner_username"`
	Shared        bool   `json:"shared"`
	IsDefault     bool   `json:"is_default"`
	IsPredefined  bool   `json:"is_predefined"`
	// Scope names the view the filter was saved from (events, alerts, attempts, sessions, ...).
	Scope     string      `json:"scope"`
	Filter    QueryFilter `json:"filter"`
	CreatedAt time.Time   `json:"created_at"`
	UpdatedAt time.Time   `json:"updated_at"`
}

// ActivityTrendPoint aggregates SQLite event & alert volume per UTC time bucket for Security Alerts charts.
type ActivityTrendPoint struct {
	Bucket      string `json:"bucket"`
	TotalEvents int64  `json:"total_events"`
	Allowed     int64  `json:"allowed"`
	Denied      int64  `json:"denied"`
	Failed      int64  `json:"failed"`
	Alerts      int64  `json:"alerts"`
}

// SecurityAlertsSummary reports real SQLite counters across alert lifecycle, severity, outcomes, and trends.
type SecurityAlertsSummary struct {
	TotalAlerts        int64                `json:"total_alerts"`
	NewAlerts          int64                `json:"new_alerts"`
	AcknowledgedAlerts int64                `json:"acknowledged_alerts"`
	Investigating      int64                `json:"investigating_alerts"`
	ResolvedAlerts     int64                `json:"resolved_alerts"`
	SuppressedAlerts   int64                `json:"suppressed_alerts"`
	ReopenedAlerts     int64                `json:"reopened_alerts"`
	CriticalAlerts     int64                `json:"critical_alerts"`
	HighAlerts         int64                `json:"high_alerts"`
	MediumAlerts       int64                `json:"medium_alerts"`
	LowAlerts          int64                `json:"low_alerts"`
	InfoAlerts         int64                `json:"info_alerts"`
	AllowedAttempts    int64                `json:"allowed_attempts"`
	DeniedAttempts     int64                `json:"denied_attempts"`
	FailedOperations   int64                `json:"failed_operations"`
	UnknownOutcomes    int64                `json:"unknown_outcomes"`
	Trends             []ActivityTrendPoint `json:"trends"`
}

// RemoteSessionSummary represents an evidence-based authentication session correlated to processes & events.
type RemoteSessionSummary struct {
	SessionKey    string    `json:"session_key"`
	SessionID     string    `json:"session_id"`
	LogonID       string    `json:"logon_id,omitempty"`
	HostID        string    `json:"host_id"`
	OS            string    `json:"os"`
	LoginUsername string    `json:"login_username"`
	RemoteIP      string    `json:"remote_ip"`
	RemotePort    uint16    `json:"remote_port,omitempty"`
	Protocol      AuthType  `json:"protocol"`
	Terminal      string    `json:"terminal,omitempty"`
	StartedAt     time.Time `json:"started_at"`
	// StartSource is "auth_time" when the OS reported the authentication time, otherwise
	// "first_observed_event" (the earliest recorded filesystem activity in the session).
	StartSource string     `json:"start_source"`
	LastSeenAt  time.Time  `json:"last_seen_at"`
	EndedAt     *time.Time `json:"ended_at,omitempty"`
	// EndSource explains session end evidence; "not_observed" when no logout was recorded.
	EndSource  string `json:"end_source"`
	Status     string `json:"status"`
	Correlated bool   `json:"correlated"`
	// Attribution summarises the weakest attribution confidence among the session's events.
	Attribution  AttributionConfidence `json:"attribution"`
	ProcessCount int64                 `json:"process_count"`
	EventCount   int64                 `json:"event_count"`
	DeniedCount  int64                 `json:"denied_count"`
	Processes    []string              `json:"processes,omitempty"`
}

// PrincipalActivitySummary breaks down filesystem activity by process identity or user without
// conflating unrelated processes sharing a username.
type PrincipalActivitySummary struct {
	PrincipalKey   string    `json:"principal_key"`
	ProcessKey     string    `json:"process_key"`
	ActorKey       string    `json:"actor_key"`
	Username       string    `json:"username"`
	ActorType      ActorType `json:"actor_type"`
	ServiceName    string    `json:"service_name,omitempty"`
	PID            uint32    `json:"pid"`
	PPID           uint32    `json:"ppid"`
	Executable     string    `json:"executable"`
	ExecutableHash string    `json:"executable_hash,omitempty"`
	SigningID      string    `json:"signing_id,omitempty"`
	HostID         string    `json:"host_id"`
	OS             string    `json:"os"`
	FilesAccessed  int64     `json:"files_accessed"`
	DirsAccessed   int64     `json:"dirs_accessed"`
	ReadOps        int64     `json:"read_ops"`
	WriteOps       int64     `json:"write_ops"`
	CreateOps      int64     `json:"create_ops"`
	DeleteOps      int64     `json:"delete_ops"`
	PermChanges    int64     `json:"perm_changes"`
	OwnerChanges   int64     `json:"owner_changes"`
	FailedOps      int64     `json:"failed_ops"`
	DeniedOps      int64     `json:"denied_ops"`
	SessionCount   int64     `json:"session_count"`
	RemoteIPs      []string  `json:"remote_ips,omitempty"`
	LastActivityAt time.Time `json:"last_activity_at"`
}

// SystemChangeKind classifies rows of the unified System Changes timeline.
type SystemChangeKind string

const (
	SystemChangeFileEvent        SystemChangeKind = "FILE_EVENT"
	SystemChangePolicy           SystemChangeKind = "POLICY_CHANGE"
	SystemChangeAgentLifecycle   SystemChangeKind = "AGENT_LIFECYCLE"
	SystemChangeCollectorFailure SystemChangeKind = "COLLECTOR_FAILURE"
	SystemChangeMonitoringGap    SystemChangeKind = "MONITORING_GAP"
)

// SystemChangeRecord is one entry of the System Changes security view. Each row references its
// authoritative source record (events, configuration_audit, agent_lifecycle, monitoring_health or
// event_loss_records) rather than copying it into another table.
type SystemChangeRecord struct {
	Kind      SystemChangeKind `json:"kind"`
	Category  string           `json:"category"`
	SourceRef string           `json:"source_ref"`
	Timestamp time.Time        `json:"timestamp"`
	HostID    string           `json:"host_id,omitempty"`
	OS        string           `json:"os,omitempty"`
	Username  string           `json:"username,omitempty"`
	Process   string           `json:"process,omitempty"`
	PID       uint32           `json:"pid,omitempty"`
	Severity  Severity         `json:"severity"`
	Operation string           `json:"operation,omitempty"`
	Outcome   string           `json:"outcome,omitempty"`
	Path      string           `json:"path,omitempty"`
	Summary   string           `json:"summary"`
}

// AccessAttemptView pairs an ATTEMPT-phase event with its correlated RESULT (by common
// CorrelationID). A missing result is reported explicitly and never assumed to be success.
type AccessAttemptView struct {
	SeqID           int64      `json:"seq_id"`
	Attempt         Event      `json:"attempt"`
	ResultObserved  bool       `json:"result_observed"`
	ResultEventID   string     `json:"result_event_id,omitempty"`
	ResultOutcome   Outcome    `json:"result_outcome,omitempty"`
	ResultTimestamp *time.Time `json:"result_timestamp,omitempty"`
	ResultStatus    string     `json:"result_status"` // human readable, e.g. "NO RESULT OBSERVED"
}

// AgentLifecycleRecord captures monitoring service start/stop and reload transitions.
type AgentLifecycleRecord struct {
	RecordID  string    `json:"record_id"`
	Action    string    `json:"action"` // SERVICE_START, SERVICE_STOP, POLICY_RELOAD, RULES_RELOAD
	HostID    string    `json:"host_id"`
	OS        string    `json:"os"`
	Backend   string    `json:"backend"`
	Detail    string    `json:"detail,omitempty"`
	CreatedAt time.Time `json:"created_at"`
}
