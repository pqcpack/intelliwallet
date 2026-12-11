package contracts

import "time"

// CapabilityStatus expresses runtime support fidelity for an OS monitoring capability.
type CapabilityStatus string

const (
	CapSupported          CapabilityStatus = "SUPPORTED"
	CapPartiallySupported CapabilityStatus = "PARTIALLY_SUPPORTED"
	CapUnavailable        CapabilityStatus = "UNAVAILABLE"
	CapRequiresPrivilege  CapabilityStatus = "REQUIRES_PRIVILEGE"
	CapNotValidated       CapabilityStatus = "NOT_VALIDATED"
)

// OperationCapability details dynamic observability of a single Operation on the active host.
type OperationCapability struct {
	Operation              Operation        `json:"operation"`
	Label                  string           `json:"label"`
	Category               string           `json:"category"`
	Status                 CapabilityStatus `json:"status"`
	AttemptsObservable     bool             `json:"attempts_observable"`
	OutcomesObservable     bool             `json:"outcomes_observable"`
	ActorIdentified        bool             `json:"actor_identified"`
	RemoteSessionAvailable bool             `json:"remote_session_available"`
	Limitations            string           `json:"limitations,omitempty"`
	RequiredPrivileges     string           `json:"required_privileges,omitempty"`
}

// MountBoundaryPolicy defines behavior across filesystem mount boundaries.
type MountBoundaryPolicy string

const (
	MountBoundaryStayOnDevice MountBoundaryPolicy = "STAY_ON_MOUNT"
	MountBoundaryCrossMounts  MountBoundaryPolicy = "MONITOR_MOUNTED"
)

// AccessAttemptPolicy distinguishes pre-op attempt capture from post-op outcome and alerting rules.
type AccessAttemptPolicy struct {
	CaptureAttempt bool `json:"capture_attempt" yaml:"capture_attempt"`
	CaptureResult  bool `json:"capture_result" yaml:"capture_result"`
	AlertAllowed   bool `json:"alert_allowed" yaml:"alert_allowed"`
	AlertDenied    bool `json:"alert_denied" yaml:"alert_denied"`
	AlertFailed    bool `json:"alert_failed" yaml:"alert_failed"`
	AlertUnknown   bool `json:"alert_unknown" yaml:"alert_unknown"`
}

// OperationPolicy holds all granular UI monitoring checkboxes and per-operation attempt/result rules.
type OperationPolicy struct {
	// Access monitoring
	OpenAttempt         bool `json:"open_attempt" yaml:"open_attempt"`
	ReadAttempt         bool `json:"read_attempt" yaml:"read_attempt"`
	WriteAttempt        bool `json:"write_attempt" yaml:"write_attempt"`
	ExecuteAttempt      bool `json:"execute_attempt" yaml:"execute_attempt"`
	ListAttempt         bool `json:"list_attempt" yaml:"list_attempt"`
	TraverseAttempt     bool `json:"traverse_attempt" yaml:"traverse_attempt"`
	MetadataReadAttempt bool `json:"metadata_read_attempt" yaml:"metadata_read_attempt"`

	// Creation and modification
	FileCreate   bool `json:"file_create" yaml:"file_create"`
	FolderCreate bool `json:"folder_create" yaml:"folder_create"`
	FileModify   bool `json:"file_modify" yaml:"file_modify"`
	FileAppend   bool `json:"file_append" yaml:"file_append"`
	FileTruncate bool `json:"file_truncate" yaml:"file_truncate"`
	FileReplace  bool `json:"file_replace" yaml:"file_replace"`

	// Deletion and movement
	FileDelete   bool `json:"file_delete" yaml:"file_delete"`
	FolderDelete bool `json:"folder_delete" yaml:"folder_delete"`
	FileRename   bool `json:"file_rename" yaml:"file_rename"`
	FolderRename bool `json:"folder_rename" yaml:"folder_rename"`
	FileMove     bool `json:"file_move" yaml:"file_move"`
	FolderMove   bool `json:"folder_move" yaml:"folder_move"`
	FileCopy     bool `json:"file_copy" yaml:"file_copy"`
	FolderCopy   bool `json:"folder_copy" yaml:"folder_copy"`
	FileClone    bool `json:"file_clone" yaml:"file_clone"`

	// Security metadata
	PermissionChange        bool `json:"permission_change" yaml:"permission_change"`
	OwnerChange             bool `json:"owner_change" yaml:"owner_change"`
	GroupChange             bool `json:"group_change" yaml:"group_change"`
	ACLChange               bool `json:"acl_change" yaml:"acl_change"`
	ExtendedAttributeChange bool `json:"extended_attribute_change" yaml:"extended_attribute_change"`
	TimestampChange         bool `json:"timestamp_change" yaml:"timestamp_change"`
	AttributeChange         bool `json:"attribute_change" yaml:"attribute_change"`

	// Links
	SymlinkCreate  bool `json:"symlink_create" yaml:"symlink_create"`
	SymlinkModify  bool `json:"symlink_modify" yaml:"symlink_modify"`
	HardlinkCreate bool `json:"hardlink_create" yaml:"hardlink_create"`

	// Scope
	MonitorNewSubdirs bool     `json:"monitor_new_subdirs" yaml:"monitor_new_subdirs"`
	MonitorMountedFS  bool     `json:"monitor_mounted_fs" yaml:"monitor_mounted_fs"`
	ExcludedPatterns  []string `json:"excluded_patterns,omitempty" yaml:"excluded_patterns,omitempty"`

	// Per-operation attempt/result/outcome alert policy
	PerOperation map[Operation]AccessAttemptPolicy `json:"per_operation,omitempty" yaml:"per_operation,omitempty"`
}

// DefaultOperationPolicy returns safe security defaults observing attempts and denials.
func DefaultOperationPolicy() OperationPolicy {
	p := OperationPolicy{
		OpenAttempt:             true,
		ReadAttempt:             true,
		WriteAttempt:            true,
		ExecuteAttempt:          true,
		ListAttempt:             true,
		TraverseAttempt:         true,
		MetadataReadAttempt:     true,
		FileCreate:              true,
		FolderCreate:            true,
		FileModify:              true,
		FileAppend:              true,
		FileTruncate:            true,
		FileReplace:             true,
		FileDelete:              true,
		FolderDelete:            true,
		FileRename:              true,
		FolderRename:            true,
		FileMove:                true,
		FolderMove:              true,
		FileCopy:                true,
		FolderCopy:              true,
		FileClone:               true,
		PermissionChange:        true,
		OwnerChange:             true,
		GroupChange:             true,
		ACLChange:               true,
		ExtendedAttributeChange: true,
		TimestampChange:         true,
		AttributeChange:         true,
		SymlinkCreate:           true,
		SymlinkModify:           true,
		HardlinkCreate:          true,
		MonitorNewSubdirs:       true,
		PerOperation:            make(map[Operation]AccessAttemptPolicy, 24),
	}
	for _, op := range AllOperations() {
		p.PerOperation[op] = AccessAttemptPolicy{
			CaptureAttempt: true,
			CaptureResult:  true,
			AlertDenied:    true,
			AlertFailed:    true,
			AlertUnknown:   true,
		}
	}
	return p
}

// IsOperationEnabled reports whether the canonical operation is enabled by checkbox flags.
func (p OperationPolicy) IsOperationEnabled(op Operation) bool {
	switch op {
	case OpFileOpen:
		return p.OpenAttempt
	case OpFileRead:
		return p.ReadAttempt
	case OpFileWrite:
		return p.WriteAttempt || p.FileModify || p.FileAppend || p.FileReplace
	case OpFileExecute:
		return p.ExecuteAttempt
	case OpDirectoryList:
		return p.ListAttempt
	case OpDirectoryTraverse:
		return p.TraverseAttempt
	case OpMetadataRead:
		return p.MetadataReadAttempt
	case OpFileCreate:
		return p.FileCreate
	case OpDirectoryCreate:
		return p.FolderCreate
	case OpFileTruncate:
		return p.FileTruncate
	case OpFileDelete:
		return p.FileDelete
	case OpDirectoryDelete:
		return p.FolderDelete
	case OpFileRename:
		return p.FileRename || p.FolderRename
	case OpFileMove:
		return p.FileMove || p.FolderMove
	case OpFileCopy:
		return p.FileCopy || p.FolderCopy || p.FileClone
	case OpPermissionChange:
		return p.PermissionChange
	case OpOwnerChange:
		return p.OwnerChange
	case OpGroupChange:
		return p.GroupChange
	case OpACLChange:
		return p.ACLChange
	case OpExtendedAttributeChange:
		return p.ExtendedAttributeChange
	case OpMetadataChange:
		return p.TimestampChange
	case OpFileAttributeChange:
		return p.AttributeChange
	case OpSymlinkCreate:
		return p.SymlinkCreate || p.SymlinkModify
	case OpHardlinkCreate:
		return p.HardlinkCreate
	default:
		return true
	}
}

// AttemptPolicyFor returns the effective AccessAttemptPolicy for op.
func (p OperationPolicy) AttemptPolicyFor(op Operation, fallback AlertPolicy) AccessAttemptPolicy {
	if p.PerOperation != nil {
		if pol, ok := p.PerOperation[op]; ok {
			return pol
		}
	}
	return AccessAttemptPolicy{
		CaptureAttempt: true,
		CaptureResult:  true,
		AlertAllowed:   fallback.AlertAllowed,
		AlertDenied:    fallback.AlertDenied,
		AlertFailed:    fallback.AlertFailed,
		AlertUnknown:   fallback.AlertUnknown,
	}
}

// AlertPolicy specifies profile-level alerting rules across outcomes and severity.
type AlertPolicy struct {
	Enabled         bool     `json:"enabled" yaml:"enabled"`
	AlertAllowed    bool     `json:"alert_allowed" yaml:"alert_allowed"`
	AlertDenied     bool     `json:"alert_denied" yaml:"alert_denied"`
	AlertFailed     bool     `json:"alert_failed" yaml:"alert_failed"`
	AlertUnknown    bool     `json:"alert_unknown" yaml:"alert_unknown"`
	Severity        Severity `json:"severity" yaml:"severity"`
	GroupWindowSec  int      `json:"group_window_sec" yaml:"group_window_sec"`
	RateLimitPerMin int      `json:"rate_limit_per_min" yaml:"rate_limit_per_min"`
}

// MonitoringRoot represents an active protected directory derived from a MonitoringProfile.
type MonitoringRoot struct {
	ProfileID         string              `json:"profile_id"`
	Path              string              `json:"path"`
	Recursive         bool                `json:"recursive"`
	MonitorNewSubdirs bool                `json:"monitor_new_subdirs"`
	SymlinkPolicy     SymlinkMode         `json:"symlink_policy"`
	MountPolicy       MountBoundaryPolicy `json:"mount_policy"`
	ExclusionRules    []string            `json:"exclusion_rules,omitempty"`
}

// MonitoringProfile is the authoritative SQLite-backed folder monitoring configuration unit.
type MonitoringProfile struct {
	ID                  string              `json:"id" yaml:"id"`
	Name                string              `json:"name" yaml:"name"`
	Description         string              `json:"description" yaml:"description"`
	Path                string              `json:"path" yaml:"path"`
	OS                  string              `json:"os" yaml:"os"`
	Enabled             bool                `json:"enabled" yaml:"enabled"`
	Recursive           bool                `json:"recursive" yaml:"recursive"`
	SymlinkPolicy       SymlinkMode         `json:"symlink_policy" yaml:"symlink_policy"`
	MountBoundaryPolicy MountBoundaryPolicy `json:"mount_boundary_policy" yaml:"mount_boundary_policy"`
	ExclusionRules      []string            `json:"exclusion_rules,omitempty" yaml:"exclusion_rules,omitempty"`
	OperationPolicies   OperationPolicy     `json:"operation_policies" yaml:"operation_policies"`
	AlertPolicies       AlertPolicy         `json:"alert_policies" yaml:"alert_policies"`
	CreatedAt           time.Time           `json:"created_at" yaml:"created_at"`
	UpdatedAt           time.Time           `json:"updated_at" yaml:"updated_at"`
	ConfigVersion       int64               `json:"config_version" yaml:"config_version"`
}

// ToProtectedRootConfig converts a MonitoringProfile into the collector-level root configuration.
func (m MonitoringProfile) ToProtectedRootConfig() ProtectedRootConfig {
	enabled := m.Enabled
	follow := m.SymlinkPolicy == SymlinkFollow
	var outcomes []Outcome
	if m.AlertPolicies.AlertAllowed {
		outcomes = append(outcomes, OutcomeAllowed)
	}
	if m.AlertPolicies.AlertDenied {
		outcomes = append(outcomes, OutcomeDenied)
	}
	if m.AlertPolicies.AlertFailed {
		outcomes = append(outcomes, OutcomeFailed)
	}
	if m.AlertPolicies.AlertUnknown {
		outcomes = append(outcomes, OutcomeUnknown)
	}
	ex := append([]string(nil), m.ExclusionRules...)
	ex = append(ex, m.OperationPolicies.ExcludedPatterns...)
	return ProtectedRootConfig{
		ID:                m.ID,
		Name:              m.Name,
		Path:              m.Path,
		Recursive:         m.Recursive,
		Enabled:           &enabled,
		FollowSymlinks:    &follow,
		SymlinkMode:       m.SymlinkPolicy,
		IncludeExclusions: ex,
		Criticality:       m.AlertPolicies.Severity,
		Monitor: &PathMonitorMask{
			OpenAttempt:           m.OperationPolicies.OpenAttempt,
			ReadAttempt:           m.OperationPolicies.ReadAttempt,
			WriteAttempt:          m.OperationPolicies.WriteAttempt || m.OperationPolicies.FileModify || m.OperationPolicies.FileAppend || m.OperationPolicies.FileReplace,
			ExecuteAttempt:        m.OperationPolicies.ExecuteAttempt,
			ListAttempt:           m.OperationPolicies.ListAttempt,
			TraverseAttempt:       m.OperationPolicies.TraverseAttempt,
			CreateAttempt:         m.OperationPolicies.FileCreate || m.OperationPolicies.FolderCreate || m.OperationPolicies.SymlinkCreate || m.OperationPolicies.HardlinkCreate,
			DeleteAttempt:         m.OperationPolicies.FileDelete || m.OperationPolicies.FolderDelete,
			RenameAttempt:         m.OperationPolicies.FileRename || m.OperationPolicies.FolderRename,
			MoveAttempt:           m.OperationPolicies.FileMove || m.OperationPolicies.FolderMove,
			MetadataReadAttempt:   m.OperationPolicies.MetadataReadAttempt,
			MetadataChangeAttempt: m.OperationPolicies.TimestampChange || m.OperationPolicies.AttributeChange || m.OperationPolicies.ExtendedAttributeChange,
			PermissionAttempt:     m.OperationPolicies.PermissionChange,
			OwnerAttempt:          m.OperationPolicies.OwnerChange,
			GroupAttempt:          m.OperationPolicies.GroupChange,
			ACLAttempt:            m.OperationPolicies.ACLChange,
		},
		Alert: &PathAlertConfig{
			Enabled:  m.AlertPolicies.Enabled,
			Severity: m.AlertPolicies.Severity,
			Outcomes: outcomes,
		},
	}
}

// ConfigurationRevision records an immutable configuration revision and activation outcome.
type ConfigurationRevision struct {
	Revision            int64     `json:"revision"`
	PreviousRevision    int64     `json:"previous_revision"`
	ChangedBy           string    `json:"changed_by"`
	ChangedAt           time.Time `json:"changed_at"`
	Summary             string    `json:"summary"`
	DiffJSON            string    `json:"diff_json"`
	SnapshotJSON        string    `json:"snapshot_json,omitempty"`
	ActivationSucceeded bool      `json:"activation_succeeded"`
	RollbackRequired    bool      `json:"rollback_required"`
	ActivationError     string    `json:"activation_error,omitempty"`
	Status              string    `json:"status"` // PENDING, ACTIVE, FAILED, ROLLED_BACK
}

// ConfigurationStatus summarizes active runtime configuration state.
type ConfigurationStatus struct {
	ActiveRevision     int64      `json:"active_revision"`
	PendingRevision    int64      `json:"pending_revision,omitempty"`
	State              string     `json:"state"` // ACTIVE, ACTIVATING, ROLLED_BACK, DEGRADED, FAILED, UNINITIALIZED
	LastActivatedAt    *time.Time `json:"last_activated_at,omitempty"`
	LastError          string     `json:"last_error,omitempty"`
	ActiveProfileCount int        `json:"active_profile_count"`
	ServiceConnected   bool       `json:"service_connected"`
	SetupCompleted     bool       `json:"setup_completed"`
}

// DirectoryEntry represents one filesystem root or subdirectory entry returned by DirectoryBrowser.
type DirectoryEntry struct {
	Name           string     `json:"name"`
	Path           string     `json:"path"`
	Volume         string     `json:"volume,omitempty"`
	FileSystemType string     `json:"filesystem_type,omitempty"`
	Permissions    string     `json:"permissions,omitempty"`
	DeviceID       uint64     `json:"device_id,omitempty"`
	ModTime        *time.Time `json:"mod_time,omitempty"`
	IsDir          bool       `json:"is_dir"`
	IsMountPoint   bool       `json:"is_mount_point"`
	IsSymlink      bool       `json:"is_symlink"`
	IsReparsePoint bool       `json:"is_reparse_point"`
	AccessDenied   bool       `json:"access_denied"`
	Selectable     bool       `json:"selectable"`
	ChildCountHint int        `json:"child_count_hint,omitempty"`
	Error          string     `json:"error,omitempty"`
}

// ControlRequest is the authenticated IPC request sent by the UI/CLI to the privileged service.
type ControlRequest struct {
	RequestID string `json:"request_id"`
	AuthToken string `json:"auth_token"`
	Action    string `json:"action"`
	Path      string `json:"path,omitempty"`
	Search    string `json:"search,omitempty"`
	Offset    int    `json:"offset,omitempty"`
	Limit     int    `json:"limit,omitempty"`
	Revision  int64  `json:"revision,omitempty"`
	Payload   []byte `json:"payload,omitempty"`
}

// ControlResponse is the structured IPC reply from the privileged service.
type ControlResponse struct {
	RequestID string `json:"request_id"`
	OK        bool   `json:"ok"`
	Error     string `json:"error,omitempty"`
	Payload   []byte `json:"payload,omitempty"`
}

// UserRole enumerates RBAC roles enforced across the web control plane.
type UserRole string

const (
	RoleAdministrator UserRole = "administrator"
	RoleOperator      UserRole = "operator"
	RoleViewer        UserRole = "viewer"
)

// IsValid reports whether UserRole is recognized.
func (r UserRole) IsValid() bool {
	return r == RoleAdministrator || r == RoleOperator || r == RoleViewer
}

// UserAccount stores authenticated web UI principals (never exposing password hashes or MFA secrets in JSON).
type UserAccount struct {
	UserID         string     `json:"user_id"`
	Username       string     `json:"username"`
	Role           UserRole   `json:"role"`
	PasswordHash   string     `json:"-"`
	MFAEnabled     bool       `json:"mfa_enabled"`
	MFASecret      string     `json:"-"`
	Disabled       bool       `json:"disabled"`
	FailedAttempts int        `json:"failed_attempts"`
	LockedUntil    *time.Time `json:"locked_until,omitempty"`
	LastLoginAt    *time.Time `json:"last_login_at,omitempty"`
	CreatedAt      time.Time  `json:"created_at"`
	UpdatedAt      time.Time  `json:"updated_at"`
}

// AuditRecord records every administrative and authentication action in SQLite.
type AuditRecord struct {
	AuditID   string    `json:"audit_id"`
	Username  string    `json:"username"`
	Role      UserRole  `json:"role"`
	Action    string    `json:"action"`
	Target    string    `json:"target"`
	Before    string    `json:"before,omitempty"`
	After     string    `json:"after,omitempty"`
	SourceIP  string    `json:"source_ip,omitempty"`
	Result    string    `json:"result"`
	Revision  int64     `json:"revision,omitempty"`
	CreatedAt time.Time `json:"created_at"`
}

// SystemSettings stores SQLite-persisted runtime settings replacing YAML.
type SystemSettings struct {
	EmailEnabled          bool   `json:"email_enabled" yaml:"email_enabled"`
	SMTPHost              string `json:"smtp_host" yaml:"smtp_host"`
	SMTPPort              int    `json:"smtp_port" yaml:"smtp_port"`
	SMTPUsername          string `json:"smtp_username" yaml:"smtp_username"`
	SMTPPassword          string `json:"smtp_password,omitempty" yaml:"smtp_password,omitempty"`
	SMTPFrom              string `json:"smtp_from" yaml:"smtp_from"`
	SMTPRecipients        string `json:"smtp_recipients" yaml:"smtp_recipients"`
	SMTPUseTLS            bool   `json:"smtp_use_tls" yaml:"smtp_use_tls"`
	WebhookEnabled        bool   `json:"webhook_enabled" yaml:"webhook_enabled"`
	WebhookURL            string `json:"webhook_url" yaml:"webhook_url"`
	WebhookSecret         string `json:"webhook_secret,omitempty" yaml:"webhook_secret,omitempty"`
	SyslogEnabled         bool   `json:"syslog_enabled" yaml:"syslog_enabled"`
	SyslogAddress         string `json:"syslog_address" yaml:"syslog_address"`
	SyslogTransport       string `json:"syslog_transport" yaml:"syslog_transport"`
	RetentionDays         int    `json:"retention_days" yaml:"retention_days"`
	AlertThrottlePerMin   int    `json:"alert_throttle_per_min" yaml:"alert_throttle_per_min"`
	EventGroupWindowSec   int    `json:"event_group_window_sec" yaml:"event_group_window_sec"`
	SessionTTLMinutes     int    `json:"session_ttl_minutes" yaml:"session_ttl_minutes"`
	MaxFailedLogins       int    `json:"max_failed_logins" yaml:"max_failed_logins"`
	LockoutMinutes        int    `json:"lockout_minutes" yaml:"lockout_minutes"`
	RemoteAdminEnabled    bool   `json:"remote_admin_enabled" yaml:"remote_admin_enabled"`
	RemoteAdminBindAddr   string `json:"remote_admin_bind_addr" yaml:"remote_admin_bind_addr"`
	RemoteAdminRequireTLS bool   `json:"remote_admin_require_tls" yaml:"remote_admin_require_tls"`
	RemoteAdminMTLS       bool   `json:"remote_admin_mtls" yaml:"remote_admin_mtls"`
}

// DefaultSystemSettings returns secure SQLite-persisted defaults (remote admin disabled, local bind only).
func DefaultSystemSettings() SystemSettings {
	return SystemSettings{
		SMTPPort:              587,
		SMTPUseTLS:            true,
		SyslogTransport:       "tcp_tls",
		RetentionDays:         90,
		AlertThrottlePerMin:   120,
		EventGroupWindowSec:   5,
		SessionTTLMinutes:     60,
		MaxFailedLogins:       5,
		LockoutMinutes:        15,
		RemoteAdminEnabled:    false,
		RemoteAdminBindAddr:   "127.0.0.1:8787",
		RemoteAdminRequireTLS: true,
	}
}

// DashboardSnapshot carries live agent status and operational counters for the UI and REST API.
type DashboardSnapshot struct {
	AgentStatus         string              `json:"agent_status"`
	OS                  string              `json:"os"`
	AgentVersion        string              `json:"agent_version"`
	CollectorHealth     HealthStatus        `json:"collector_health"`
	ConfigStatus        ConfigurationStatus `json:"config_status"`
	ProtectedRootCount  int                 `json:"protected_root_count"`
	MonitoredFSCount    int                 `json:"monitored_fs_count"`
	EventCount          int64               `json:"event_count"`
	AccessAttemptCount  int64               `json:"access_attempt_count"`
	AllowedCount        int64               `json:"allowed_count"`
	DeniedCount         int64               `json:"denied_count"`
	FailedCount         int64               `json:"failed_count"`
	UnknownCount        int64               `json:"unknown_count"`
	ActiveAlertCount    int64               `json:"active_alert_count"`
	MonitoringGapCount  int64               `json:"monitoring_gap_count"`
	CPUUsagePercent     float64             `json:"cpu_usage_percent"`
	RAMUsageMB          float64             `json:"ram_usage_mb"`
	EventsPerSec        float64             `json:"events_per_sec"`
	QueueUtilizationPct float64             `json:"queue_utilization_pct"`
	LastEventTimestamp  *time.Time          `json:"last_event_timestamp,omitempty"`
	ActiveGaps          []MonitoringGap     `json:"active_gaps,omitempty"`
}
