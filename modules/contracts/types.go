package contracts

import "time"

// Operation enumerates the canonical filesystem and security operations monitored across platforms.
type Operation string

const (
	OpFileCreate              Operation = "FILE_CREATE"
	OpDirectoryCreate         Operation = "DIRECTORY_CREATE"
	OpFileOpen                Operation = "FILE_OPEN"
	OpFileRead                Operation = "FILE_READ"
	OpFileWrite               Operation = "FILE_WRITE"
	OpFileDelete              Operation = "FILE_DELETE"
	OpDirectoryDelete         Operation = "DIRECTORY_DELETE"
	OpFileRename              Operation = "FILE_RENAME"
	OpFileMove                Operation = "FILE_MOVE"
	OpFileCopy                Operation = "FILE_COPY"
	OpFileTruncate            Operation = "FILE_TRUNCATE"
	OpDirectoryList           Operation = "DIRECTORY_LIST"
	OpDirectoryTraverse       Operation = "DIRECTORY_TRAVERSE"
	OpFileExecute             Operation = "FILE_EXECUTE"
	OpMetadataRead            Operation = "METADATA_READ"
	OpMetadataChange          Operation = "METADATA_CHANGE"
	OpPermissionChange        Operation = "PERMISSION_CHANGE"
	OpOwnerChange             Operation = "OWNER_CHANGE"
	OpGroupChange             Operation = "GROUP_CHANGE"
	OpACLChange               Operation = "ACL_CHANGE"
	OpSymlinkCreate           Operation = "SYMLINK_CREATE"
	OpHardlinkCreate          Operation = "HARDLINK_CREATE"
	OpExtendedAttributeChange Operation = "EXTENDED_ATTRIBUTE_CHANGE"
	OpFileAttributeChange     Operation = "FILE_ATTRIBUTE_CHANGE"
)

// AllOperations returns every mandatory canonical operation supported by the shared contract.
func AllOperations() []Operation {
	return []Operation{
		OpFileCreate,
		OpDirectoryCreate,
		OpFileOpen,
		OpFileRead,
		OpFileWrite,
		OpFileDelete,
		OpDirectoryDelete,
		OpFileRename,
		OpFileMove,
		OpFileCopy,
		OpFileTruncate,
		OpDirectoryList,
		OpDirectoryTraverse,
		OpFileExecute,
		OpMetadataRead,
		OpMetadataChange,
		OpPermissionChange,
		OpOwnerChange,
		OpGroupChange,
		OpACLChange,
		OpSymlinkCreate,
		OpHardlinkCreate,
		OpExtendedAttributeChange,
		OpFileAttributeChange,
	}
}

var validOperations = func() map[Operation]struct{} {
	m := make(map[Operation]struct{}, 24)
	for _, op := range AllOperations() {
		m[op] = struct{}{}
	}
	return m
}()

// IsValid reports whether op is one of the canonical operations.
func (op Operation) IsValid() bool {
	_, ok := validOperations[op]
	return ok
}

// EventPhase distinguishes pre-operation attempt observation, post-operation completion, and reconciliation.
type EventPhase string

const (
	PhaseAttempt        EventPhase = "ATTEMPT"
	PhaseResult         EventPhase = "RESULT"
	PhaseReconciliation EventPhase = "RECONCILIATION"
)

// Outcome captures the security/execution status of an attempted or completed filesystem operation.
type Outcome string

const (
	OutcomePending   Outcome = "PENDING"
	OutcomeAllowed   Outcome = "ALLOWED"
	OutcomeDenied    Outcome = "DENIED"
	OutcomeFailed    Outcome = "FAILED"
	OutcomeCompleted Outcome = "COMPLETED"
	OutcomeUnknown   Outcome = "UNKNOWN"
)

// IsFailure reports whether Outcome represents a blocked or failed attempt.
func (o Outcome) IsFailure() bool {
	return o == OutcomeDenied || o == OutcomeFailed
}

// ObjectType describes the target filesystem object category.
type ObjectType string

const (
	ObjectFile                ObjectType = "FILE"
	ObjectDirectory           ObjectType = "DIRECTORY"
	ObjectSymlink             ObjectType = "SYMLINK"
	ObjectJunction            ObjectType = "JUNCTION"
	ObjectReparsePoint        ObjectType = "REPARSE_POINT"
	ObjectAlternateDataStream ObjectType = "ALTERNATE_DATA_STREAM"
	ObjectUnknown             ObjectType = "UNKNOWN"
)

// ActorType classifies the initiator of a filesystem access attempt.
type ActorType string

const (
	ActorLocalUser      ActorType = "LOCAL_USER"
	ActorRemoteUser     ActorType = "REMOTE_USER"
	ActorServiceAccount ActorType = "SERVICE_ACCOUNT"
	ActorApplication    ActorType = "APPLICATION"
	ActorSystemProcess  ActorType = "SYSTEM_PROCESS"
	ActorUnknown        ActorType = "UNKNOWN"
)

// AuthType describes the authentication or session origin mechanism.
type AuthType string

const (
	AuthInteractive   AuthType = "INTERACTIVE"
	AuthSSH           AuthType = "SSH"
	AuthRDP           AuthType = "RDP"
	AuthSMB           AuthType = "SMB"
	AuthVPN           AuthType = "VPN"
	AuthRemoteMgmt    AuthType = "REMOTE_MGMT"
	AuthService       AuthType = "SERVICE"
	AuthScheduledTask AuthType = "SCHEDULED_TASK"
	AuthSystem        AuthType = "SYSTEM"
	AuthUnknown       AuthType = "UNKNOWN"
)

// AttributionConfidence indicates confidence in actor/session correlation.
type AttributionConfidence string

const (
	ConfidenceHigh    AttributionConfidence = "HIGH"
	ConfidenceMedium  AttributionConfidence = "MEDIUM"
	ConfidenceLow     AttributionConfidence = "LOW"
	ConfidenceUnknown AttributionConfidence = "UNKNOWN"
)

// HealthState communicates monitoring pipeline and collector health.
type HealthState string

const (
	HealthHealthy      HealthState = "HEALTHY"
	HealthDegraded     HealthState = "DEGRADED"
	HealthGapDetected  HealthState = "GAP_DETECTED"
	HealthDisconnected HealthState = "DISCONNECTED"
	HealthStopped      HealthState = "STOPPED"
)

// Severity defines alert urgency levels.
type Severity string

const (
	SeverityInfo     Severity = "INFO"
	SeverityLow      Severity = "LOW"
	SeverityMedium   Severity = "MEDIUM"
	SeverityHigh     Severity = "HIGH"
	SeverityCritical Severity = "CRITICAL"
)

// SymlinkMode configures how protected root evaluation handles symbolic links and junctions.
type SymlinkMode string

const (
	SymlinkResolveWithinRoot SymlinkMode = "RESOLVE_WITHIN_ROOT"
	SymlinkFollow            SymlinkMode = "FOLLOW"
	SymlinkNoFollow          SymlinkMode = "NO_FOLLOW"
)

// Actor identifies the human user, service account, or system principal behind an event.
type Actor struct {
	Type            ActorType `json:"type"`
	Username        string    `json:"username"`
	UID             *uint32   `json:"uid,omitempty"`
	GID             *uint32   `json:"gid,omitempty"`
	EffectiveUID    *uint32   `json:"effective_uid,omitempty"`
	EffectiveGID    *uint32   `json:"effective_gid,omitempty"`
	WindowsSID      string    `json:"windows_sid,omitempty"`
	ServiceIdentity string    `json:"service_identity,omitempty"`
	AuthType        AuthType  `json:"auth_type"`
}

// ProcessIdentity identifies a process unambiguously across PID reuse.
type ProcessIdentity struct {
	PID              uint32    `json:"pid"`
	PPID             uint32    `json:"ppid"`
	StartTime        time.Time `json:"start_time,omitempty"`
	Executable       string    `json:"executable,omitempty"`
	ExecutableSHA256 string    `json:"executable_sha256,omitempty"`
	CommandLine      string    `json:"command_line,omitempty"`
	SigningID        string    `json:"signing_id,omitempty"`
	TeamID           string    `json:"team_id,omitempty"`
	Signed           bool      `json:"signed"`
	SignatureStatus  string    `json:"signature_status,omitempty"`
	AuditToken       string    `json:"audit_token,omitempty"`
	ProcessGUID      string    `json:"process_guid,omitempty"`
}

// SessionContext carries interactive or remote authentication session attribution.
type SessionContext struct {
	SessionID       string    `json:"session_id,omitempty"`
	LogonID         string    `json:"logon_id,omitempty"`
	Terminal        string    `json:"terminal,omitempty"`
	Protocol        AuthType  `json:"protocol"`
	RemoteIP        string    `json:"remote_ip,omitempty"`
	RemotePort      uint16    `json:"remote_port,omitempty"`
	LoginUsername   string    `json:"login_username,omitempty"`
	AuthTime        time.Time `json:"auth_time,omitempty"`
	ProcessAncestry []string  `json:"process_ancestry,omitempty"`
	Correlated      bool      `json:"correlated"`
}

// FilesystemObject captures canonical platform path and object identity details.
type FilesystemObject struct {
	ObjectType    ObjectType `json:"object_type"`
	ObjectID      string     `json:"object_id,omitempty"`
	VolumeID      string     `json:"volume_id,omitempty"`
	Path          string     `json:"path"`
	CanonicalPath string     `json:"canonical_path,omitempty"`
	StreamName    string     `json:"stream_name,omitempty"`
	ReparseTag    uint32     `json:"reparse_tag,omitempty"`
	LinkTarget    string     `json:"link_target,omitempty"`
}

// FileMetadata stores observable filesystem metadata before or after an operation.
type FileMetadata struct {
	Size        int64     `json:"size"`
	Mode        uint32    `json:"mode"`
	OwnerUID    *uint32   `json:"owner_uid,omitempty"`
	GroupGID    *uint32   `json:"group_gid,omitempty"`
	OwnerSID    string    `json:"owner_sid,omitempty"`
	Permissions string    `json:"permissions,omitempty"`
	ModTime     time.Time `json:"mod_time,omitempty"`
	ChangeTime  time.Time `json:"change_time,omitempty"`
	Attributes  uint32    `json:"attributes,omitempty"`
	ACLHash     string    `json:"acl_hash,omitempty"`
	Inode       uint64    `json:"inode,omitempty"`
	DeviceID    uint64    `json:"device_id,omitempty"`
	FileIndex   string    `json:"file_index,omitempty"`
	USN         uint64    `json:"usn,omitempty"`
}

// NativeStatusInfo preserves OS-specific error/status information without lossy translation.
type NativeStatusInfo struct {
	System string `json:"system"` // "errno", "NTSTATUS", "es_auth_result", "none"
	Code   int64  `json:"code"`
	Name   string `json:"name,omitempty"`
	Raw    string `json:"raw,omitempty"`
}

// Event is the single authoritative security event contract emitted by collectors and stored by core.
type Event struct {
	EventID               string                `json:"event_id"`
	CorrelationID         string                `json:"correlation_id"`
	AgentID               string                `json:"agent_id"`
	HostID                string                `json:"host_id"`
	OS                    string                `json:"os"`
	BootID                string                `json:"boot_id"`
	SourceBackend         string                `json:"source_backend"`
	SourceEventID         string                `json:"source_event_id,omitempty"`
	EventPhase            EventPhase            `json:"event_phase"`
	Operation             Operation             `json:"operation"`
	ObjectType            ObjectType            `json:"object_type"`
	ObjectID              string                `json:"object_id,omitempty"`
	VolumeID              string                `json:"volume_id,omitempty"`
	CurrentPath           string                `json:"current_path"`
	OldPath               string                `json:"old_path,omitempty"`
	NewPath               string                `json:"new_path,omitempty"`
	RequestedAccess       []string              `json:"requested_access,omitempty"`
	Actor                 Actor                 `json:"actor"`
	Process               ProcessIdentity       `json:"process"`
	Session               SessionContext        `json:"session"`
	BeforeMetadata        *FileMetadata         `json:"before_metadata,omitempty"`
	AfterMetadata         *FileMetadata         `json:"after_metadata,omitempty"`
	Attempted             bool                  `json:"attempted"`
	Outcome               Outcome               `json:"outcome"`
	NativeStatus          NativeStatusInfo      `json:"native_status"`
	DenialReason          string                `json:"denial_reason,omitempty"`
	AttemptTimestamp      time.Time             `json:"attempt_timestamp"`
	ResultTimestamp       *time.Time            `json:"result_timestamp,omitempty"`
	CollectionTimestamp   time.Time             `json:"collection_timestamp"`
	IngestionTimestamp    time.Time             `json:"ingestion_timestamp"`
	AttributionConfidence AttributionConfidence `json:"attribution_confidence"`
	ObservedDirectly      bool                  `json:"observed_directly"`
	Notes                 string                `json:"notes,omitempty"`

	// Optional enrichment populated by the common core pipeline (never by platform collectors).
	// Empty means "not determined", which the UI renders as unavailable rather than inventing values.
	ProtectedRoot  string   `json:"protected_root,omitempty"`
	FileSystemType string   `json:"filesystem_type,omitempty"`
	MountPoint     string   `json:"mount_point,omitempty"`
	OSVersion      string   `json:"os_version,omitempty"`
	KernelVersion  string   `json:"kernel_version,omitempty"`
	Severity       Severity `json:"severity,omitempty"`
}

// PlatformCapabilities describes concrete monitoring coverage and known platform constraints.
type PlatformCapabilities struct {
	OS                         string                `json:"os"`
	BackendName                string                `json:"backend_name"`
	PreOperationAttempts       bool                  `json:"pre_operation_attempts"`
	PostOperationResults       bool                  `json:"post_operation_results"`
	DirectoryListingAttempts   bool                  `json:"directory_listing_attempts"`
	ExecutionAttempts          bool                  `json:"execution_attempts"`
	PermissionChangeAttempts   bool                  `json:"permission_change_attempts"`
	RemoteSessionCorrelation   bool                  `json:"remote_session_correlation"`
	ReconciliationSource       string                `json:"reconciliation_source"`
	SupportedOperations        []Operation           `json:"supported_operations"`
	OperationCapabilities      []OperationCapability `json:"operation_capabilities,omitempty"`
	KnownLimitations           []string              `json:"known_limitations,omitempty"`
	PrivilegeSummary           string                `json:"privilege_summary,omitempty"`
	NativeArtifactCompiled     bool                  `json:"native_artifact_compiled"`
	RequiresElevatedPrivileges bool                  `json:"requires_elevated_privileges"`
}

// HealthStatus reports live status of a collector or the core monitoring pipeline.
type HealthStatus struct {
	State            HealthState `json:"state"`
	Backend          string      `json:"backend"`
	Message          string      `json:"message,omitempty"`
	Connected        bool        `json:"connected"`
	QueueDepth       int         `json:"queue_depth"`
	QueueCapacity    int         `json:"queue_capacity"`
	DroppedEvents    uint64      `json:"dropped_events"`
	NativeLostEvents uint64      `json:"native_lost_events"`
	LastEventAt      *time.Time  `json:"last_event_at,omitempty"`
	LastHeartbeatAt  time.Time   `json:"last_heartbeat_at"`
	ActiveGap        bool        `json:"active_gap"`
}

// MonitoringGap captures any period where event coverage was incomplete due to overflow or disconnect.
type MonitoringGap struct {
	GapID               string     `json:"gap_id"`
	Backend             string     `json:"backend"`
	Reason              string     `json:"reason"`
	StartedAt           time.Time  `json:"started_at"`
	EndedAt             *time.Time `json:"ended_at,omitempty"`
	EstimatedLost       uint64     `json:"estimated_lost"`
	Reconciled          bool       `json:"reconciled"`
	ReconciliationNotes string     `json:"reconciliation_notes,omitempty"`
}

// Alert represents a policy-triggered notification possibly grouping multiple events.
type Alert struct {
	AlertID       string    `json:"alert_id"`
	RuleName      string    `json:"rule_name"`
	Severity      Severity  `json:"severity"`
	CreatedAt     time.Time `json:"created_at"`
	CorrelationID string    `json:"correlation_id,omitempty"`
	EventIDs      []string  `json:"event_ids"`
	GroupedCount  int       `json:"grouped_count"`
	Summary       string    `json:"summary"`
	Path          string    `json:"path"`
	Operation     Operation `json:"operation"`
	Outcome       Outcome   `json:"outcome"`
	Actor         string    `json:"actor"`
	RemoteIP      string    `json:"remote_ip,omitempty"`
	HostID        string    `json:"host_id,omitempty"`
	OS            string    `json:"os,omitempty"`
	// RuleID links alerts raised by SQLite-configured rules back to their rule definition.
	RuleID string `json:"rule_id,omitempty"`
	// Category classifies the alert (access_denied, file_change, monitoring_health, ...).
	Category string `json:"category,omitempty"`
}

// DeliveryRecord tracks alert delivery attempts across notification channels.
type DeliveryRecord struct {
	DeliveryID  string     `json:"delivery_id"`
	AlertID     string     `json:"alert_id"`
	Channel     string     `json:"channel"` // smtp, webhook, syslog, log
	Status      string     `json:"status"`  // PENDING, DELIVERED, FAILED
	Attempts    int        `json:"attempts"`
	LastError   string     `json:"last_error,omitempty"`
	DeliveredAt *time.Time `json:"delivered_at,omitempty"`
	UpdatedAt   time.Time  `json:"updated_at"`
}
