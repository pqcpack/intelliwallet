package contracts

import (
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"time"
)

// Authoritative configuration key constants shared across core, platform modules, and docs.
const (
	ConfigKeyVersion          = "version"
	ConfigKeyAgent            = "agent"
	ConfigKeyMonitoring       = "monitoring"
	ConfigKeyStorage          = "storage"
	ConfigKeyAlerts           = "alerts"
	ConfigKeyPerformance      = "performance"
	ConfigKeySession          = "session"
	ConfigKeyObservability    = "observability"
	ConfigKeyPlatform         = "platform"
	ConfigDefaultCorrelationS = 15
)

// AgentConfig is the authoritative YAML configuration structure for fswatch-agent.
type AgentConfig struct {
	Version       int                    `yaml:"version" json:"version"`
	Agent         AgentSection           `yaml:"agent" json:"agent"`
	Monitoring    MonitoringConfig       `yaml:"monitoring" json:"monitoring"`
	Storage       StorageConfig          `yaml:"storage" json:"storage"`
	Alerts        AlertingConfig         `yaml:"alerts" json:"alerts"`
	Performance   PerformanceConfig      `yaml:"performance" json:"performance"`
	Session       SessionConfig          `yaml:"session" json:"session"`
	Observability ObservabilityConfig    `yaml:"observability" json:"observability"`
	Platform      PlatformOverrideConfig `yaml:"platform" json:"platform"`
}

// AgentSection identifies this agent instance and data directories.
type AgentSection struct {
	Name        string `yaml:"name" json:"name"`
	AgentID     string `yaml:"agent_id" json:"agent_id"`
	StateDir    string `yaml:"state_dir" json:"state_dir"`
	LogDir      string `yaml:"log_dir" json:"log_dir"`
	Environment string `yaml:"environment" json:"environment"`
	MonitorOnly bool   `yaml:"monitor_only" json:"monitor_only"`
}

// EffectiveID returns the configured agent identifier.
func (a AgentSection) EffectiveID() string {
	if strings.TrimSpace(a.AgentID) != "" {
		return a.AgentID
	}
	return a.Name
}

// ProtectedRootConfig defines one protected filesystem root, operation mask, and per-path alerting.
type ProtectedRootConfig struct {
	ID                string           `yaml:"id" json:"id"`
	Name              string           `yaml:"name" json:"name"`
	Path              string           `yaml:"path" json:"path"`
	Recursive         bool             `yaml:"recursive" json:"recursive"`
	Enabled           *bool            `yaml:"enabled" json:"enabled,omitempty"`
	FollowSymlinks    *bool            `yaml:"follow_symlinks" json:"follow_symlinks,omitempty"`
	SymlinkMode       SymlinkMode      `yaml:"symlink_mode" json:"symlink_mode"`
	IncludeExclusions []string         `yaml:"exclusions" json:"exclusions"`
	Monitor           *PathMonitorMask `yaml:"monitor" json:"monitor,omitempty"`
	Alert             *PathAlertConfig `yaml:"alert" json:"alert,omitempty"`
	Criticality       Severity         `yaml:"criticality" json:"criticality"`
}

// IsEnabled reports whether this protected path is active (defaults to true if omitted).
func (r ProtectedRootConfig) IsEnabled() bool {
	if r.Enabled == nil {
		return true
	}
	return *r.Enabled
}

// EffectiveSymlinkMode returns the resolved SymlinkMode honoring follow_symlinks or symlink_mode.
func (r ProtectedRootConfig) EffectiveSymlinkMode() SymlinkMode {
	if r.SymlinkMode != "" {
		return r.SymlinkMode
	}
	if r.FollowSymlinks != nil {
		if *r.FollowSymlinks {
			return SymlinkFollow
		}
		return SymlinkNoFollow
	}
	return SymlinkResolveWithinRoot
}

// PathMonitorMask configures granular per-operation access-attempt selection on a protected path.
type PathMonitorMask struct {
	OpenAttempt           bool `yaml:"open_attempt" json:"open_attempt"`
	ReadAttempt           bool `yaml:"read_attempt" json:"read_attempt"`
	WriteAttempt          bool `yaml:"write_attempt" json:"write_attempt"`
	ExecuteAttempt        bool `yaml:"execute_attempt" json:"execute_attempt"`
	ListAttempt           bool `yaml:"list_attempt" json:"list_attempt"`
	TraverseAttempt       bool `yaml:"traverse_attempt" json:"traverse_attempt"`
	CreateAttempt         bool `yaml:"create_attempt" json:"create_attempt"`
	DeleteAttempt         bool `yaml:"delete_attempt" json:"delete_attempt"`
	RenameAttempt         bool `yaml:"rename_attempt" json:"rename_attempt"`
	MoveAttempt           bool `yaml:"move_attempt" json:"move_attempt"`
	MetadataReadAttempt   bool `yaml:"metadata_read_attempt" json:"metadata_read_attempt"`
	MetadataChangeAttempt bool `yaml:"metadata_change_attempt" json:"metadata_change_attempt"`
	PermissionAttempt     bool `yaml:"permission_attempt" json:"permission_attempt"`
	OwnerAttempt          bool `yaml:"owner_attempt" json:"owner_attempt"`
	GroupAttempt          bool `yaml:"group_attempt" json:"group_attempt"`
	ACLAttempt            bool `yaml:"acl_attempt" json:"acl_attempt"`
}

// AllowsOperation reports whether op is enabled under this path mask.
func (m *PathMonitorMask) AllowsOperation(op Operation) bool {
	if m == nil {
		return true
	}
	switch op {
	case OpFileOpen:
		return m.OpenAttempt
	case OpFileRead:
		return m.ReadAttempt
	case OpFileWrite, OpFileTruncate, OpFileCopy:
		return m.WriteAttempt
	case OpFileExecute:
		return m.ExecuteAttempt
	case OpDirectoryList:
		return m.ListAttempt
	case OpDirectoryTraverse:
		return m.TraverseAttempt
	case OpFileCreate, OpDirectoryCreate, OpSymlinkCreate, OpHardlinkCreate:
		return m.CreateAttempt
	case OpFileDelete, OpDirectoryDelete:
		return m.DeleteAttempt
	case OpFileRename:
		return m.RenameAttempt
	case OpFileMove:
		return m.MoveAttempt || m.RenameAttempt
	case OpMetadataRead:
		return m.MetadataReadAttempt
	case OpMetadataChange, OpExtendedAttributeChange, OpFileAttributeChange:
		return m.MetadataChangeAttempt
	case OpPermissionChange:
		return m.PermissionAttempt
	case OpOwnerChange:
		return m.OwnerAttempt
	case OpGroupChange:
		return m.GroupAttempt
	case OpACLChange:
		return m.ACLAttempt
	default:
		return true
	}
}

// PathAlertConfig enables outcome-based alerting directly on a protected path entry.
type PathAlertConfig struct {
	Enabled  bool      `yaml:"enabled" json:"enabled"`
	Severity Severity  `yaml:"severity" json:"severity"`
	Outcomes []Outcome `yaml:"outcomes" json:"outcomes"`
}

// AttributionConfig controls user, process, binary hashing, and session correlation.
type AttributionConfig struct {
	Enabled                 bool `yaml:"enabled" json:"enabled"`
	ProcessInformation      bool `yaml:"process_information" json:"process_information"`
	ExecutableHash          bool `yaml:"executable_hash" json:"executable_hash"`
	ExecutableSignature     bool `yaml:"executable_signature" json:"executable_signature"`
	CommandLine             bool `yaml:"command_line" json:"command_line"`
	CorrelateRemoteSessions bool `yaml:"correlate_remote_sessions" json:"correlate_remote_sessions"`
}

// MonitoringConfig controls protected paths, operations, attribution, and correlation windows.
type MonitoringConfig struct {
	Enabled                  bool                  `yaml:"enabled" json:"enabled"`
	ProtectedPaths           []ProtectedRootConfig `yaml:"protected_paths" json:"protected_paths"`
	Attribution              AttributionConfig     `yaml:"attribution" json:"attribution"`
	Operations               []Operation           `yaml:"operations" json:"operations"`
	RecordAccessAttempts     bool                  `yaml:"record_access_attempts" json:"record_access_attempts"`
	RetainUnknownOutcomes    bool                  `yaml:"retain_unknown_outcomes" json:"retain_unknown_outcomes"`
	AttemptCorrelationWindow Duration              `yaml:"attempt_correlation_window" json:"attempt_correlation_window"`
	DeduplicationWindow      Duration              `yaml:"deduplication_window" json:"deduplication_window"`
	ReconcileOnRecovery      bool                  `yaml:"reconcile_on_recovery" json:"reconcile_on_recovery"`
	RecordContentByDefault   bool                  `yaml:"record_content_by_default" json:"record_content_by_default"`
	HealthHeartbeatInterval  Duration              `yaml:"health_heartbeat_interval" json:"health_heartbeat_interval"`
}

// ActiveProtectedPaths returns enabled protected path configurations.
func (m MonitoringConfig) ActiveProtectedPaths() []ProtectedRootConfig {
	out := make([]ProtectedRootConfig, 0, len(m.ProtectedPaths))
	for _, p := range m.ProtectedPaths {
		if p.IsEnabled() {
			out = append(out, p)
		}
	}
	return out
}

// StorageConfig configures SQLite WAL storage, batching, retention, and integrity digests.
type StorageConfig struct {
	Driver              string   `yaml:"driver" json:"driver"`
	Path                string   `yaml:"path" json:"path"`
	WALMode             bool     `yaml:"wal_mode" json:"wal_mode"`
	RetentionDays       int      `yaml:"retention_days" json:"retention_days"`
	BatchSize           int      `yaml:"batch_size" json:"batch_size"`
	FlushInterval       Duration `yaml:"flush_interval" json:"flush_interval"`
	QueueCapacity       int      `yaml:"queue_capacity" json:"queue_capacity"`
	MaintenanceInterval Duration `yaml:"maintenance_interval" json:"maintenance_interval"`
	EnableTamperDigest  bool     `yaml:"enable_tamper_digest" json:"enable_tamper_digest"`
	WALCheckpointPages  int      `yaml:"wal_checkpoint_pages" json:"wal_checkpoint_pages"`
	MaxOpenConnections  int      `yaml:"max_open_connections" json:"max_open_connections"`
}

// AlertingConfig defines alert policies, grouping, retry backoff, and outbound destinations.
type AlertingConfig struct {
	Enabled         bool              `yaml:"enabled" json:"enabled"`
	GroupWindow     Duration          `yaml:"group_window" json:"group_window"`
	RateLimitPerMin int               `yaml:"rate_limit_per_min" json:"rate_limit_per_min"`
	MaxRetries      int               `yaml:"max_retries" json:"max_retries"`
	InitialBackoff  Duration          `yaml:"initial_backoff" json:"initial_backoff"`
	MaxBackoff      Duration          `yaml:"max_backoff" json:"max_backoff"`
	LocalSIEMLog    string            `yaml:"local_siem_log" json:"local_siem_log"`
	Rules           []AlertRuleConfig `yaml:"rules" json:"rules"`
	Email           SMTPConfig        `yaml:"email" json:"email"`
	Webhook         WebhookConfig     `yaml:"webhook" json:"webhook"`
	Syslog          SyslogConfig      `yaml:"syslog" json:"syslog"`
}

// DetectionKind selects an optional specialised detection predicate evaluated by the common
// core PolicyEngine in addition to a rule's generic path/operation/outcome/actor criteria.
// Platform collectors never classify alerts; they only capture events.
type DetectionKind string

const (
	// DetectGeneric applies only the generic rule criteria.
	DetectGeneric DetectionKind = ""
	// DetectExecutableReplacement matches content/name changes to executable files
	// (binary directories, executable extensions, or executable permission bits in metadata).
	DetectExecutableReplacement DetectionKind = "EXECUTABLE_REPLACEMENT"
	// DetectSystemFileChange matches modifications under well-known OS system directories.
	DetectSystemFileChange DetectionKind = "SYSTEM_FILE_CHANGE"
	// DetectMonitoringTamper matches modifications to the agent's own state directory,
	// database, configuration, or executable.
	DetectMonitoringTamper DetectionKind = "MONITORING_TAMPER"
	// DetectFirstSeenRemoteOrigin matches the first observed (user, remote IP, protocol)
	// combination with correlated session evidence.
	DetectFirstSeenRemoteOrigin DetectionKind = "FIRST_SEEN_REMOTE_ORIGIN"
)

// IsValid reports whether DetectionKind is recognised.
func (d DetectionKind) IsValid() bool {
	switch d {
	case DetectGeneric, DetectExecutableReplacement, DetectSystemFileChange,
		DetectMonitoringTamper, DetectFirstSeenRemoteOrigin:
		return true
	default:
		return false
	}
}

// AlertRuleConfig defines an alert policy rule evaluated against correlated events by the
// single common core PolicyEngine (YAML rules and administrator-configured SQLite rules alike).
type AlertRuleConfig struct {
	// RuleID is the stable identifier of SQLite-configured rules (empty for legacy YAML rules).
	RuleID             string        `yaml:"rule_id,omitempty" json:"rule_id,omitempty"`
	Name               string        `yaml:"name" json:"name"`
	Enabled            bool          `yaml:"enabled" json:"enabled"`
	Severity           Severity      `yaml:"severity" json:"severity"`
	PathPrefixes       []string      `yaml:"path_prefixes" json:"path_prefixes"`
	Operations         []Operation   `yaml:"operations" json:"operations"`
	Outcomes           []Outcome     `yaml:"outcomes" json:"outcomes"`
	ActorTypes         []ActorType   `yaml:"actor_types" json:"actor_types"`
	UnexpectedRemote   bool          `yaml:"unexpected_remote" json:"unexpected_remote"`
	UnknownProcessOnly bool          `yaml:"unknown_process_only" json:"unknown_process_only"`
	AllowedHoursUTC    string        `yaml:"allowed_hours_utc" json:"allowed_hours_utc"`
	FrequencyThreshold int           `yaml:"frequency_threshold" json:"frequency_threshold"`
	FrequencyWindow    Duration      `yaml:"frequency_window" json:"frequency_window"`
	Detection          DetectionKind `yaml:"detection,omitempty" json:"detection,omitempty"`

	// Exclusion rules: matching events never trigger this rule (events are still stored).
	ExclusionPaths    []string `yaml:"exclusion_paths,omitempty" json:"exclusion_paths,omitempty"`
	ExcludedProcesses []string `yaml:"excluded_processes,omitempty" json:"excluded_processes,omitempty"`
	ExcludedUsers     []string `yaml:"excluded_users,omitempty" json:"excluded_users,omitempty"`

	// Aggregation, deduplication and rate limiting (0 = engine defaults / disabled).
	GroupWindowSec  int `yaml:"group_window_sec,omitempty" json:"group_window_sec,omitempty"`
	DedupWindowSec  int `yaml:"dedup_window_sec,omitempty" json:"dedup_window_sec,omitempty"`
	RateLimitPerMin int `yaml:"rate_limit_per_min,omitempty" json:"rate_limit_per_min,omitempty"`
}

// Validate checks rule invariants shared by YAML and web-configured rules.
func (r AlertRuleConfig) Validate() error {
	if strings.TrimSpace(r.Name) == "" {
		return errors.New("alert rule name is required")
	}
	if len(r.Name) > 200 {
		return errors.New("alert rule name must be at most 200 characters")
	}
	switch r.Severity {
	case SeverityCritical, SeverityHigh, SeverityMedium, SeverityLow, SeverityInfo:
	default:
		return fmt.Errorf("invalid alert rule severity %q", r.Severity)
	}
	if !r.Detection.IsValid() {
		return fmt.Errorf("invalid detection kind %q", r.Detection)
	}
	for _, op := range r.Operations {
		if !op.IsValid() {
			return fmt.Errorf("invalid operation %q", op)
		}
	}
	for _, o := range r.Outcomes {
		if !o.IsValid() {
			return fmt.Errorf("invalid outcome %q", o)
		}
	}
	for _, at := range r.ActorTypes {
		if !at.IsValid() {
			return fmt.Errorf("invalid actor type %q", at)
		}
	}
	if r.FrequencyThreshold < 0 || r.FrequencyThreshold > 100000 {
		return errors.New("frequency_threshold must be between 0 and 100000")
	}
	if r.FrequencyWindow.Duration < 0 || r.FrequencyWindow.Duration > 24*time.Hour {
		return errors.New("frequency_window must be between 0 and 24h")
	}
	for name, v := range map[string]int{"group_window_sec": r.GroupWindowSec, "dedup_window_sec": r.DedupWindowSec} {
		if v < 0 || v > 86400 {
			return fmt.Errorf("%s must be between 0 and 86400", name)
		}
	}
	if r.RateLimitPerMin < 0 || r.RateLimitPerMin > 100000 {
		return errors.New("rate_limit_per_min must be between 0 and 100000")
	}
	if r.AllowedHoursUTC != "" {
		parts := strings.Split(r.AllowedHoursUTC, "-")
		if len(parts) != 2 {
			return errors.New("allowed_hours_utc must look like HH:MM-HH:MM")
		}
	}
	for _, list := range [][]string{r.PathPrefixes, r.ExclusionPaths, r.ExcludedProcesses, r.ExcludedUsers} {
		if len(list) > 256 {
			return errors.New("rule lists are limited to 256 entries")
		}
		for _, v := range list {
			if strings.TrimSpace(v) == "" || len(v) > 4096 {
				return errors.New("rule list entries must be non-empty and at most 4096 characters")
			}
		}
	}
	return nil
}

// SMTPConfig configures authenticated SMTP/STARTTLS delivery using environment variable secrets.
type SMTPConfig struct {
	Enabled     bool     `yaml:"enabled" json:"enabled"`
	Host        string   `yaml:"smtp_host" json:"smtp_host"`
	Port        int      `yaml:"smtp_port" json:"smtp_port"`
	Username    string   `yaml:"username" json:"username"`
	Password    string   `yaml:"password" json:"-"`
	From        string   `yaml:"from" json:"from"`
	Recipients  []string `yaml:"recipients" json:"recipients"`
	UseTLS      bool     `yaml:"use_tls" json:"use_tls"`
	UseSTARTTLS bool     `yaml:"use_starttls" json:"use_starttls"`
	ServerName  string   `yaml:"server_name" json:"server_name"`
}

// WebhookConfig configures HTTPS webhook notifications with HMAC signing.
type WebhookConfig struct {
	Enabled            bool     `yaml:"enabled" json:"enabled"`
	URL                string   `yaml:"url" json:"url"`
	BearerToken        string   `yaml:"bearer_token" json:"-"`
	HMACSecret         string   `yaml:"secret" json:"-"`
	Timeout            Duration `yaml:"timeout" json:"timeout"`
	InsecureSkipVerify bool     `yaml:"insecure_skip_verify" json:"insecure_skip_verify"`
}

// SyslogConfig configures RFC 5424 Syslog over TLS forwarding.
type SyslogConfig struct {
	Enabled            bool   `yaml:"enabled" json:"enabled"`
	Address            string `yaml:"address" json:"address"`
	Transport          string `yaml:"transport" json:"transport"`
	Facility           int    `yaml:"facility" json:"facility"`
	AppName            string `yaml:"app_name" json:"app_name"`
	CAFile             string `yaml:"ca_file" json:"ca_file"`
	CertFile           string `yaml:"cert_file" json:"cert_file"`
	KeyFile            string `yaml:"key_file" json:"key_file"`
	InsecureSkipVerify bool   `yaml:"insecure_skip_verify" json:"insecure_skip_verify"`
}

// PerformanceConfig limits bounded queues, worker pools, and process/hash caching.
type PerformanceConfig struct {
	IngestQueueSize       int      `yaml:"ingest_queue_size" json:"ingest_queue_size"`
	DBQueueSize           int      `yaml:"db_queue_size" json:"db_queue_size"`
	AlertQueueSize        int      `yaml:"alert_queue_size" json:"alert_queue_size"`
	EventWorkers          int      `yaml:"event_workers" json:"event_workers"`
	AlertWorkers          int      `yaml:"alert_workers" json:"alert_workers"`
	ProcessCacheCapacity  int      `yaml:"process_cache_capacity" json:"process_cache_capacity"`
	ProcessCacheTTL       Duration `yaml:"process_cache_ttl" json:"process_cache_ttl"`
	HashExecutables       bool     `yaml:"hash_executables" json:"hash_executables"`
	MaxExecutableHashSize int64    `yaml:"max_executable_hash_size" json:"max_executable_hash_size"`
	CorrelationCacheCap   int      `yaml:"correlation_cache_capacity" json:"correlation_cache_capacity"`
	DeduplicationCacheCap int      `yaml:"deduplication_cache_capacity" json:"deduplication_cache_capacity"`
}

// SessionConfig configures OS session and remote correlation behavior.
type SessionConfig struct {
	CorrelateSSH         bool     `yaml:"correlate_ssh" json:"correlate_ssh"`
	CorrelateRDP         bool     `yaml:"correlate_rdp" json:"correlate_rdp"`
	CorrelateSMB         bool     `yaml:"correlate_smb" json:"correlate_smb"`
	CorrelateVPN         bool     `yaml:"correlate_vpn" json:"correlate_vpn"`
	SessionCacheTTL      Duration `yaml:"session_cache_ttl" json:"session_cache_ttl"`
	RequireStrictEvident bool     `yaml:"require_strict_evidence" json:"require_strict_evidence"`
}

// ObservabilityConfig configures structured logging and optional loopback pprof profiling.
type ObservabilityConfig struct {
	LogLevel    string `yaml:"log_level" json:"log_level"`
	LogFormat   string `yaml:"log_format" json:"log_format"`
	PprofAddr   string `yaml:"pprof_addr" json:"pprof_addr"`
	MetricsAddr string `yaml:"metrics_addr" json:"metrics_addr"`
}

// PlatformOverrideConfig holds per-OS native driver/extension/collector tuning keys.
type PlatformOverrideConfig struct {
	Linux   LinuxPlatformConfig   `yaml:"linux" json:"linux"`
	Windows WindowsPlatformConfig `yaml:"windows" json:"windows"`
	Darwin  DarwinPlatformConfig  `yaml:"darwin" json:"darwin"`
}

// LinuxPlatformConfig defines Linux collector settings without importing Linux packages.
type LinuxPlatformConfig struct {
	EnableEBPF          bool     `yaml:"enable_ebpf" json:"enable_ebpf"`
	EBPFObjectPath      string   `yaml:"ebpf_object_path" json:"ebpf_object_path"`
	EnableFanotify      bool     `yaml:"enable_fanotify" json:"enable_fanotify"`
	EnableAuditLog      bool     `yaml:"enable_audit_log" json:"enable_audit_log"`
	AuditLogPath        string   `yaml:"audit_log_path" json:"audit_log_path"`
	FanotifyDeadline    Duration `yaml:"fanotify_deadline" json:"fanotify_deadline"`
	RingBufferPages     int      `yaml:"ring_buffer_pages" json:"ring_buffer_pages"`
	WatchAuditPollEvery Duration `yaml:"watch_audit_poll_every" json:"watch_audit_poll_every"`
}

// WindowsPlatformConfig defines Windows Minifilter/Service settings without importing Windows packages.
type WindowsPlatformConfig struct {
	DriverPortName      string   `yaml:"driver_port_name" json:"driver_port_name"`
	ServiceName         string   `yaml:"service_name" json:"service_name"`
	EnableSecurityLog   bool     `yaml:"enable_security_log" json:"enable_security_log"`
	EnableUSNReconcile  bool     `yaml:"enable_usn_reconcile" json:"enable_usn_reconcile"`
	EnableETW           bool     `yaml:"enable_etw" json:"enable_etw"`
	DriverHeartbeat     Duration `yaml:"driver_heartbeat" json:"driver_heartbeat"`
	ReconnectInterval   Duration `yaml:"reconnect_interval" json:"reconnect_interval"`
	PortMessagePoolSize int      `yaml:"port_message_pool_size" json:"port_message_pool_size"`
}

// DarwinPlatformConfig defines macOS Endpoint Security System Extension settings.
type DarwinPlatformConfig struct {
	ExtensionSocketPath string   `yaml:"extension_socket_path" json:"extension_socket_path"`
	MachServiceName     string   `yaml:"mach_service_name" json:"mach_service_name"`
	ExpectedTeamID      string   `yaml:"expected_team_id" json:"expected_team_id"`
	EnableFSEvents      bool     `yaml:"enable_fsevents" json:"enable_fsevents"`
	AuthDeadline        Duration `yaml:"auth_deadline" json:"auth_deadline"`
	ReconnectInterval   Duration `yaml:"reconnect_interval" json:"reconnect_interval"`
}

// Duration wraps time.Duration for clean YAML/JSON marshaling.
type Duration struct {
	time.Duration
}

// UnmarshalYAML decodes duration strings like "5s" or "15m".
func (d *Duration) UnmarshalYAML(unmarshal func(any) error) error {
	var raw string
	if err := unmarshal(&raw); err != nil {
		return err
	}
	if strings.TrimSpace(raw) == "" {
		d.Duration = 0
		return nil
	}
	parsed, err := time.ParseDuration(raw)
	if err != nil {
		return fmt.Errorf("invalid duration %q: %w", raw, err)
	}
	d.Duration = parsed
	return nil
}

// MarshalYAML encodes Duration cleanly as a string.
func (d Duration) MarshalYAML() (any, error) {
	return d.Duration.String(), nil
}

// MarshalJSON encodes Duration as a Go duration string such as "1m0s".
func (d Duration) MarshalJSON() ([]byte, error) {
	return []byte(`"` + d.Duration.String() + `"`), nil
}

// UnmarshalJSON accepts a duration string ("90s"), an integer nanosecond count (Go's native
// time.Duration encoding), or the legacy object form {"Duration": <ns>} written by earlier versions.
func (d *Duration) UnmarshalJSON(raw []byte) error {
	s := strings.TrimSpace(string(raw))
	switch {
	case s == "null" || s == `""`:
		d.Duration = 0
		return nil
	case strings.HasPrefix(s, `"`):
		parsed, err := time.ParseDuration(strings.Trim(s, `"`))
		if err != nil {
			return fmt.Errorf("invalid duration %s: %w", s, err)
		}
		d.Duration = parsed
		return nil
	case strings.HasPrefix(s, "{"):
		var legacy struct {
			Duration int64 `json:"Duration"`
		}
		if err := json.Unmarshal(raw, &legacy); err != nil {
			return fmt.Errorf("invalid legacy duration object: %w", err)
		}
		d.Duration = time.Duration(legacy.Duration)
		return nil
	default:
		var ns int64
		if err := json.Unmarshal(raw, &ns); err != nil {
			return fmt.Errorf("invalid duration %s: %w", s, err)
		}
		d.Duration = time.Duration(ns)
		return nil
	}
}

// DefaultConfig returns safe, monitor-only production defaults matching config.example.yml.
func DefaultConfig() AgentConfig {
	return AgentConfig{
		Version: 1,
		Agent: AgentSection{
			Name:        "fswatch-agent",
			StateDir:    "./data",
			LogDir:      "./logs",
			Environment: "production",
			MonitorOnly: true,
		},
		Monitoring: MonitoringConfig{
			Enabled: true,
			Attribution: AttributionConfig{
				Enabled:                 true,
				ProcessInformation:      true,
				ExecutableHash:          true,
				ExecutableSignature:     true,
				CommandLine:             false,
				CorrelateRemoteSessions: true,
			},
			Operations:               AllOperations(),
			RecordAccessAttempts:     true,
			RetainUnknownOutcomes:    true,
			AttemptCorrelationWindow: Duration{ConfigDefaultCorrelationS * time.Second},
			DeduplicationWindow:      Duration{250 * time.Millisecond},
			ReconcileOnRecovery:      true,
			RecordContentByDefault:   false,
			HealthHeartbeatInterval:  Duration{10 * time.Second},
		},
		Storage: StorageConfig{
			Driver:              "sqlite",
			Path:                "./data/activity.db",
			WALMode:             true,
			RetentionDays:       90,
			BatchSize:           200,
			FlushInterval:       Duration{1 * time.Second},
			QueueCapacity:       10000,
			MaintenanceInterval: Duration{1 * time.Hour},
			EnableTamperDigest:  true,
			WALCheckpointPages:  1000,
			MaxOpenConnections:  4,
		},
		Alerts: AlertingConfig{
			Enabled:         true,
			GroupWindow:     Duration{5 * time.Second},
			RateLimitPerMin: 120,
			MaxRetries:      5,
			InitialBackoff:  Duration{2 * time.Second},
			MaxBackoff:      Duration{2 * time.Minute},
			Email: SMTPConfig{
				Port:        587,
				UseSTARTTLS: true,
			},
			Webhook: WebhookConfig{
				Timeout: Duration{10 * time.Second},
			},
			Syslog: SyslogConfig{
				Transport: "tcp_tls",
				Facility:  10,
				AppName:   "fswatch-agent",
			},
		},
		Performance: PerformanceConfig{
			IngestQueueSize:       10000,
			DBQueueSize:           10000,
			AlertQueueSize:        2048,
			EventWorkers:          4,
			AlertWorkers:          2,
			ProcessCacheCapacity:  4096,
			ProcessCacheTTL:       Duration{2 * time.Minute},
			HashExecutables:       true,
			MaxExecutableHashSize: 64 * 1024 * 1024,
			CorrelationCacheCap:   16384,
			DeduplicationCacheCap: 16384,
		},
		Session: SessionConfig{
			CorrelateSSH:         true,
			CorrelateRDP:         true,
			CorrelateSMB:         true,
			CorrelateVPN:         true,
			SessionCacheTTL:      Duration{5 * time.Minute},
			RequireStrictEvident: true,
		},
		Observability: ObservabilityConfig{
			LogLevel:  "info",
			LogFormat: "json",
		},
		Platform: PlatformOverrideConfig{
			Linux: LinuxPlatformConfig{
				EnableEBPF:          true,
				EBPFObjectPath:      "/usr/local/lib/fswatch-agent/fswatch.bpf.o",
				EnableFanotify:      true,
				EnableAuditLog:      true,
				AuditLogPath:        "/var/log/audit/audit.log",
				FanotifyDeadline:    Duration{500 * time.Millisecond},
				RingBufferPages:     64,
				WatchAuditPollEvery: Duration{2 * time.Second},
			},
			Windows: WindowsPlatformConfig{
				DriverPortName:      `\FSWatchFilterPort`,
				ServiceName:         "FSWatchAgent",
				EnableSecurityLog:   true,
				EnableUSNReconcile:  true,
				EnableETW:           true,
				DriverHeartbeat:     Duration{5 * time.Second},
				ReconnectInterval:   Duration{2 * time.Second},
				PortMessagePoolSize: 4096,
			},
			Darwin: DarwinPlatformConfig{
				ExtensionSocketPath: "/var/run/fswatch-agent/es.sock",
				MachServiceName:     "com.fswatchagent.es-extension.xpc",
				EnableFSEvents:      true,
				AuthDeadline:        Duration{150 * time.Millisecond},
				ReconnectInterval:   Duration{2 * time.Second},
			},
		},
	}
}

// Validate enforces invariants across shared configuration without platform coupling.
func (c AgentConfig) Validate() error {
	return c.ValidateOptions(false)
}

// ValidateOptions validates AgentConfig, optionally allowing zero protected paths on fresh
// first-run startup before an administrator configures profiles via the web UI.
func (c AgentConfig) ValidateOptions(allowEmptyRoots bool) error {
	if c.Version != 1 {
		return fmt.Errorf("unsupported config version %d (expected 1)", c.Version)
	}
	if !c.Agent.MonitorOnly {
		return errors.New("version one requires monitor_only=true; blocking mode is forbidden")
	}
	if c.Monitoring.RecordContentByDefault {
		return errors.New("record_content_by_default must remain false in version one")
	}
	active := c.Monitoring.ActiveProtectedPaths()
	if !allowEmptyRoots && len(active) == 0 {
		return errors.New("at least one enabled monitoring.protected_paths entry is required")
	}
	for i, root := range c.Monitoring.ProtectedPaths {
		if strings.TrimSpace(root.Path) == "" {
			return fmt.Errorf("monitoring.protected_paths[%d].path must not be empty", i)
		}
		if containsTraversalSegment(root.Path) {
			return fmt.Errorf("monitoring.protected_paths[%d].path contains unsafe '..' traversal segment: %q", i, root.Path)
		}
		switch root.EffectiveSymlinkMode() {
		case SymlinkResolveWithinRoot, SymlinkFollow, SymlinkNoFollow:
		default:
			return fmt.Errorf("monitoring.protected_paths[%d].symlink_mode invalid: %q", i, root.SymlinkMode)
		}
	}
	for _, op := range c.Monitoring.Operations {
		if !op.IsValid() {
			return fmt.Errorf("unsupported monitoring operation %q", op)
		}
	}
	if c.Storage.Driver != "" && c.Storage.Driver != "sqlite" {
		return fmt.Errorf("unsupported storage.driver %q (expected sqlite)", c.Storage.Driver)
	}
	if strings.TrimSpace(c.Storage.Path) == "" {
		return errors.New("storage.path must not be empty")
	}
	if c.Performance.IngestQueueSize <= 0 || c.Performance.DBQueueSize <= 0 || c.Performance.AlertQueueSize <= 0 {
		return errors.New("performance queue sizes must be positive")
	}
	if c.Performance.EventWorkers <= 0 || c.Performance.AlertWorkers <= 0 {
		return errors.New("performance worker counts must be positive")
	}
	if c.Alerts.Email.Enabled {
		if strings.TrimSpace(c.Alerts.Email.Host) == "" || len(c.Alerts.Email.Recipients) == 0 {
			return errors.New("alerts.email enabled requires smtp_host and at least one recipient")
		}
	}
	if c.Alerts.Webhook.Enabled && !strings.HasPrefix(strings.ToLower(c.Alerts.Webhook.URL), "https://") {
		if !isLoopbackHTTP(c.Alerts.Webhook.URL) {
			return errors.New("alerts.webhook.url must use https:// (loopback http allowed only for local tests)")
		}
	}
	if c.Alerts.Syslog.Enabled && c.Alerts.Syslog.Transport != "" && c.Alerts.Syslog.Transport != "tcp_tls" {
		return fmt.Errorf("alerts.syslog.transport must be tcp_tls, got %q", c.Alerts.Syslog.Transport)
	}
	return nil
}

func containsTraversalSegment(p string) bool {
	normalized := strings.ReplaceAll(p, `\`, `/`)
	for _, seg := range strings.Split(normalized, "/") {
		if seg == ".." {
			return true
		}
	}
	cleaned := filepath.ToSlash(filepath.Clean(normalized))
	return strings.HasPrefix(cleaned, "../") || cleaned == ".."
}

func isLoopbackHTTP(raw string) bool {
	lower := strings.ToLower(strings.TrimSpace(raw))
	return strings.HasPrefix(lower, "http://127.0.0.1") || strings.HasPrefix(lower, "http://localhost")
}
