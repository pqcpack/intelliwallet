-- Security Alerts & Activity Monitoring Center normalized tables and filter indexes.
-- Extends 001_initial.sql cleanly without duplicating core models.

CREATE TABLE IF NOT EXISTS alert_rules (
    rule_id TEXT PRIMARY KEY,
    name TEXT NOT NULL UNIQUE,
    description TEXT NOT NULL DEFAULT '',
    severity TEXT NOT NULL DEFAULT 'HIGH',
    enabled INTEGER NOT NULL DEFAULT 1,
    built_in INTEGER NOT NULL DEFAULT 0,
    -- Full contracts.AlertRuleConfig criteria (validated JSON); evaluated by core PolicyEngine.
    rule_json TEXT NOT NULL DEFAULT '{}',
    suppress_duration_sec INTEGER NOT NULL DEFAULT 0,
    created_by TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS alert_assignments (
    assignment_id TEXT PRIMARY KEY,
    alert_id TEXT NOT NULL,
    assigned_to TEXT NOT NULL,
    assigned_by TEXT NOT NULL,
    created_at TEXT NOT NULL,
    FOREIGN KEY (alert_id) REFERENCES alerts (alert_id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_alert_assign_alert ON alert_assignments (alert_id, created_at);

CREATE TABLE IF NOT EXISTS alert_notes (
    note_id TEXT PRIMARY KEY,
    alert_id TEXT NOT NULL,
    author TEXT NOT NULL,
    note TEXT NOT NULL,
    created_at TEXT NOT NULL,
    FOREIGN KEY (alert_id) REFERENCES alerts (alert_id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_alert_notes_alert ON alert_notes (alert_id, created_at);

CREATE TABLE IF NOT EXISTS alert_status_history (
    history_id TEXT PRIMARY KEY,
    alert_id TEXT NOT NULL,
    from_status TEXT NOT NULL DEFAULT '',
    to_status TEXT NOT NULL,
    changed_by TEXT NOT NULL,
    assigned_to TEXT NOT NULL DEFAULT '',
    reason TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    FOREIGN KEY (alert_id) REFERENCES alerts (alert_id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_alert_hist_alert ON alert_status_history (alert_id, created_at);

CREATE TABLE IF NOT EXISTS saved_filters (
    filter_id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    owner TEXT NOT NULL DEFAULT '',
    shared INTEGER NOT NULL DEFAULT 0,
    is_default INTEGER NOT NULL DEFAULT 0,
    built_in INTEGER NOT NULL DEFAULT 0,
    scope TEXT NOT NULL DEFAULT 'events',
    description TEXT NOT NULL DEFAULT '',
    filter_json TEXT NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_saved_filters_owner ON saved_filters (owner, scope, shared);

CREATE TABLE IF NOT EXISTS remote_sessions (
    session_row_id TEXT PRIMARY KEY,
    session_id TEXT NOT NULL DEFAULT '',
    logon_id TEXT NOT NULL DEFAULT '',
    login_username TEXT NOT NULL DEFAULT '',
    remote_ip TEXT NOT NULL DEFAULT '',
    remote_port INTEGER NOT NULL DEFAULT 0,
    protocol TEXT NOT NULL DEFAULT 'UNKNOWN',
    terminal TEXT NOT NULL DEFAULT '',
    host_id TEXT NOT NULL DEFAULT '',
    os TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'ACTIVE',
    correlated INTEGER NOT NULL DEFAULT 0,
    started_at TEXT NOT NULL,
    last_seen_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_remote_sess_ip ON remote_sessions (remote_ip, protocol);
CREATE INDEX IF NOT EXISTS idx_remote_sess_user ON remote_sessions (login_username, session_id);
CREATE INDEX IF NOT EXISTS idx_remote_sess_last ON remote_sessions (last_seen_at);

CREATE TABLE IF NOT EXISTS process_observations (
    process_id TEXT PRIMARY KEY,
    pid INTEGER NOT NULL,
    ppid INTEGER NOT NULL,
    executable TEXT NOT NULL DEFAULT '',
    executable_sha256 TEXT NOT NULL DEFAULT '',
    signing_id TEXT NOT NULL DEFAULT '',
    team_id TEXT NOT NULL DEFAULT '',
    service_identity TEXT NOT NULL DEFAULT '',
    application_type TEXT NOT NULL DEFAULT '',
    first_seen_at TEXT NOT NULL,
    last_seen_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_proc_obs_exe ON process_observations (pid, executable);
CREATE INDEX IF NOT EXISTS idx_proc_obs_svc ON process_observations (service_identity);

-- Additional indexes on core audit tables for high-volume multi-criteria filtering.
CREATE INDEX IF NOT EXISTS idx_events_host_os ON events (host_id, os);
CREATE INDEX IF NOT EXISTS idx_events_phase_outcome ON events (event_phase, outcome);
CREATE INDEX IF NOT EXISTS idx_events_volume ON events (volume_id);
CREATE INDEX IF NOT EXISTS idx_events_obj_type ON events (object_type);
CREATE INDEX IF NOT EXISTS idx_actors_user_type ON actors (username, actor_type);
CREATE INDEX IF NOT EXISTS idx_actors_sid ON actors (windows_sid);
CREATE INDEX IF NOT EXISTS idx_processes_pid_exe ON processes (pid, executable);
CREATE INDEX IF NOT EXISTS idx_sessions_ip_proto ON sessions (remote_ip, protocol, session_id);
CREATE INDEX IF NOT EXISTS idx_meta_size ON file_metadata (size);
CREATE INDEX IF NOT EXISTS idx_alerts_path_op ON alerts (path, operation);
CREATE INDEX IF NOT EXISTS idx_alerts_outcome ON alerts (outcome, severity);
