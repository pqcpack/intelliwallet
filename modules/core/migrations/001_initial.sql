-- Initial normalized schema for fswatch-agent audit storage (SQLite WAL).
-- Maintains one authoritative event model across dedicated normalized audit tables.

CREATE TABLE IF NOT EXISTS schema_migrations (
    version INTEGER PRIMARY KEY,
    applied_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS actors (
    actor_id TEXT PRIMARY KEY,
    actor_type TEXT NOT NULL,
    username TEXT,
    uid INTEGER,
    gid INTEGER,
    euid INTEGER,
    egid INTEGER,
    windows_sid TEXT,
    service_identity TEXT,
    auth_type TEXT
);

CREATE TABLE IF NOT EXISTS processes (
    process_id TEXT PRIMARY KEY,
    pid INTEGER NOT NULL,
    ppid INTEGER NOT NULL,
    start_time TEXT,
    executable TEXT,
    executable_sha256 TEXT,
    command_line TEXT,
    signing_id TEXT,
    team_id TEXT,
    signed INTEGER NOT NULL DEFAULT 0,
    signature_status TEXT,
    audit_token TEXT,
    process_guid TEXT
);

CREATE TABLE IF NOT EXISTS sessions (
    session_row_id TEXT PRIMARY KEY,
    session_id TEXT,
    logon_id TEXT,
    terminal TEXT,
    protocol TEXT,
    remote_ip TEXT,
    remote_port INTEGER,
    login_username TEXT,
    auth_time TEXT,
    correlated INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS access_attempts (
    attempt_id TEXT PRIMARY KEY,
    correlation_id TEXT NOT NULL,
    agent_id TEXT NOT NULL,
    host_id TEXT NOT NULL,
    os TEXT NOT NULL,
    source_backend TEXT NOT NULL,
    operation TEXT NOT NULL,
    object_type TEXT NOT NULL,
    current_path TEXT NOT NULL,
    old_path TEXT,
    new_path TEXT,
    requested_access_json TEXT,
    actor_id TEXT NOT NULL,
    process_id TEXT NOT NULL,
    session_row_id TEXT NOT NULL,
    initial_outcome TEXT NOT NULL,
    attempt_timestamp TEXT NOT NULL,
    observed_directly INTEGER NOT NULL DEFAULT 1,
    FOREIGN KEY (actor_id) REFERENCES actors (actor_id),
    FOREIGN KEY (process_id) REFERENCES processes (process_id),
    FOREIGN KEY (session_row_id) REFERENCES sessions (session_row_id)
);

CREATE INDEX IF NOT EXISTS idx_attempts_corr ON access_attempts (correlation_id);
CREATE INDEX IF NOT EXISTS idx_attempts_ts ON access_attempts (attempt_timestamp);
CREATE INDEX IF NOT EXISTS idx_attempts_path ON access_attempts (current_path);

CREATE TABLE IF NOT EXISTS events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    event_id TEXT NOT NULL UNIQUE,
    correlation_id TEXT NOT NULL,
    agent_id TEXT NOT NULL,
    host_id TEXT NOT NULL,
    os TEXT NOT NULL,
    boot_id TEXT NOT NULL,
    source_backend TEXT NOT NULL,
    source_event_id TEXT,
    event_phase TEXT NOT NULL,
    operation TEXT NOT NULL,
    object_type TEXT NOT NULL,
    object_id TEXT,
    volume_id TEXT,
    current_path TEXT NOT NULL,
    old_path TEXT,
    new_path TEXT,
    requested_access_json TEXT,
    actor_id TEXT NOT NULL,
    process_id TEXT NOT NULL,
    session_row_id TEXT NOT NULL,
    attempted INTEGER NOT NULL DEFAULT 1,
    outcome TEXT NOT NULL,
    native_status_system TEXT,
    native_status_code INTEGER,
    native_status_name TEXT,
    native_status_raw TEXT,
    denial_reason TEXT,
    attempt_timestamp TEXT NOT NULL,
    result_timestamp TEXT,
    collection_timestamp TEXT NOT NULL,
    ingestion_timestamp TEXT NOT NULL,
    attribution_confidence TEXT NOT NULL,
    observed_directly INTEGER NOT NULL DEFAULT 1,
    notes TEXT,
    prev_digest TEXT,
    event_digest TEXT,
    FOREIGN KEY (actor_id) REFERENCES actors (actor_id),
    FOREIGN KEY (process_id) REFERENCES processes (process_id),
    FOREIGN KEY (session_row_id) REFERENCES sessions (session_row_id)
);

CREATE INDEX IF NOT EXISTS idx_events_correlation ON events (correlation_id);
CREATE INDEX IF NOT EXISTS idx_events_attempt_ts ON events (attempt_timestamp);
CREATE INDEX IF NOT EXISTS idx_events_path ON events (current_path);
CREATE INDEX IF NOT EXISTS idx_events_op_outcome ON events (operation, outcome);
CREATE INDEX IF NOT EXISTS idx_events_actor ON events (actor_id);
CREATE INDEX IF NOT EXISTS idx_events_session ON events (session_row_id);

CREATE TABLE IF NOT EXISTS file_metadata (
    metadata_id TEXT PRIMARY KEY,
    event_id TEXT NOT NULL,
    phase_role TEXT NOT NULL,
    size INTEGER,
    mode INTEGER,
    owner_uid INTEGER,
    group_gid INTEGER,
    owner_sid TEXT,
    permissions TEXT,
    mod_time TEXT,
    change_time TEXT,
    attributes INTEGER,
    acl_hash TEXT,
    inode INTEGER,
    device_id INTEGER,
    file_index TEXT,
    usn INTEGER,
    FOREIGN KEY (event_id) REFERENCES events (event_id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_meta_event ON file_metadata (event_id);

CREATE TABLE IF NOT EXISTS alerts (
    alert_id TEXT PRIMARY KEY,
    rule_name TEXT NOT NULL,
    alert_category TEXT NOT NULL DEFAULT 'general',
    severity TEXT NOT NULL,
    created_at TEXT NOT NULL,
    correlation_id TEXT,
    event_ids_json TEXT NOT NULL,
    grouped_count INTEGER NOT NULL,
    summary TEXT NOT NULL,
    path TEXT NOT NULL,
    operation TEXT NOT NULL,
    outcome TEXT NOT NULL,
    actor TEXT NOT NULL,
    remote_ip TEXT
);

CREATE INDEX IF NOT EXISTS idx_alerts_created ON alerts (created_at);

CREATE TABLE IF NOT EXISTS notification_deliveries (
    delivery_id TEXT PRIMARY KEY,
    alert_id TEXT NOT NULL,
    channel TEXT NOT NULL,
    status TEXT NOT NULL,
    attempts INTEGER NOT NULL,
    last_error TEXT,
    delivered_at TEXT,
    updated_at TEXT NOT NULL,
    FOREIGN KEY (alert_id) REFERENCES alerts (alert_id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_deliveries_alert ON notification_deliveries (alert_id);

CREATE TABLE IF NOT EXISTS monitoring_health (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    captured_at TEXT NOT NULL,
    state TEXT NOT NULL,
    backend TEXT NOT NULL,
    message TEXT,
    connected INTEGER NOT NULL,
    queue_depth INTEGER NOT NULL,
    queue_capacity INTEGER NOT NULL,
    dropped_events INTEGER NOT NULL,
    native_lost_events INTEGER NOT NULL,
    active_gap INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS event_loss_records (
    gap_id TEXT PRIMARY KEY,
    backend TEXT NOT NULL,
    reason TEXT NOT NULL,
    started_at TEXT NOT NULL,
    ended_at TEXT,
    estimated_lost INTEGER NOT NULL DEFAULT 0,
    reconciled INTEGER NOT NULL DEFAULT 0,
    reconciliation_notes TEXT
);

CREATE INDEX IF NOT EXISTS idx_loss_started ON event_loss_records (started_at);
