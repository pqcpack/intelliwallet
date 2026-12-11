-- Authoritative SQLite WAL configuration, RBAC, revision, and admin audit tables.

CREATE TABLE IF NOT EXISTS config_migrations (
    version INTEGER PRIMARY KEY,
    applied_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS monitoring_profiles (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL UNIQUE,
    description TEXT NOT NULL DEFAULT '',
    path TEXT NOT NULL,
    os TEXT NOT NULL,
    enabled INTEGER NOT NULL DEFAULT 1,
    recursive INTEGER NOT NULL DEFAULT 1,
    symlink_policy TEXT NOT NULL DEFAULT 'RESOLVE_WITHIN_ROOT',
    mount_boundary_policy TEXT NOT NULL DEFAULT 'STAY_ON_MOUNT',
    exclusion_rules_json TEXT NOT NULL DEFAULT '[]',
    operation_policies_json TEXT NOT NULL,
    alert_policies_json TEXT NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    config_version INTEGER NOT NULL DEFAULT 1
);

CREATE INDEX IF NOT EXISTS idx_profiles_enabled ON monitoring_profiles (enabled);

CREATE TABLE IF NOT EXISTS configuration_revisions (
    revision INTEGER PRIMARY KEY AUTOINCREMENT,
    previous_revision INTEGER NOT NULL DEFAULT 0,
    changed_by TEXT NOT NULL,
    changed_at TEXT NOT NULL,
    summary TEXT NOT NULL,
    diff_json TEXT NOT NULL DEFAULT '{}',
    snapshot_json TEXT NOT NULL,
    activation_succeeded INTEGER NOT NULL DEFAULT 0,
    rollback_required INTEGER NOT NULL DEFAULT 0,
    activation_error TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'PENDING'
);

CREATE TABLE IF NOT EXISTS configuration_state (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    active_revision INTEGER NOT NULL DEFAULT 0,
    status TEXT NOT NULL DEFAULT 'UNINITIALIZED',
    last_activated_at TEXT,
    last_error TEXT NOT NULL DEFAULT '',
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS system_settings (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    settings_json TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS users (
    user_id TEXT PRIMARY KEY,
    username TEXT NOT NULL UNIQUE,
    role TEXT NOT NULL,
    password_hash TEXT NOT NULL,
    disabled INTEGER NOT NULL DEFAULT 0,
    failed_attempts INTEGER NOT NULL DEFAULT 0,
    locked_until TEXT,
    last_login_at TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS web_sessions (
    token_hash TEXT PRIMARY KEY,
    user_id TEXT NOT NULL,
    username TEXT NOT NULL,
    role TEXT NOT NULL,
    csrf_token TEXT NOT NULL,
    source_ip TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    FOREIGN KEY (user_id) REFERENCES users (user_id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_sessions_exp ON web_sessions (expires_at);

CREATE TABLE IF NOT EXISTS admin_audit_logs (
    audit_id TEXT PRIMARY KEY,
    username TEXT NOT NULL,
    role TEXT NOT NULL,
    action TEXT NOT NULL,
    target TEXT NOT NULL,
    before_json TEXT NOT NULL DEFAULT '',
    after_json TEXT NOT NULL DEFAULT '',
    source_ip TEXT NOT NULL DEFAULT '',
    result TEXT NOT NULL,
    revision INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_audit_created ON admin_audit_logs (created_at);
