-- Normalized Milestone 1 control-plane tables:
-- monitoring_roots, operation_policies, alert_policies, configuration_audit, control_users, control_sessions.

CREATE TABLE IF NOT EXISTS monitoring_roots (
    id TEXT PRIMARY KEY,
    profile_id TEXT NOT NULL,
    path TEXT NOT NULL,
    recursive INTEGER NOT NULL DEFAULT 1,
    monitor_new_subdirs INTEGER NOT NULL DEFAULT 1,
    symlink_policy TEXT NOT NULL DEFAULT 'NO_FOLLOW',
    mount_boundary_policy TEXT NOT NULL DEFAULT 'STAY_ON_MOUNT',
    exclusion_rules_json TEXT NOT NULL DEFAULT '[]',
    enabled INTEGER NOT NULL DEFAULT 1,
    updated_at TEXT NOT NULL,
    FOREIGN KEY (profile_id) REFERENCES monitoring_profiles (id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_monitoring_roots_profile ON monitoring_roots (profile_id);
CREATE INDEX IF NOT EXISTS idx_monitoring_roots_path ON monitoring_roots (path);

CREATE TABLE IF NOT EXISTS operation_policies (
    profile_id TEXT PRIMARY KEY,
    open_attempt INTEGER NOT NULL DEFAULT 1,
    read_attempt INTEGER NOT NULL DEFAULT 1,
    write_attempt INTEGER NOT NULL DEFAULT 1,
    execute_attempt INTEGER NOT NULL DEFAULT 1,
    list_attempt INTEGER NOT NULL DEFAULT 1,
    traverse_attempt INTEGER NOT NULL DEFAULT 1,
    metadata_read_attempt INTEGER NOT NULL DEFAULT 1,
    file_create INTEGER NOT NULL DEFAULT 1,
    folder_create INTEGER NOT NULL DEFAULT 1,
    file_modify INTEGER NOT NULL DEFAULT 1,
    file_append INTEGER NOT NULL DEFAULT 1,
    file_truncate INTEGER NOT NULL DEFAULT 1,
    file_replace INTEGER NOT NULL DEFAULT 1,
    file_delete INTEGER NOT NULL DEFAULT 1,
    folder_delete INTEGER NOT NULL DEFAULT 1,
    file_rename INTEGER NOT NULL DEFAULT 1,
    folder_rename INTEGER NOT NULL DEFAULT 1,
    file_move INTEGER NOT NULL DEFAULT 1,
    folder_move INTEGER NOT NULL DEFAULT 1,
    file_copy INTEGER NOT NULL DEFAULT 1,
    folder_copy INTEGER NOT NULL DEFAULT 1,
    file_clone INTEGER NOT NULL DEFAULT 1,
    permission_change INTEGER NOT NULL DEFAULT 1,
    owner_change INTEGER NOT NULL DEFAULT 1,
    group_change INTEGER NOT NULL DEFAULT 1,
    acl_change INTEGER NOT NULL DEFAULT 1,
    extended_attribute_change INTEGER NOT NULL DEFAULT 1,
    timestamp_change INTEGER NOT NULL DEFAULT 1,
    attribute_change INTEGER NOT NULL DEFAULT 1,
    symlink_create INTEGER NOT NULL DEFAULT 1,
    symlink_modify INTEGER NOT NULL DEFAULT 1,
    hardlink_create INTEGER NOT NULL DEFAULT 1,
    per_operation_json TEXT NOT NULL DEFAULT '{}',
    updated_at TEXT NOT NULL,
    FOREIGN KEY (profile_id) REFERENCES monitoring_profiles (id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS alert_policies (
    profile_id TEXT PRIMARY KEY,
    enabled INTEGER NOT NULL DEFAULT 1,
    alert_allowed INTEGER NOT NULL DEFAULT 0,
    alert_denied INTEGER NOT NULL DEFAULT 1,
    alert_failed INTEGER NOT NULL DEFAULT 1,
    alert_unknown INTEGER NOT NULL DEFAULT 1,
    severity TEXT NOT NULL DEFAULT 'HIGH',
    group_window_sec INTEGER NOT NULL DEFAULT 5,
    rate_limit_per_min INTEGER NOT NULL DEFAULT 120,
    updated_at TEXT NOT NULL,
    FOREIGN KEY (profile_id) REFERENCES monitoring_profiles (id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS control_users (
    user_id TEXT PRIMARY KEY,
    username TEXT NOT NULL UNIQUE,
    role TEXT NOT NULL,
    password_hash TEXT NOT NULL,
    mfa_enabled INTEGER NOT NULL DEFAULT 0,
    mfa_secret TEXT NOT NULL DEFAULT '',
    disabled INTEGER NOT NULL DEFAULT 0,
    failed_attempts INTEGER NOT NULL DEFAULT 0,
    locked_until TEXT,
    last_login_at TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_control_users_role ON control_users (role);

CREATE TABLE IF NOT EXISTS control_sessions (
    token_hash TEXT PRIMARY KEY,
    user_id TEXT NOT NULL,
    username TEXT NOT NULL,
    role TEXT NOT NULL,
    csrf_token TEXT NOT NULL,
    mfa_verified INTEGER NOT NULL DEFAULT 0,
    source_ip TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    FOREIGN KEY (user_id) REFERENCES control_users (user_id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_control_sessions_exp ON control_sessions (expires_at);

CREATE TABLE IF NOT EXISTS configuration_audit (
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

CREATE INDEX IF NOT EXISTS idx_config_audit_created ON configuration_audit (created_at);
CREATE INDEX IF NOT EXISTS idx_config_audit_user ON configuration_audit (username);

-- Migrate any pre-002 data cleanly.
INSERT OR IGNORE INTO control_users (user_id, username, role, password_hash, mfa_enabled, mfa_secret, disabled, failed_attempts, locked_until, last_login_at, created_at, updated_at)
SELECT user_id, username, role, password_hash, 0, '', disabled, failed_attempts, locked_until, last_login_at, created_at, updated_at FROM users;

INSERT OR IGNORE INTO control_sessions (token_hash, user_id, username, role, csrf_token, mfa_verified, source_ip, created_at, expires_at)
SELECT token_hash, user_id, username, role, csrf_token, 1, source_ip, created_at, expires_at FROM web_sessions;

INSERT OR IGNORE INTO configuration_audit (audit_id, username, role, action, target, before_json, after_json, source_ip, result, revision, created_at)
SELECT audit_id, username, role, action, target, before_json, after_json, source_ip, result, revision, created_at FROM admin_audit_logs;
