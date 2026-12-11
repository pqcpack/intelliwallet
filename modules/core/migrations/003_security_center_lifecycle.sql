-- Agent lifecycle records (service start/stop, policy and rule reloads) for the System Changes view,
-- plus indexes supporting host/OS alert filtering and alert-stream replay.

CREATE TABLE IF NOT EXISTS agent_lifecycle (
    record_id TEXT PRIMARY KEY,
    action TEXT NOT NULL,
    host_id TEXT NOT NULL DEFAULT '',
    os TEXT NOT NULL DEFAULT '',
    backend TEXT NOT NULL DEFAULT '',
    detail TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_lifecycle_created ON agent_lifecycle (created_at);
CREATE INDEX IF NOT EXISTS idx_loss_backend ON event_loss_records (backend, started_at);
CREATE INDEX IF NOT EXISTS idx_health_state ON monitoring_health (state, captured_at);
CREATE INDEX IF NOT EXISTS idx_remote_sess_proto ON remote_sessions (protocol, last_seen_at);
