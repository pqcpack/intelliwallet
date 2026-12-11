-- fswatch-server central schema v1.
-- Every tenant-owned table carries org_id. Row-Level Security (FORCE) is enabled on tenant tables
-- as a second isolation layer behind service-layer org scoping; the application sets
-- fswatch.org_id per transaction (see db.go WithOrgTx). Superusers/BYPASSRLS roles skip RLS, so the
-- server must connect as an ordinary owner role (health reports DEGRADED otherwise).

CREATE TABLE organizations (
    org_id     TEXT PRIMARY KEY,
    name       TEXT NOT NULL UNIQUE,
    disabled   BOOLEAN NOT NULL DEFAULT FALSE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- Authentication lookups (hash only) happen before the organization is known: no RLS.
CREATE TABLE api_tokens (
    token_hash TEXT PRIMARY KEY,
    org_id     TEXT NOT NULL REFERENCES organizations (org_id),
    name       TEXT NOT NULL,
    role       TEXT NOT NULL CHECK (role IN ('ADMIN', 'ANALYST', 'VIEWER')),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    revoked_at TIMESTAMPTZ
);

CREATE TABLE enrollment_tokens (
    token_hash    TEXT PRIMARY KEY,
    org_id        TEXT NOT NULL REFERENCES organizations (org_id),
    group_ids     TEXT[] NOT NULL DEFAULT '{}',
    created_by    TEXT NOT NULL,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at    TIMESTAMPTZ NOT NULL,
    used_at       TIMESTAMPTZ,
    used_by_agent TEXT
);

CREATE TABLE agents (
    agent_id           TEXT PRIMARY KEY,
    org_id             TEXT NOT NULL REFERENCES organizations (org_id),
    hostname           TEXT NOT NULL DEFAULT '',
    os                 TEXT NOT NULL DEFAULT '',
    arch               TEXT NOT NULL DEFAULT '',
    agent_version      TEXT NOT NULL DEFAULT '',
    group_ids          TEXT[] NOT NULL DEFAULT '{}',
    enrolled_at        TIMESTAMPTZ NOT NULL DEFAULT now(),
    revoked            BOOLEAN NOT NULL DEFAULT FALSE,
    revoked_at         TIMESTAMPTZ,
    revoked_reason     TEXT NOT NULL DEFAULT '',
    last_seen_at       TIMESTAMPTZ,
    last_boot_id       TEXT NOT NULL DEFAULT '',
    durable_seq        BIGINT NOT NULL DEFAULT 0,
    status_json        JSONB,
    status_reported_at TIMESTAMPTZ,
    UNIQUE (org_id, agent_id)
);

CREATE TABLE agent_certificates (
    serial     TEXT PRIMARY KEY,
    org_id     TEXT NOT NULL,
    agent_id   TEXT NOT NULL,
    not_before TIMESTAMPTZ NOT NULL,
    not_after  TIMESTAMPTZ NOT NULL,
    issued_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    revoked    BOOLEAN NOT NULL DEFAULT FALSE,
    revoked_at TIMESTAMPTZ,
    FOREIGN KEY (org_id, agent_id) REFERENCES agents (org_id, agent_id)
);
CREATE INDEX agent_certificates_agent ON agent_certificates (org_id, agent_id);

CREATE TABLE events (
    id             BIGSERIAL PRIMARY KEY,
    org_id         TEXT NOT NULL REFERENCES organizations (org_id),
    agent_id       TEXT NOT NULL,
    agent_seq      BIGINT NOT NULL,
    event_id       TEXT NOT NULL,
    correlation_id TEXT NOT NULL DEFAULT '',
    host_id        TEXT NOT NULL DEFAULT '',
    os             TEXT NOT NULL DEFAULT '',
    event_phase    TEXT NOT NULL,
    operation      TEXT NOT NULL,
    outcome        TEXT NOT NULL,
    current_path   TEXT NOT NULL,
    actor_username TEXT NOT NULL DEFAULT '',
    remote_ip      TEXT NOT NULL DEFAULT '',
    attempt_ts     TIMESTAMPTZ,
    ingested_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    payload        JSONB NOT NULL,
    UNIQUE (org_id, event_id)
);
CREATE INDEX events_org_time ON events (org_id, attempt_ts DESC);
CREATE INDEX events_org_agent_seq ON events (org_id, agent_id, agent_seq);
CREATE INDEX events_org_corr ON events (org_id, correlation_id);

-- Events the server could not ingest are persisted (raw) instead of being dropped.
CREATE TABLE quarantined_events (
    id          BIGSERIAL PRIMARY KEY,
    org_id      TEXT NOT NULL,
    agent_id    TEXT NOT NULL,
    agent_seq   BIGINT NOT NULL,
    event_id    TEXT NOT NULL DEFAULT '',
    reason      TEXT NOT NULL,
    payload     BYTEA NOT NULL,
    received_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (org_id, agent_id, agent_seq)
);

-- Transactional outbox (system table; relayed to JetStream, never exposed to tenants).
CREATE TABLE outbox (
    id           BIGSERIAL PRIMARY KEY,
    org_id       TEXT NOT NULL,
    kind         TEXT NOT NULL,
    subject      TEXT NOT NULL,
    msg_id       TEXT NOT NULL UNIQUE,
    payload      JSONB NOT NULL,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    published_at TIMESTAMPTZ,
    attempts     INT NOT NULL DEFAULT 0,
    last_error   TEXT NOT NULL DEFAULT ''
);
CREATE INDEX outbox_unpublished ON outbox (id) WHERE published_at IS NULL;

CREATE TABLE alert_rules (
    org_id     TEXT NOT NULL REFERENCES organizations (org_id),
    rule_id    TEXT NOT NULL,
    rule       JSONB NOT NULL,
    enabled    BOOLEAN NOT NULL DEFAULT TRUE,
    created_by TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (org_id, rule_id)
);

CREATE TABLE policies (
    org_id     TEXT NOT NULL REFERENCES organizations (org_id),
    policy_id  TEXT NOT NULL,
    version    BIGINT NOT NULL,
    name       TEXT NOT NULL,
    body       JSONB NOT NULL,
    created_by TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (org_id, policy_id, version)
);

-- DESIRED / DELIVERED / APPLIED / LAST_KNOWN_GOOD per agent (delivered never implies applied).
CREATE TABLE policy_states (
    org_id             TEXT NOT NULL,
    agent_id           TEXT NOT NULL,
    desired_policy_id  TEXT NOT NULL DEFAULT '',
    desired_version    BIGINT NOT NULL DEFAULT 0,
    desired_at         TIMESTAMPTZ,
    delivered_policy_id TEXT NOT NULL DEFAULT '',
    delivered_version  BIGINT NOT NULL DEFAULT 0,
    delivered_at       TIMESTAMPTZ,
    delivery_id        TEXT NOT NULL DEFAULT '',
    applied_policy_id  TEXT NOT NULL DEFAULT '',
    applied_version    BIGINT NOT NULL DEFAULT 0,
    applied_at         TIMESTAMPTZ,
    lkg_policy_id      TEXT NOT NULL DEFAULT '',
    lkg_version        BIGINT NOT NULL DEFAULT 0,
    last_state         TEXT NOT NULL DEFAULT 'DESIRED',
    last_error         TEXT NOT NULL DEFAULT '',
    updated_at         TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (org_id, agent_id),
    FOREIGN KEY (org_id, agent_id) REFERENCES agents (org_id, agent_id)
);

CREATE TABLE alerts (
    id             BIGSERIAL PRIMARY KEY,
    org_id         TEXT NOT NULL REFERENCES organizations (org_id),
    alert_id       TEXT NOT NULL,
    dedup_key      TEXT NOT NULL,
    rule_name      TEXT NOT NULL,
    severity       TEXT NOT NULL,
    status         TEXT NOT NULL DEFAULT 'NEW',
    agent_id       TEXT NOT NULL,
    correlation_id TEXT NOT NULL DEFAULT '',
    event_ids      TEXT[] NOT NULL,
    grouped_count  INT NOT NULL,
    summary        TEXT NOT NULL,
    path           TEXT NOT NULL DEFAULT '',
    operation      TEXT NOT NULL DEFAULT '',
    outcome        TEXT NOT NULL DEFAULT '',
    actor          TEXT NOT NULL DEFAULT '',
    remote_ip      TEXT NOT NULL DEFAULT '',
    created_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_event_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (org_id, alert_id)
);
CREATE INDEX alerts_org_dedup ON alerts (org_id, dedup_key, last_event_at DESC);
CREATE INDEX alerts_org_created ON alerts (org_id, created_at DESC);

CREATE TABLE alert_history (
    id          BIGSERIAL PRIMARY KEY,
    org_id      TEXT NOT NULL,
    alert_id    TEXT NOT NULL,
    from_status TEXT NOT NULL DEFAULT '',
    to_status   TEXT NOT NULL,
    changed_by  TEXT NOT NULL,
    reason      TEXT NOT NULL DEFAULT '',
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX alert_history_alert ON alert_history (org_id, alert_id, id);

-- Durable UI event log: authoritative source for SSE replay (Last-Event-ID = id).
CREATE TABLE ui_events (
    id         BIGSERIAL PRIMARY KEY,
    org_id     TEXT NOT NULL,
    kind       TEXT NOT NULL,
    ref_id     TEXT NOT NULL,
    payload    JSONB NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX ui_events_org_id ON ui_events (org_id, id);

CREATE TABLE notification_destinations (
    org_id         TEXT NOT NULL REFERENCES organizations (org_id),
    destination_id TEXT NOT NULL,
    channel        TEXT NOT NULL CHECK (channel IN ('EMAIL', 'WEBHOOK', 'SYSLOG', 'SOAR')),
    config         JSONB NOT NULL DEFAULT '{}',
    enabled        BOOLEAN NOT NULL DEFAULT TRUE,
    created_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (org_id, destination_id)
);

-- One row per alert x destination: each destination is delivered independently.
CREATE TABLE notification_outbox (
    id              BIGSERIAL PRIMARY KEY,
    org_id          TEXT NOT NULL,
    alert_id        TEXT NOT NULL,
    destination_id  TEXT NOT NULL,
    channel         TEXT NOT NULL,
    status          TEXT NOT NULL DEFAULT 'PENDING',
    attempts        INT NOT NULL DEFAULT 0,
    next_attempt_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_error      TEXT NOT NULL DEFAULT '',
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    delivered_at    TIMESTAMPTZ,
    UNIQUE (org_id, alert_id, destination_id)
);
CREATE INDEX notification_outbox_pending ON notification_outbox (next_attempt_at) WHERE status = 'PENDING';

-- Idempotent JetStream consumers (system table).
CREATE TABLE processed_messages (
    consumer     TEXT NOT NULL,
    msg_id       TEXT NOT NULL,
    org_id       TEXT NOT NULL,
    processed_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (consumer, msg_id)
);

CREATE TABLE dead_letters (
    id         BIGSERIAL PRIMARY KEY,
    consumer   TEXT NOT NULL,
    subject    TEXT NOT NULL,
    msg_id     TEXT NOT NULL DEFAULT '',
    org_id     TEXT NOT NULL DEFAULT '',
    payload    BYTEA NOT NULL,
    error      TEXT NOT NULL,
    deliveries INT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE audit_log (
    id         BIGSERIAL PRIMARY KEY,
    org_id     TEXT NOT NULL,
    actor      TEXT NOT NULL,
    action     TEXT NOT NULL,
    target     TEXT NOT NULL DEFAULT '',
    detail     JSONB NOT NULL DEFAULT '{}',
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX audit_log_org ON audit_log (org_id, id);

DO $$
DECLARE t TEXT;
BEGIN
    FOREACH t IN ARRAY ARRAY['agents', 'agent_certificates', 'events', 'quarantined_events', 'alert_rules',
                             'policies', 'policy_states', 'alerts', 'alert_history', 'ui_events',
                             'notification_destinations', 'notification_outbox', 'audit_log']
    LOOP
        EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY', t);
        EXECUTE format('ALTER TABLE %I FORCE ROW LEVEL SECURITY', t);
        EXECUTE format('CREATE POLICY tenant_isolation ON %I USING (org_id = current_setting(''fswatch.org_id'', true)) WITH CHECK (org_id = current_setting(''fswatch.org_id'', true))', t);
    END LOOP;
END $$;
