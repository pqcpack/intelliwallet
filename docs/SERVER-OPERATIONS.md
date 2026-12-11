# fswatch-server operations

`fswatch-server` is a separate binary (`modules/server/cmd/fswatch-server`) from
`fswatch-agent`. It enrolls agents over mutual TLS, ingests their events into PostgreSQL,
distributes them through NATS JetStream to the central alert engine, streams alerts to
browsers over SSE, and exposes an organization-scoped JSON API.

> Status: foundational slice. It is tested end to end against real PostgreSQL 17 and an
> embedded NATS JetStream server, but it is **not production ready**: see “Not yet
> implemented” below.

## Components and ports

| Listener | Default | Who connects | Notes |
|---|---|---|---|
| Agent gRPC (mTLS, TLS 1.3) | `:8443` | agents | `Enroll` with a one-time token; `Connect`/`Renew` need an agent certificate |
| Administration HTTPS API | `127.0.0.1:8444` | operators, UI | bearer API tokens; expose only through a VPN or secure tunnel |
| NATS | internal only | fswatch-server only | agents and browsers never connect to NATS |
| PostgreSQL | internal only | fswatch-server only | authoritative store |

## Build

```sh
go build -o fswatch-server ./modules/server/cmd/fswatch-server
```

## PostgreSQL

Create a dedicated **non-superuser** role that owns the database. Row-level security is
bypassed by superusers and `BYPASSRLS` roles; the server still runs but reports DEGRADED.

```sql
CREATE ROLE fswatch LOGIN PASSWORD '...' NOSUPERUSER NOBYPASSRLS;
CREATE DATABASE fswatch OWNER fswatch;
```

Pass the DSN through the environment so it does not appear in process listings:

```sh
export FSWATCH_PG_DSN='postgres://fswatch:...@db.internal:5432/fswatch?sslmode=verify-full'
fswatch-server migrate          # schema migrations also run automatically at start
```

## PKI

```sh
fswatch-server init-pki --dir /etc/fswatch-server/pki --hosts fswatch.example.com,10.0.0.5
```

Creates `ca.crt`/`ca.key` (P-384, 10 years), `server.crt`/`server.key` (P-256, SANs from
`--hosts`) and `policy-signing.key` (Ed25519). Private keys are written `0600` and the server
refuses to load keys readable by group or others. Back up this directory **separately** from
database backups; whoever holds `ca.key` can mint agent identities and whoever holds
`policy-signing.key` can push policies. Distribute only `ca.crt` to agents.

Agent certificates are valid for 90 days and are renewed automatically over mTLS when less
than 7 days remain.

## Organizations, API tokens, enrollment tokens

```sh
fswatch-server create-org --name "Acme"            # prints org_id and a one-time ADMIN token
fswatch-server create-token --org <org_id> --name soc-analyst --role ANALYST
fswatch-server create-enrollment-token --org <org_id> --ttl 24h [--groups linux,prod]
```

Tokens are shown once and stored only as SHA-256 hashes. Enrollment tokens are single-use
and expire. An admin can also create enrollment tokens with `POST /api/v1/enrollment-tokens`.

## NATS JetStream

Single node, embedded (state in `--nats-store-dir`, bound to loopback/private addresses only):

```sh
fswatch-server serve --pki-dir /etc/fswatch-server/pki --nats-embedded --nats-store-dir /var/lib/fswatch/nats
```

External cluster (recommended for HA; use `--stream-replicas 3`):

```sh
fswatch-server serve --pki-dir /etc/fswatch-server/pki --nats-url nats://nats-1.internal:4222 --stream-replicas 3
```

Streams: `FSWATCH_EVENTS` (`fswatch.events.<org>.<agent>`, file storage, 4 GiB / 72 h,
refuses new messages when full so the backlog stays in the PostgreSQL outbox) and
`FSWATCH_DLQ`. Consumer: durable pull consumer `alert-engine`.

If NATS is unavailable the server keeps accepting and acknowledging agent events (they are
committed to PostgreSQL with outbox rows); alert processing pauses and health is DEGRADED.
The outbox drains automatically when NATS returns.

## Connecting an agent

```sh
fswatch-agent service --state-dir /var/lib/fswatch --server fswatch.example.com:8443 \
  --server-ca /etc/fswatch/server-ca.crt
# first start only: FSWATCH_ENROLL_TOKEN=fsw_enroll_... (or --enroll-token)
```

See [AGENT-SYNC.md](AGENT-SYNC.md).

## API (all under `/api/v1`, `Authorization: Bearer <token>`)

| Method & path | Role | Purpose |
|---|---|---|
| `GET /health` | any | full health report |
| `GET /agents` | any | fleet: online state, durable sequence, last status, policy state |
| `POST /agents/:id/revoke` | ADMIN | revoke agent and certificates, terminate its session |
| `POST /enrollment-tokens` | ADMIN | `{"ttl_minutes":60,"group_ids":[]}` |
| `POST /policies` | ADMIN | create the next version of a `contracts.MonitoringPolicy`; pushed to connected targets |
| `GET /policy-states` | any | DESIRED / DELIVERED / APPLIED / LAST_KNOWN_GOOD per agent |
| `GET /alert-rules`, `PUT /alert-rules/:id` | any / ADMIN | organization alert rules (`contracts.AlertRuleConfig`) |
| `GET /events?agent_id=&limit=` | ANALYST+ | recent events |
| `GET /alerts?status=&limit=`, `GET /alerts/:id` | any | alerts |
| `POST /alerts/:id/status` | ANALYST+ | `{"status":"ACKNOWLEDGED","reason":"..."}`, shared lifecycle rules |
| `GET /stream/alerts` | any | SSE; resumes from `Last-Event-ID` (or `?last_event_id=`) |

`GET /healthz` (no auth) returns only `{"state": ...}`, with HTTP 503 when FAILED.

## Health

States: `HEALTHY` only when every component is healthy; `FAILED` when PostgreSQL is
unreachable; otherwise `DEGRADED`. Components: `postgresql` (critical; also DEGRADED when RLS
is bypassed), `nats_jetstream` (connectivity, stream utilisation > 90 %, consumer lag),
`outbox` (oldest unpublished row > 60 s), `alert_processing` (paused without NATS, dead
letters present), `notifications` (failed deliveries). The report also includes database size,
outbox backlog, SSE clients and slow-client disconnects, live agent sessions, goroutines and
memory.

## Backups

* PostgreSQL is the system of record: use `pg_basebackup` + WAL archiving (PITR) or managed
  snapshots, and test restores. After a restore, agents automatically resend events newer
  than the server's restored durable sequence (if they still hold them locally).
* JetStream data does not need backup; it is rebuilt from the outbox.
* Back up the PKI directory separately and encrypted.

## Not yet implemented

Notification delivery workers (SMTP, webhook, syslog, SOAR) for `notification_outbox`;
server-rendered UI; signing-key rotation; per-tenant quotas; outbox/ui_events/event retention
and partitioning jobs; HA leader election for singleton tasks (multiple instances are safe for
ingestion and the relay uses `SKIP LOCKED`, but have not been load-tested); metrics export
(Prometheus); load and soak testing.
