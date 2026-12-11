# ADR 0003: PostgreSQL is authoritative; a transactional outbox feeds NATS JetStream

Status: accepted

## Context

Ingested events must never be lost, must be acknowledged to agents only once durable, and
must reach the alert engine even if NATS is temporarily down. Dual writes (insert into
PostgreSQL, then publish to NATS) lose or duplicate messages when either side fails between
the two steps.

## Decision

1. **Ingest** (`Store.IngestBatch`): validate each event; invalid ones go to
   `quarantined_events` (never silently dropped). Valid events are inserted with
   `ON CONFLICT (org_id, event_id) DO NOTHING`; for each newly inserted event an `outbox`
   row is written **in the same transaction**, and the agent's `durable_seq` is advanced.
   The server sends `EVENT_ACK` only after `COMMIT`.
2. **Relay** (`OutboxRelay`): reads unpublished outbox rows in id order with
   `FOR UPDATE SKIP LOCKED`, publishes to JetStream with `Nats-Msg-Id` = outbox `msg_id`
   (server-side de-duplication window 10 min), marks rows published, and stops at the first
   failure. While NATS is down rows accumulate in PostgreSQL and drain on reconnect.
   Published rows are pruned after 24 h.
3. **Streams**: `FSWATCH_EVENTS` (`fswatch.events.<org>.<agent>`, file storage,
   `DiscardNew`, bounded by bytes and 72 h age) and `FSWATCH_DLQ`. JetStream is a
   distribution buffer, not the archive; with `DiscardNew` a full stream refuses publishes,
   so the backlog stays in the outbox instead of evicting undelivered messages.
4. **Alert engine**: durable pull consumer `alert-engine`, explicit acks, unlimited
   server-side redelivery with application-level dead-lettering after `MaxDeliver` attempts.
   A message is terminated only after its dead letter is stored in PostgreSQL
   (`dead_letters`, copied to the DLQ stream). Processing is idempotent via
   `processed_messages (consumer, msg_id)`; alert, alert history, durable `ui_events` row and
   `notification_outbox` rows are written in one transaction, then the message is acked.
5. **Real-time UI**: browsers never touch NATS. `ui_events` (per-org monotonic ids enforced
   with a transaction-scoped advisory lock) is replayed by the SSE gateway from
   `Last-Event-ID`; core NATS subject `fswatch.ui.<org>` only wakes other server instances.

## Consequences

* At-least-once delivery end to end with idempotent consumers; agents may resend safely.
* PostgreSQL size and outbox depth are the capacity limits to monitor (exposed in health).
* The alert engine's frequency-threshold counters are in memory per server process and reset
  on restart; alert grouping is durable (open alerts with the same dedup key are extended).
* Notification delivery workers (SMTP / webhook / syslog / SOAR) that drain
  `notification_outbox` are **not implemented yet**.
