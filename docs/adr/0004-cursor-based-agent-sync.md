# ADR 0004: Agents sync with a persisted cursor over local SQLite event ids

Status: accepted

## Context

The agent's local SQLite (WAL) store is its source of truth and must keep working offline.
Events must reach the server exactly once in effect, survive agent and server restarts, and
never be marked delivered before the server has committed them.

## Decision

* The local sequence number is the `events.id` column (`INTEGER PRIMARY KEY AUTOINCREMENT`).
  SQLite has a single writer, so ids become visible in increasing order and are never reused.
* The sync client keeps its own tables in the agent database (`agentsync_state`,
  `agentsync_policy_log`); `last_acked_seq` is the cursor.
* One batch is in flight per session. A batch is the next ≤500 events after the cursor in
  ascending id order (split below 8 MiB). Before sending, the client verifies no event between
  the cursor and the batch start was skipped.
* The cursor advances only on an `EVENT_ACK` whose batch id matches the in-flight batch and
  whose `acked_through_seq` lies inside it. It never moves backwards except when the server's
  `HELLO_ACK` reports a lower durable sequence (for example after a server restore), in which
  case the agent resends from there; ingestion is idempotent by `(org_id, event_id)`.
* The client reconnects every 5 s ± 20 % jitter. Monitoring and local storage are independent
  of the sync session; `pending_events`, storage health (free space, database quota) and the
  last sync time are reported in heartbeats.
* Identity: a stable agent id (UUID) is generated once; the private key never leaves the agent
  (CSR enrollment). A new identity starts with cursor 0.

## Consequences

* Duplicate resend is harmless and is exercised by the integration test.
* Retention: core keeps a `retention_holds` table. The sync client sets its hold to the
  acknowledged cursor (at start-up, after binding an identity, after every acknowledgement, and
  before rewinding for a server restored from backup), and `PruneOlderThan` never deletes events
  above the lowest hold. Unsent events are kept, not pruned; the cost is local disk growth while
  the server is unreachable.
* Events the agent fails to write to its own database (for example on a full disk) are counted
  as `db_write_failed` and recorded as a monitoring gap with an event-loss record, the same path
  queue drops use.
* An acknowledged event that was then pruned locally cannot be resent if the server is later
  restored from an older backup. That loss is not yet recorded explicitly.
