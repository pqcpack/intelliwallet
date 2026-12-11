# Agent ↔ server synchronisation

The agent works fully on its own. Server sync is optional and enabled by `--server` on
`fswatch-agent service`; without it nothing changes.

```
fswatch-agent service [--state-dir ./data] [--db ./data/activity.db] [--ipc <addr>]
    --server host:8443            fswatch-server agent endpoint
    --server-ca ca.crt            server CA (authenticates the server at enrollment)
    --server-name name            TLS name if it differs from the --server host
    --enroll-token <token>        one-time token, or FSWATCH_ENROLL_TOKEN (first start only)
    --sync-reconnect 5s           reconnect interval (±20 % jitter)
```

## What happens

1. **Enrollment** (first start): the agent generates a stable agent id and an ECDSA P-256 key,
   sends a CSR plus the one-time token over TLS (server verified against `--server-ca`), and
   stores the issued certificate, the server CA and the pinned policy-signing public key in
   `<state-dir>/sync/` (directory `0700`, files `0600`). The private key never leaves the host.
2. **Session**: mutual-TLS gRPC stream. `HELLO` (agent id, boot id, cursor, applied and
   last-known-good policy) → `HELLO_ACK` (server's durable sequence for this agent).
3. **Events**: batches of locally stored events after the cursor (`events.id` in the agent
   SQLite database), one batch in flight. The cursor in `agentsync_state.last_acked_seq`
   advances only after the server acknowledges a committed batch. Unacknowledged batches are
   resent after reconnects; the server de-duplicates by event id.
4. **Heartbeats** every 15 s: collector health (via local IPC `GetHealth`), configuration
   status, local sequence, pending event count, storage health (free disk, database size),
   applied/last-known-good policy, process memory.
5. **Policies**: the agent verifies the Ed25519 signature with the pinned key, checks it is
   addressed to this agent and organization, refuses older versions and policies requiring
   platform capabilities it lacks, then applies the policy's monitoring profiles through the
   normal configuration path (new SQLite revision activated over IPC; the service
   re-validates; failures roll back to the previous revision). It reports `APPLIED` or
   `FAILED` with its last-known-good policy. Local system settings are kept. The agent
   accepts no other instructions from the server and never executes commands.
6. **Offline**: monitoring, local storage and the local UI continue. The client retries every
   5 s ± 20 %. Certificates are renewed over mTLS when less than 7 days remain.

## Operational notes

* `pending_events` in the fleet view is how far behind an agent is. Local retention keeps every
  event the server has not acknowledged: the sync client holds a `retention_holds` row at its
  acknowledged cursor, and `PruneOlderThan` never deletes above the lowest hold (ADR 0004). While
  the server is unreachable the local database therefore grows; the service logs how many expired
  events it is keeping, and storage health reports low disk space.
* Synced events include their before/after file metadata.
* If sync is permanently removed from an agent, its hold stays and keeps retention from
  deleting events above the last acknowledged cursor. There is no command for releasing it yet:
  `core.Store.ReleaseRetentionHold(ctx, "agentsync")` is the API to call.
* A revoked agent is disconnected and refused on every reconnect; it keeps monitoring locally.
  Re-enrolling the same agent id is refused; deleting `<state-dir>/sync/` and enrolling with a
  new token creates a new identity.
* To force a full resend (for example after restoring the server from an old backup), the
  agent does it automatically when the server's durable sequence is behind its cursor.
