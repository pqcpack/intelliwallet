# Architecture

## Dependency Graph

```text
                      contracts (zero external dependencies)
                          |
       +------------------+------------------+------------------+
       |                  |                  |                  |
 configuration          core           platform-linux / platform-windows / platform-darwin
       |                  |                  |
       +--------+---------+                  |
                |                            |
          controlplane                       |
                |                            |
                +-------------+--------------+
                              |
                fswatch-agent (main.go + factory_*.go)
```

## Compile-Time OS Selection & Split Processes

- [main.go](file:///home/vinodb/intelliwallet/main.go) contains zero OS-specific imports and dispatches single-binary runtime modes (`service`, `ui`, `status`, `diagnostics`, `admin bootstrap`, `config export`, `config import`).
- [factory_linux.go](file:///home/vinodb/intelliwallet/factory_linux.go), [factory_windows.go](file:///home/vinodb/intelliwallet/factory_windows.go), [factory_darwin.go](file:///home/vinodb/intelliwallet/factory_darwin.go), and [factory_unsupported.go](file:///home/vinodb/intelliwallet/factory_unsupported.go) select both `contracts.EventSource` and `contracts.DirectoryBrowser` at compile time.
- **Privileged Monitoring Service (`fswatch-agent service`)**: Runs `core.Engine` and native OS monitoring backends, exposing an authenticated local IPC endpoint (`0600` Unix socket on Linux/macOS; `SYSTEM`/`Administrators` SDDL Named Pipe on Windows).
- **Web Control Plane (`fswatch-agent ui`)**: Serves embedded Gin HTML UI, `/api/v1/` REST API, RBAC + Argon2id + optional TOTP MFA sessions, and bounded Server-Sent Events (`SSEHub`) while coordinating transactional SQLite configuration updates over local IPC.

## Event Lifecycle & Concurrency Pipeline

1. **Native Collector**: Captures pre-operation attempts (`PhaseAttempt`) and post-operation completions (`PhaseResult`) using bounded native buffers and non-blocking handoff to `ingestCh`.
2. **Sharded Correlation Router**: `Engine.Run` shards events deterministically by FNV-1a hash of `CorrelationID` across `EventWorkers`. Every `ATTEMPT` and `RESULT` sharing a `CorrelationID` executes FIFO on the same worker.
3. **Normalization & Policy Filtering (`Enricher` + `MonitoringProfile`)**: Normalizes paths, clears unverified `RemoteIP` unless `Session.Correlated == true`, caches executable SHA256 hashes, and enforces active SQLite `OperationPolicy` & `AccessAttemptPolicy` selections without requiring service restarts.
4. **Correlation & Expiry (`CorrelationEngine`)**: Tracks pending `ATTEMPT` events; unmatched attempts emit `Outcome=UNKNOWN` instead of vanishing.
5. **SQLite WAL Batch Writer**: Commits transactional telemetry batches (`events`, `access_attempts`, `actors`, `processes`, `sessions`, `file_metadata`, `alerts`, `notification_deliveries`, `monitoring_health`, `event_loss_records`) alongside normalized configuration tables (`monitoring_profiles`, `monitoring_roots`, `operation_policies`, `alert_policies`, `configuration_revisions`, `configuration_audit`, `control_users`, `control_sessions`).
6. **Health & Coverage-Gap Monitor**: Records coverage gaps on collector overflow or disconnect, dispatches admin alerts, and invokes `contracts.Reconciler` (`Audit`, `USN Journal`, `FSEvents`) upon recovery.

See [WEB-ARCHITECTURE.md](file:///home/vinodb/intelliwallet/docs/WEB-ARCHITECTURE.md) and [IPC-SECURITY.md](file:///home/vinodb/intelliwallet/docs/IPC-SECURITY.md) for control-plane details.
