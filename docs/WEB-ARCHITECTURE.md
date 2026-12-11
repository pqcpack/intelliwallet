# Web Control Plane Architecture

## Overview

`fswatch-agent` uses a split-process, capability-isolated architecture in which SQLite WAL (`activity.db`) is the authoritative store for both monitoring configuration and filesystem security telemetry. YAML configuration files are no longer required for startup or daily operation.

```
Browser (HTML / HTMX-compat / SSE)
   |
   | HTTPS / TLS / mTLS (optional remote) or HTTP 127.0.0.1:8787 (default)
   v
[ fswatch-agent ui ]  (unprivileged Gin + ControlPlane process)
   |  - Gin router + security headers + CSP + CSRF + Origin checks
   |  - Argon2id RBAC sessions (administrator / operator / viewer)
   |  - Security Center pages + filtered REST APIs (shared parameterized filter engine)
   |  - DB-backed SSE (/api/v1/stream/events, /stream/alerts) with Last-Event-ID replay;
   |    SSEHub for /api/v1/stream/status
   |  - configuration.Manager -> transactional SQLite WAL revisions
   |
   | Authenticated Local IPC (0600 Unix socket or SY/BA Named Pipe + 256-bit token)
   v
[ fswatch-agent service ]  (privileged core.Engine + platform Collector)
   |  - Independent service-side validation (ValidateProfile + DirectoryBrowser)
   |  - Live collector root/mask reload (contracts.LiveReloader)
   |  - Dynamic OS capability probing (contracts.DynamicCapabilityProvider)
   |  - OS Collectors (Linux eBPF/fanotify/Audit, Windows Minifilter, macOS ES)
   v
SQLite WAL Database (activity.db)
   - events, access_attempts, actors, processes, sessions, alerts, health
   - alert_status_history, alert_notes, alert_rules, saved_filters, agent_lifecycle
   - retention_holds (sync never loses unacknowledged events to retention)
   - monitoring_profiles, monitoring_roots, operation_policies, alert_policies
   - configuration_revisions, configuration_state, system_settings
   - control_users, control_sessions, configuration_audit
```

## Workspace Module Graph

Every concern lives in an independently addressable Go workspace module (`go.work`):

- `modules/contracts` (`github.com/fswatch-agent/contracts`): Authoritative domain models (`Event`, `MonitoringProfile`, `MonitoringRoot`, `OperationPolicy`, `AccessAttemptPolicy`, `AlertPolicy`, `PlatformCapabilities`, `OperationCapability`, `ConfigurationRevision`, `ConfigurationStatus`, `DirectoryEntry`, `ControlRequest`, `ControlResponse`, `UserAccount`, `UserRole`, `AuditRecord`, `SystemSettings`, `DashboardSnapshot`) and interfaces (`EventSource`, `DirectoryBrowser`, `DynamicCapabilityProvider`, `LiveReloader`, `ServiceHost`).
- `modules/configuration` (`github.com/fswatch-agent/configuration`): SQLite configuration schema/migrations (`001_config.sql`, `002_normalized_tables.sql`), Argon2id + optional TOTP MFA auth & RBAC sessions, `Repository`, transactional `ConfigurationManager`, OS-specific local IPC transport (`ipc_unix.go`, `ipc_windows.go`), one-time `setup.token` bootstrapper, and optional YAML export/import.
- `modules/core` (`github.com/fswatch-agent/core`): OS-agnostic ingestion/correlation/deduplication/policy/alert engine, SQLite event & telemetry WAL store, `RunServiceFromSQLite`, and `NewIPCHandler`.
- `modules/controlplane` (`github.com/fswatch-agent/controlplane`): Gin HTTP/HTTPS web server, RBAC/CSRF/Origin/rate-limit middleware, versioned `/api/v1/` REST API, bounded `SSEHub`, and `go:embed` web UI assets.
- `modules/platform-linux`, `modules/platform-windows`, `modules/platform-darwin`: OS-isolated collectors, dynamic capability probes, and `DirectoryBrowser` implementations.
- Root (`main.go`, `factory_*.go`): Single OS-agnostic entrypoint dispatching runtime modes (`service`, `ui`, `status`, `diagnostics`, `admin bootstrap`, `config export`, `config import`).

## Execution Modes and Privilege Separation

| Mode | Purpose | Required Privilege |
| :--- | :--- | :--- |
| `fswatch-agent service` | Runs native OS filesystem telemetry (`EventSource`), handles authenticated IPC, applies policies, serves `DirectoryBrowser`. | Elevated OS monitoring privilege (Linux caps/root, Windows `SYSTEM`, macOS Full Disk Access + ES entitlement). |
| `fswatch-agent ui` | Serves web UI, REST API, and SSE streams on `127.0.0.1:8787` (by default). Communicates with `service` only over local IPC. | Unprivileged / standard service account with read/write DB and IPC socket/token ACL access. |
| `fswatch-agent status` | Queries `GetStatus` over authenticated local IPC. | Local operator permitted to read `ipc.token` and connect to IPC. |
| `fswatch-agent diagnostics` | Queries `GetDiagnostics` and `DynamicCapabilities` over local IPC. | Same as `status`. |
| `fswatch-agent admin bootstrap` | Creates the first Administrator user when `users` has no admins (minimum 12-char password). | Local DB write access during installation. |
| `fswatch-agent config export` / `import` | Optional YAML backup export or restore into SQLite revisions. | Local DB access. |

## Embedded Assets & Offline UI Delivery

Frontend templates and static assets (`templates/*.html`, `static/style.css`, `static/htmx-compat.js`, `static/app.js`) are compiled directly into the binary via `//go:embed` in `modules/controlplane/assets.go`. Zero CDN or internet access is required.

> [!NOTE]
> The offline Go module cache in this build environment includes `github.com/gin-gonic/gin@v1.12.0` and `golang.org/x/crypto@v0.59.0` without `github.com/a-h/templ` or the `templ` code generator binary. Accordingly, server-side HTML rendering uses Go standard-library `html/template` with context-aware XSS auto-escaping paired with the embedded `htmx-compat.js` progressive enhancement layer and live `EventSource` SSE updates.

## Configuration Activation and Automatic Rollback

When an administrator saves, toggles, deletes, or rolls back a `MonitoringProfile` or `SystemSettings`:

1. **Request & Schema Validation**: Rejects invalid IDs, traversal sequences (`..`), malformed exclusions, and unsupported symlink modes.
2. **Service Path Validation**: Calls `ValidatePath` over IPC to verify the target is an accessible directory via the platform `DirectoryBrowser`.
3. **Transactional SQLite Persistence**: Creates a new `configuration_revisions` row (`PENDING`) in a SQLite transaction containing the complete serialized configuration snapshot.
4. **Live IPC Activation**: Calls `ApplyRevision` over IPC. The privileged service independently re-validates every profile, invokes `DirectoryBrowser.ValidatePath` on every enabled path, calls `collector.ReloadRoots`, and swaps the live policy engine atomically under `policyMu`.
5. **Commit or Rollback**:
   - On IPC success: `MarkRevisionActivated` marks the revision `ACTIVE` and updates `configuration_state`.
   - On IPC/collector failure: `MarkRevisionRolledBack` marks the revision `ROLLED_BACK` (`rollback_required=1`), restores `monitoring_profiles` / `system_settings` to the prior active snapshot, preserves the last active policy in the service, and records the failure in `admin_audit_logs`.


## Security Center

The Security Center (Security Alerts, Live Activity Monitor, Access Attempts, Remote Access
Sessions, User & Application Activity, System Changes, Alert History, Alert Rules) is part of the
same control plane. It adds no second monitoring engine: pages read the events, alerts and
normalized identity tables that `core.Engine` already writes.

- **One filter engine.** `core/filter_engine.go` turns a `contracts.QueryFilter` into parameterized
  SQL. Every page, API, stream and export goes through it; `controlplane/sc_filters.go` only parses
  and validates query parameters into that struct.
- **Alert lifecycle in the store.** `TransitionAlertStatus` checks and applies a transition in one
  `IMMEDIATE` transaction, so concurrent users cannot both win; the loser gets `409`. History and
  notes are append-only, and resolving an alert never deletes its events.
- **Rules.** Rules are stored in SQLite and edited by administrators. A change is sent to the
  service over IPC (`ReloadAlertRules`), which rebuilds `PolicyEngine` from the database. Only the
  reload signal crosses IPC, never rule content.
- **Streams.** The database is the source of truth for live tables. A shared watcher polls the
  highest sequence every 500ms while subscribers exist; each client queries its own filter from
  its cursor, so reconnects replay missed rows exactly. Writes carry a deadline, and slow clients
  are disconnected.
- **Evidence.** The alert detail page labels each field as present, unavailable (the platform did
  not report it), not applicable, or empty. Nothing is inferred to fill a gap: a missing result is
  shown as `NO RESULT OBSERVED`, and a remote IP only when the collector correlated it.
- **Presentation.** Templates use Go `html/template` with the strict CSP (no inline scripts or
  styles); `static/security.js` adds live tables, timezone display, saved filters, export and
  charts. Times are stored in UTC and displayed in the browser-selected timezone.
