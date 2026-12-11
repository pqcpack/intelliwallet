# Web Configuration UI Guide

The embedded web control plane provides six administrative views designed for high-visibility filesystem security telemetry without requiring YAML edits or compilation.

## Dashboard (`/`)

Displays live system state queried from the privileged monitoring service over IPC (or honest `DISCONNECTED` fallback metrics directly from SQLite WAL if IPC is offline):

- **Agent Status & Collector Health**: `HEALTHY`, `DEGRADED`, `GAP_DETECTED`, `DISCONNECTED`, or `STOPPED`, active OS, agent version, and active SQLite configuration revision.
- **Protected Scope**: Count of enabled `MonitoringProfile` roots and monitored filesystems.
- **Security Counters**: Total persisted events, access attempts, allowed outcomes, denied outcomes, failed outcomes, unknown outcomes, active alerts, and open monitoring gaps.
- **Resource & Throughput Telemetry**: Process RAM (`HeapAllocBytes` in MB), live events/sec rate, bounded ingest queue utilization %, last event timestamp, and active coverage gaps.

Live metrics refresh automatically via Server-Sent Events (`/api/v1/stream/status`).

## Protected Folders (`/folders`)

Configures protected directory roots, scope boundaries, operation checkboxes, and dynamic platform capabilities:

### Host-Side Directory Browser

- Queries `/api/v1/filesystem/roots` and `/api/v1/filesystem/directories?path=...&search=...&offset=...&limit=...` against the privileged `service` (`contracts.DirectoryBrowser`).
- Exposes **directories and volumes only** (`IsDir == true`) — regular file names and file contents are never returned.
- Supports Linux mount points (`/proc/self/mountinfo` excluding pseudo-filesystems), Windows drive letters and explicit UNC shares, and macOS volumes (`/Volumes/*`).
- Supports path validation (`/api/v1/configuration/validate`) prior to saving.
- Protects against `..` traversal, NUL injection, symlink following (disabled by default via `NO_FOLLOW` / `RESOLVE_WITHIN_ROOT`), and mount boundary escaping (`STAY_ON_MOUNT`).

### Dynamic Platform Capabilities Matrix

Capabilities are queried dynamically at runtime via `/api/v1/platform/capabilities` (`contracts.DynamicCapabilityProvider`). Every operation displays:

- **Status Badge**: `SUPPORTED`, `PARTIALLY_SUPPORTED`, `UNAVAILABLE`, `REQUIRES_PRIVILEGE`, or `NOT_VALIDATED`.
- **Observability Columns**: Whether pre-op attempts are observable, whether post-op outcomes are observable, whether actor identity is resolved, and whether remote session attribution is available.
- **Required Privileges & Known Limitations**: Platform-specific caveats (e.g., Linux non-privileged `fanotify` requiring `CAP_SYS_ADMIN`, Windows driver installation/DSE status, macOS Endpoint Security entitlement/Full Disk Access state).

Options marked `UNAVAILABLE` on the active host cannot falsely claim native attempt observability.

### Granular Operation Checkboxes

Every checkbox persists inside `OperationPolicy` (`monitoring_profiles.operation_policies_json`) and directly controls event filtering inside both `core.Engine` (`processOne`) and collector `ProtectedRootConfig`:

- **Access Monitoring**: `open_attempt`, `read_attempt`, `write_attempt`, `execute_attempt`, `list_attempt`, `traverse_attempt`, `metadata_read_attempt`.
- **Creation & Modification**: `file_create`, `folder_create`, `file_modify`, `file_append`, `file_truncate`, `file_replace`.
- **Deletion & Movement**: `file_delete`, `folder_delete`, `file_rename`, `folder_rename`, `file_move`, `folder_move`, `file_copy`, `folder_copy`, `file_clone`.
- **Security Metadata**: `permission_change`, `owner_change`, `group_change`, `acl_change`, `extended_attribute_change`, `timestamp_change`, `attribute_change`.
- **Links**: `symlink_create`, `symlink_modify`, `hardlink_create`.
- **Scope**: `recursive`, `monitor_new_subdirs`, symlink policy (`NO_FOLLOW`, `RESOLVE_WITHIN_ROOT`, `FOLLOW`), mount boundary policy (`STAY_ON_MOUNT`, `MONITOR_MOUNTED`), `exclusion_rules`, and `excluded_patterns`.

### Access Attempt vs. Final Result Distinction

Each `MonitoringProfile` separates access-attempt capture from final operation result alerting (`AccessAttemptPolicy` and `AlertPolicy`):

- `capture_attempt`: Persist pre-operation attempt telemetry regardless of eventual denial/failure.
- `capture_result`: Correlate and record post-operation native status (`ALLOWED`, `DENIED`, `FAILED`, `COMPLETED`, `UNKNOWN`).
- Distinct alert outcome toggles: `alert_allowed`, `alert_denied`, `alert_failed`, `alert_unknown`.

Profile actions include **Create**, **Edit**, **Clone**, **Enable**, **Disable**, and **Delete**, each backed by transactional revision creation and automatic rollback if service activation fails.

## Activity Monitor (`/activity`)

Displays paginated, indexed security telemetry from SQLite WAL (`events`, `actors`, `processes`, `sessions`, `file_metadata`) with live SSE append updates (`/api/v1/stream/events`):

- **Columns**: Timestamp, Username, Process, PID, Parent PID, Operation, File/Folder Path, Event Phase (`ATTEMPT`/`RESULT`/`RECONCILIATION`), Outcome (`ALLOWED`/`DENIED`/`FAILED`/`COMPLETED`/`UNKNOWN`), Native Status (`errno`/`NTSTATUS`/`es_auth_result`), Remote IP, Remote Protocol (`SSH`/`RDP`/`SMB`/etc.), Attribution Confidence.
- **Server-Side Indexed Filters**: Username (`user`), Process (`process`), Path substring (`path`), Directory prefix (`dir`), Canonical Operation (`operation`), Outcome (`outcome`), Origin (`local` | `remote`), Time Window (`1h` | `24h` | `7d`), and Pagination (`limit` <= 500, `offset`).

## Alert Management (`/alerts`)

Displays generated alerts joined with persistent notification delivery state (`notification_deliveries`) including rule name, severity, target path, operation, outcome, actor, remote IP, delivery channel (`email` / `webhook` / `syslog` / `siem`), delivery status, retry attempt count, and last error.

## System Settings (`/settings`, Administrator only)

Configures runtime SQLite settings (`system_settings`):

- **Email (SMTP/TLS)**: Host, port, TLS/STARTTLS, username, password (write-only — never sent back in HTML or API responses), from address, recipient list.
- **Webhook & Syslog**: HTTPS webhook URL, HMAC/Bearer secret (write-only), Syslog host:port (`tcp_tls`).
- **Retention & Alert Engine**: SQLite event retention days, alert rate limit per minute, event grouping window seconds.
- **Authentication & Remote Admin**: Session TTL minutes, max failed login attempts, lockout duration minutes, `remote_admin_enabled`, bind address, `remote_admin_require_tls`, `remote_admin_mtls`.
- **RBAC User Management**: Create users (`administrator`, `operator`, `viewer`), change roles, disable/enable accounts.

## Audit History (`/audit`, Administrator / Operator view)

Displays immutable administrative configuration revisions (`configuration_revisions`) alongside authentication and policy audit records (`admin_audit_logs`), showing actor, role, action, target, before/after state, source IP, timestamp, activation status, and one-click revision rollback (Administrator only).
