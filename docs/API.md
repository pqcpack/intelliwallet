# REST API & Server-Sent Events Reference (`/api/v1`)

All endpoints under `/api/v1/` are served by `modules/controlplane` and persist changes transactionally to SQLite WAL while coordinating live service updates via authenticated local IPC.

## Authentication, CSRF, and Origin Rules

- **Session Authentication**: Authenticate via `POST /api/v1/auth/login` or `POST /login`. Successful authentication issues:
  - Cookie `fswatch_session` (`HttpOnly`, `SameSite=Strict`, `Secure` when TLS is active), or bearer header `Authorization: Bearer <token>`.
  - JSON `csrf_token` returned by `POST /api/v1/auth/login` (and embedded in `<meta name="csrf-token">` for HTML sessions).
- **Mutating Requests** (`POST`, `PUT`, `DELETE`, `PATCH` on authenticated routes): Must present matching `X-CSRF-Token` header (or `_csrf` form parameter). Missing or mismatched tokens return `403 Forbidden`.
- **Origin / CORS Enforcement**: If an `Origin` header is supplied, its host must match the request `Host`; external origins return `403 Forbidden`. Arbitrary wildcard CORS is disabled.
- **Rate Limiting**: Login routes enforce `20 req/min/IP`; `/api/v1/*` routes enforce `600 req/min/IP`, returning `429 Too Many Requests` when exceeded.

## Endpoints

### Authentication

| Method | Path | Role | Description |
| :--- | :--- | :--- | :--- |
| `POST` | `/api/v1/setup/bootstrap` | One-Time Setup Token | Creates first Administrator when no admin exists (`{setup_token, username, password}`) and issues authenticated session/CSRF cookies. |
| `POST` | `/api/v1/auth/login` | Public | Authenticates username/password (+ optional `totp_code`) via Argon2id; returns `{username, role, csrf_token, expires_at}`. |
| `POST` | `/api/v1/auth/logout` | Any Authenticated | Revokes session hash in SQLite `control_sessions` and clears session cookie. |
| `POST` | `/api/v1/auth/mfa/enroll` | Any Authenticated | Generates a TOTP secret when empty or verifies `{secret, code}` to activate RFC 6238 MFA for the caller. |
| `POST` | `/api/v1/auth/mfa/disable` | Any Authenticated | Disables TOTP MFA on the caller's account and writes a `configuration_audit` record. |

### Telemetry & Capabilities (All Authenticated Roles: `viewer`, `operator`, `administrator`)

| Method | Path | Description |
| :--- | :--- | :--- |
| `GET` | `/api/v1/dashboard` | Returns live `contracts.DashboardSnapshot` from IPC (or `DISCONNECTED` fallback from SQLite). |
| `GET` | `/api/v1/system/status` | Queries service `GetDiagnostics` over IPC combined with `ConfigurationStatus`. |
| `GET` | `/api/v1/platform/capabilities` | Returns dynamic `contracts.PlatformCapabilities` including per-operation capability matrix. |
| `GET` | `/api/v1/monitoring/profiles` | Lists all `MonitoringProfile` objects in SQLite. |
| `GET` | `/api/v1/monitoring/profiles/:id` | Returns a single `MonitoringProfile`. |
| `GET` | `/api/v1/configuration/revisions` | Lists up to 100 `ConfigurationRevision` records. |
| `GET` | `/api/v1/events` | Filtered, paginated `[]contracts.Event` (see *Security Center filters*). Viewers receive command lines redacted. |
| `GET` | `/api/v1/events/:id` | Returns full normalized `contracts.Event` by `event_id` (command line redacted for viewers). |

### Host Filesystem Browsing & Profile Management (`operator`, `administrator`)

| Method | Path | Description |
| :--- | :--- | :--- |
| `GET` | `/api/v1/filesystem/roots` | Invokes service IPC `BrowseRoots` returning selectable OS volumes/mounts (`[]contracts.DirectoryEntry`). |
| `GET` | `/api/v1/filesystem/directories` | Invokes service IPC `BrowseDirectories`. Query params: `path`, `search`, `offset`, `limit`. Rejects traversal (`..`), regular files, and NUL bytes (`400 Bad Request`). |
| `POST` | `/api/v1/monitoring/profiles` | Validates `MonitoringProfile`, probes `ValidatePath` via IPC, saves revision, activates service IPC `ApplyRevision` (auto-rolls back on failure). Returns `201 Created` `{profile, revision}`. |
| `PUT` | `/api/v1/monitoring/profiles/:id` | Updates existing `MonitoringProfile` transactionally and activates over IPC. |
| `DELETE` | `/api/v1/monitoring/profiles/:id` | Removes `MonitoringProfile` transactionally and activates updated scope over IPC. |
| `POST` | `/api/v1/monitoring/profiles/:id/enable` | Enables profile and activates over IPC. |
| `POST` | `/api/v1/monitoring/profiles/:id/disable` | Disables profile and activates over IPC. |
| `POST` | `/api/v1/configuration/validate` | Validates a `MonitoringProfile` payload structurally and via service IPC `ValidatePath`. |
| `POST` | `/api/v1/configuration/apply` | Snapshots current configuration and sends `ApplyRevision` to active service. |

### Administration, Rollback, Settings & Users (`administrator` only)

| Method | Path | Description |
| :--- | :--- | :--- |
| `GET` | `/api/v1/audit` | Lists up to 200 `AuditRecord` entries from `admin_audit_logs`. |
| `POST` | `/api/v1/configuration/rollback/:revision` | Restores active `MonitoringProfile` + `SystemSettings` snapshot from `:revision` and activates over IPC. |
| `PUT` | `/api/v1/alerts/settings` | Updates notification/retention/security `SystemSettings` and activates over IPC (preserves empty secret fields). |
| `PUT` | `/api/v1/settings` | Alias for saving complete `SystemSettings`. |
| `GET` | `/api/v1/users` | Lists user accounts (password hashes are always omitted). |
| `POST` | `/api/v1/users` | Creates new RBAC user `{username, password, role}`. Enforces Argon2id hashing (`>= 8` chars). |
| `PUT` | `/api/v1/users/:id` | Updates `{role, disabled}` for an existing user account and records `UPDATE_USER` audit entry. |

## Security Center (`/api/v1`)

All list endpoints accept the shared filter parameters below, return a plain JSON array, and set
pagination headers `X-Page-Offset`, `X-Page-Limit`, `X-Has-More` and `X-Next-Offset` (one extra row
is read to decide `X-Has-More`). Invalid parameters return `400` with an error message; they never
fall back to "show everything".

| Method | Path | Role | Description |
| :--- | :--- | :--- | :--- |
| `GET` | `/alerts` | viewer+ | Alerts with workflow state (`[]contracts.AlertWorkflowItem`). Alert-native filters (severity, status, rule, host, OS, path, operation, outcome, remote IP) apply to alert columns; event-derived filters (for example `protocols`, `uid`) match alerts that have a linked event satisfying them. |
| `GET` | `/alerts/summary` | viewer+ | Dashboard counters and trend buckets (`contracts.SecurityAlertsSummary`); defaults to the last 24h. |
| `GET` | `/alerts/history` | viewer+ | Workflow transitions from `alert_status_history`. |
| `GET` | `/alerts/:id` | viewer+ | Detail: alert, workflow history, linked events, evidence, deliveries. Notes are withheld from viewers (`notes_redacted: true`). |
| `POST` | `/alerts/:id/acknowledge` \| `investigate` \| `resolve` | operator+ | Workflow transition. Optional `{note}`. `409` when the transition is not allowed from the current status (including a concurrent change by another user). |
| `POST` | `/alerts/:id/reopen` | operator+ | Requires `{reason}`. |
| `POST` | `/alerts/:id/suppress` | operator+ | Requires `{reason}`; `duration_minutes` 1..43200 (default 60). Matching new alerts merge into the suppressed alert instead of creating new ones. |
| `POST` | `/alerts/:id/assign` | operator+ | `{assignee}` must be an existing, enabled user. |
| `POST` | `/alerts/:id/notes` | operator+ | `{body}`; returns `201`. |
| `GET` | `/access-attempts` | viewer+ | `ATTEMPT` events with their correlated result. An attempt without a correlated result is reported as `NO RESULT OBSERVED`, never as success. |
| `GET` | `/remote-sessions` | operator+ | Sessions with evidence-based remote origin. The remote IP is shown only when the collector correlated it to the session; otherwise it is `UNKNOWN`. A session end that was not observed is reported as `not_observed`. |
| `GET` | `/users/activity`, `/applications/activity` | operator+ | Both return the same rows: one per (process identity, actor, host), so unrelated processes that share a username are never combined. |
| `GET` | `/system-changes` | viewer+ | File events on system paths merged with policy changes, agent lifecycle, collector failures and monitoring gaps. `kinds=` narrows by `FILE_EVENT`, `POLICY_CHANGE`, `AGENT_LIFECYCLE`, `COLLECTOR_FAILURE`, `MONITORING_GAP`. |
| `GET`, `POST`, `PUT`, `DELETE` | `/filters`, `/filters/:id` | viewer+ | Saved filters. Private filters are visible only to their owner; sharing requires administrator (`403` otherwise). The 11 predefined filters are read-only. A filter with `is_default` is applied when its page is opened without parameters (`?reset=1` bypasses it). |
| `POST` | `/export` | operator+ | `view` = `events`, `attempts`, `alerts`, `alert_history`, `sessions`, `principals`, `system_changes`; `format` = `csv`, `json`, `pdf`. Applies the active filter, stops at 10,000 rows (`X-Export-Truncated: true`), neutralizes spreadsheet formulas in CSV, and writes an `EXPORT` audit record. |
| `GET` | `/alert-rules`, `/alert-rules/:id` | operator+ | Configurable rules. |
| `POST`, `PUT`, `DELETE` | `/alert-rules`, `/alert-rules/:id` | administrator | Rule changes are validated, audited with before/after, and sent to the service over IPC (`ReloadAlertRules`); the response's `reload` object reports whether the running service applied them. Built-in rules cannot be deleted. |

Every workflow action, filter change, rule change and export writes an audit record. Source events
are never deleted by the alert workflow.

### Security Center filters

Accepted on every list endpoint, stream and export. Multi-value parameters accept repeats or comma
lists. Matching is parameterized SQL; values are never concatenated into SQL.

- **Logic**: `logic=AND` (default) or `OR` across the populated filter groups. Time bounds and the access-attempt scope always apply.
- **User**: `username`, `uid`, `gid`, `windows_sid`, `actor_types`.
- **Process**: `process_name`, `pid`, `ppid`, `executable`, `executable_hash`, `signing_id`, `service_name`, `application_type`.
- **Remote**: `remote_ip` (exact, IPv4/IPv6 CIDR), `ip_version` (`ipv4`\|`ipv6`), `remote_port`, `protocols`, `auth_service`, `session_id`, `origin` (`local`\|`remote`).
- **System**: `host_id`, `agent_id`, `os`, `os_version`, `kernel_version`, `source_backend`, `filesystem_type`, `volume_id`, `mount_point`.
- **Filesystem**: `protected_root`, `directory`, `path_contains`, `path_prefix`, `file_extension`, `object_type`, `min_file_size`, `max_file_size`. `file_hash` is rejected: file content hashes are not collected.
- **Operation / result**: `operations`, `event_phase`, `event_category`, `outcomes`, `severities` (exact set), `min_severity` (at or above; the legacy `severity` parameter means the same).
- **Workflow**: `alert_statuses`, `rule_name`, `correlation_id`, `event_id`, `search`.
- **Drill-down keys**: `process_key`, `actor_key`, `session_key`.
- **Time**: `time_preset` (`5m`, `15m`, `1h`, `6h`, `12h`, `24h`, `7d`, `30d`, `today`, `yesterday`, `custom`), `since`/`until` (RFC3339, or `datetime-local` interpreted in `timezone`), `timezone` (IANA name; also resolves `today`/`yesterday`).
- **Paging**: `limit` (default 100, max 500), `offset`, `after_id`.
- **Saved filters**: `saved_filter=<id>` loads a saved filter visible to the caller; explicit parameters override it.

Legacy aliases still accepted: `user`, `process`, `dir`, `path`, `operation`, `phase`, `outcome`, `severity`, `window`, `q`.

## Server-Sent Events (`/api/v1/stream/*`)

- `GET /api/v1/stream/events` (viewer+): `event: fs_event`, `data:` an event row (`seq_id`, `event`). Accepts the Security Center filters; viewers receive command lines redacted.
- `GET /api/v1/stream/alerts` (viewer+): `event: alert` for new alerts and for workflow status changes of matching alerts.
- `GET /api/v1/stream/status` (viewer+): an immediate `event: status` snapshot, then a live `contracts.DashboardSnapshot` every 2s.

The event and alert streams are served from the database, which is authoritative:

- **Resume**: every message carries `id:` (the event sequence, or the alert-history sequence). On reconnect the browser's `Last-Event-ID` (or `after_id`) replays persisted, filter-matching messages after that id, up to 1,000; if more were missed a `replay_truncated` event is sent. `ready` marks the end of replay.
- **Live delivery**: one shared watcher polls for new rows every 500ms while subscribers exist; each client then reads its own filtered batch.
- **Back-pressure**: each write has a 10s deadline; a client that cannot accept data in time is disconnected instead of being buffered without bound. Limits are 64 streams in total and 8 per user (`429` beyond that). A heartbeat comment is sent every 15s, and `retry: 3000` sets the reconnect delay.
