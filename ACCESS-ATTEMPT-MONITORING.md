# Access-Attempt Monitoring Design

`fswatch-agent` treats every access attempt—whether allowed, denied, failed, or unresolved—as a first-class security event.

## Event Phases & Outcomes

- **`EventPhase`**: `ATTEMPT` (pre-operation / authorization observation), `RESULT` (post-operation completion or correlation expiry), `RECONCILIATION` (recovery scan).
- **`Outcome`**: `PENDING`, `ALLOWED`, `DENIED`, `FAILED`, `COMPLETED`, `UNKNOWN`.
- **No Lossy Translation**: Native status metadata (`NativeStatusInfo`) preserves Linux `errno` (`EACCES=-13`, `EPERM=-1`), Windows `NTSTATUS` (`STATUS_ACCESS_DENIED=0xC0000022`, `STATUS_SHARING_VIOLATION=0xC0000043`), and macOS `es_auth_result`.

## Platform Mechanisms & Honest Limitations

| Platform | Pre-Operation Attempt Source | Post-Operation Result Source | When Final Denial Is Unobservable |
| :--- | :--- | :--- | :--- |
| **Linux** | eBPF LSM (`lsm/file_open`, `inode_permission`, `path_*`, `bprm_check_security`), `sys_enter_*`, `fanotify` (`FAN_OPEN_PERM`, `FAN_ACCESS_PERM` returning `FAN_ALLOW`) | eBPF syscall exit tracepoints (`ret_errno`), Linux Audit (`auditd` `SYSCALL` `success=no exit=-13`) | If eBPF/Audit is disabled or unprivileged, pre-op/denial telemetry is unavailable and reported as `HealthDegraded` with active gap |
| **Windows** | Minifilter `PreOperation` (`IRP_MJ_CREATE`, `READ`, `WRITE`, `SET_INFORMATION`, `QUERY_INFORMATION`, `QUERY_SECURITY`, `SET_SECURITY`, `DIRECTORY_CONTROL`) | Minifilter `PostOperation` (`Data->IoStatus.Status` `NTSTATUS` + resulting file size/attributes/FileID) | If driver port disconnects, `MonitoringGap` opens and NTFS USN Journal reconciles changes upon recovery (USN does not record denied reads) |
| **macOS** | Endpoint Security `ES_EVENT_TYPE_AUTH_*` (`OPEN`, `CREATE`, `READDIR`, `READLINK`, `RENAME`, `UNLINK`, `SETACL`, `TRUNCATE`, `CLONE`, `COPYFILE`, `EXEC`), responding monitor-only (`ALLOW` / full flags, `cache=false`) before `deadline` | Endpoint Security `ES_EVENT_TYPE_NOTIFY_*` paired via `(PID, PIDVersion, Operation, Path)` | **Critical macOS limitation**: When VFS/MAC/POSIX denies an operation *after* ES returned `ALLOW`, macOS does **not** emit a `NOTIFY_*` event. `fswatch-agent` preserves the original `ATTEMPT` and emits `Outcome=UNKNOWN` after `attempt_correlation_window` expires (see [DEPLOYMENT-AND-TESTING.md](file:///home/vinodb/intelliwallet/modules/platform-darwin/deploy/darwin/DEPLOYMENT-AND-TESTING.md)) |

## Validation Summary (`TestAccessAttemptValidationMatrix`)

Tested in [validation_test.go](file:///home/vinodb/intelliwallet/modules/core/validation_test.go) across 11 access-attempt scenarios (successful open, denied open, denied read, denied write, denied directory listing, denied execution, ACL change, denied owner change, denied delete, rename, and macOS VFS unknown-outcome preservation) verifying all 10 audit questions against SQLite WAL rows and generated alerts.
