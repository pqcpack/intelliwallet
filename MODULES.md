# Modules

Workspace root: [go.work](file:///home/vinodb/intelliwallet/go.work)

| Module | Import Path | Purpose | Key Files |
| :--- | :--- | :--- | :--- |
| Root App | `github.com/fswatch-agent/fswatch-agent` | Single entrypoint + OS factories + workspace tests | [main.go](file:///home/vinodb/intelliwallet/main.go), [workspace_test.go](file:///home/vinodb/intelliwallet/workspace_test.go) |
| Contracts | `github.com/fswatch-agent/contracts` | Authoritative `Event`, `Actor`, `ProcessIdentity`, `SessionContext`, `EventSource`, capability interfaces, `AgentConfig` | [types.go](file:///home/vinodb/intelliwallet/modules/contracts/types.go), [interfaces.go](file:///home/vinodb/intelliwallet/modules/contracts/interfaces.go), [config.go](file:///home/vinodb/intelliwallet/modules/contracts/config.go) |
| Core Engine | `github.com/fswatch-agent/core` | YAML config, path matching, correlation, dedup, SQLite WAL migrations, alerting, health/gap tracking, metrics/pprof | [engine.go](file:///home/vinodb/intelliwallet/modules/core/engine.go), [storage.go](file:///home/vinodb/intelliwallet/modules/core/storage.go), [alerts.go](file:///home/vinodb/intelliwallet/modules/core/alerts.go), [health.go](file:///home/vinodb/intelliwallet/modules/core/health.go) |
| Linux Collector | `github.com/fswatch-agent/platform-linux` | eBPF CO-RE/LSM + tracepoints, `fanotify` FID/perm, Audit log parser & reconciler, `/proc` + `utmp` + SSH attribution | [collector_linux.go](file:///home/vinodb/intelliwallet/modules/platform-linux/collector_linux.go), [ebpf/fswatch.bpf.c](file:///home/vinodb/intelliwallet/modules/platform-linux/ebpf/fswatch.bpf.c), [audit_parser.go](file:///home/vinodb/intelliwallet/modules/platform-linux/audit_parser.go) |
| Windows Collector | `github.com/fswatch-agent/platform-windows` | Go Windows Service (`svc`), Filter Manager port client, native Minifilter C driver + INF, Security Event Log XML, USN Journal reconciler | [collector_windows.go](file:///home/vinodb/intelliwallet/modules/platform-windows/collector_windows.go), [driver/fswatch_minifilter.c](file:///home/vinodb/intelliwallet/modules/platform-windows/driver/fswatch_minifilter.c), [win_attribution.go](file:///home/vinodb/intelliwallet/modules/platform-windows/win_attribution.go) |
| macOS Collector | `github.com/fswatch-agent/platform-darwin` | Endpoint Security System Extension (Swift/C), `AUTH_*`/`NOTIFY_*` correlator, `audit_token_t` + code-signing, SSH/session tracker, FSEvents/stat reconciliation | [collector_darwin.go](file:///home/vinodb/intelliwallet/modules/platform-darwin/collector_darwin.go), [sysext/ESBridge.c](file:///home/vinodb/intelliwallet/modules/platform-darwin/sysext/ESBridge.c), [protocol.go](file:///home/vinodb/intelliwallet/modules/platform-darwin/protocol.go) |

## Optional Capability Interfaces (`contracts/interfaces.go`)

- `contracts.Reconciler`: implemented by `platform-linux` (Audit log), `platform-windows` (NTFS USN Journal), and `platform-darwin` (FSEvents/walk reconciliation).
- `contracts.GapReporter`: exposes native gap history.
- `contracts.ServiceHost`: implemented by `platform-windows` (`RunService`) so `core.Run` dispatches Windows SCM lifecycle cleanly with zero Windows imports in `main.go` or `core`.
