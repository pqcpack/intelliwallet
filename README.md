# fswatch-agent

**Cross-Platform File Integrity, Activity, and Access-Attempt Monitoring Agent**

`fswatch-agent` is a modular, monitor-only security agent written in Go with native OS telemetry backends for Linux, Windows, and macOS. It observes protected filesystem trees, captures both attempted access (before completion) and final execution outcomes (including `EACCES`/`EPERM`, `STATUS_ACCESS_DENIED`, `STATUS_SHARING_VIOLATION`, or explicit `UNKNOWN`), attributes activity to users, processes, and verified remote sessions, persists tamper-evident audit trails to SQLite WAL, and delivers grouped alerts with retries.

## Key Properties

- **Go Workspace Architecture**: 6 independent modules (`fswatch-agent`, `contracts`, `core`, `platform-linux`, `platform-windows`, `platform-darwin`) wired via a single `go.work` with zero `replace` directives.
- **Strict OS Isolation**: One shared [main.go](file:///home/vinodb/intelliwallet/main.go) and compile-time factory files (`factory_linux.go`, `factory_windows.go`, `factory_darwin.go`, `factory_unsupported.go`). Common code never imports OS modules.
- **Monitor-Only v1 Guarantee**: Configuration validation rejects `monitor_only: false` and `record_content_by_default: true`. Native LSM, `fanotify`, Minifilter, and Endpoint Security callbacks preserve OS security decisions and never block on database, SMTP, or HTTP calls.
- **First-Class Access-Attempt & Gap Accounting**: Unsuccessful and denied operations are never silently discarded; queue drops and collector disconnects open explicit `monitoring_gaps` rows, trigger alerts, and run supplementary reconciliation on recovery.

## Quick Verification (Go Workspace)

```bash
go test -race -count=1 ./...
go vet ./...
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build .
CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -o fswatch-agent.exe .
CGO_ENABLED=0 GOOS=darwin GOARCH=arm64 go build -o fswatch-agent-darwin .
```

> **Verification Scope Note**: Pure-Go unit, `-race` integration, SQLite WAL, alerting, wire-protocol, and cross-compilation checks were executed on Linux x86_64 (`go1.27.2`). Compiling native kernel/system artifacts (`fswatch.bpf.o` via `clang`, `fswatch_minifilter.sys` via WDK, `FSWatchExtension.systemextension` via Xcode) and executing native privileged OS collector tests must be run on their respective target Linux/Windows/macOS hosts.

## Documentation Map

- [ARCHITECTURE.md](file:///home/vinodb/intelliwallet/ARCHITECTURE.md)
- [MODULES.md](file:///home/vinodb/intelliwallet/MODULES.md)
- [CONFIGURATION.md](file:///home/vinodb/intelliwallet/CONFIGURATION.md)
- [ACCESS-ATTEMPT-MONITORING.md](file:///home/vinodb/intelliwallet/ACCESS-ATTEMPT-MONITORING.md)
- [PLATFORM-SUPPORT.md](file:///home/vinodb/intelliwallet/PLATFORM-SUPPORT.md)
- [SECURITY.md](file:///home/vinodb/intelliwallet/SECURITY.md)
- [PERFORMANCE.md](file:///home/vinodb/intelliwallet/PERFORMANCE.md)
- [INSTALLATION.md](file:///home/vinodb/intelliwallet/INSTALLATION.md)
- [UPGRADE.md](file:///home/vinodb/intelliwallet/UPGRADE.md)
- [TROUBLESHOOTING.md](file:///home/vinodb/intelliwallet/TROUBLESHOOTING.md)
