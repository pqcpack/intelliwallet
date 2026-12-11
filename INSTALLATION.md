# Installation & First-Run Setup Guide

## Prerequisites

- **Go**: `1.26+` (for building from source).
- **Linux**: Kernel 5.8+ with BTF (`/sys/kernel/btf/vmlinux`), `CONFIG_BPF_LSM=y`, `lsm=...,bpf` kernel parameter, `clang`, `llvm`, `bpftool`, `auditd`.
- **Windows**: Windows Server 2016/2019/2022/2025 (x64), WDK 10/11 for driver compilation, EV/Microsoft Hardware Dev Center attestation signature for Secure Boot / DSE / HVCI.
- **macOS**: macOS 12–15+, Xcode Command Line Tools, Apple Developer ID certificate, `com.apple.developer.endpoint-security.client` entitlement, notarization, and Full Disk Access approval.

Notice that **no `config.yml` file is required** to install, bootstrap, or start `fswatch-agent`. Runtime policies and alert destinations are persisted authoritatively in SQLite WAL (`activity.db`).

## Linux Deployment (AMD64 / ARM64)

```bash
make -C modules/platform-linux/ebpf
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o fswatch-agent .
# Or ARM64:
CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath -ldflags="-s -w" -o fswatch-agent-arm64 .
sudo ./modules/platform-linux/deploy/linux/install-linux.sh ./fswatch-agent ./modules/platform-linux/ebpf/fswatch.bpf.o
```

This installs both `fswatch-agent.service` (privileged `service` mode) and `fswatch-agent-ui.service` (web control plane bound to `127.0.0.1:8787`).

## Windows Deployment

1. Build driver & service binary on Windows WDK host:
   - `.\modules\platform-windows\deploy\windows\build-driver.ps1`
   - `go build -trimpath -ldflags="-s -w" -o fswatch-agent.exe .`
2. Sign & verify `.sys` + `.cat`:
   - `.\modules\platform-windows\deploy\windows\sign-and-verify.ps1 -DriverSysPath ... -InfPath ... -CreateCatalog`
3. Install Minifilter & Windows Services (`FSWatchAgent` + `FSWatchAgentUI` backed by SQLite WAL):
   - `.\modules\platform-windows\deploy\windows\install-driver.ps1`
   - `.\modules\platform-windows\deploy\windows\install-service.ps1`

## macOS Deployment

1. Build Go agent & System Extension on macOS:
   - `go build -trimpath -ldflags="-s -w" -o fswatch-agent .`
   - `./modules/platform-darwin/sysext/build_sysext.sh ./dist/FSWatchExtension.systemextension`
2. Sign with Developer ID + [FSWatchExtension.entitlements](file:///home/vinodb/intelliwallet/modules/platform-darwin/sysext/FSWatchExtension.entitlements), notarize via `xcrun notarytool`, and approve System Extension + Full Disk Access.
3. Install LaunchDaemons (`com.fswatch-agent.daemon` + `com.fswatch-agent.ui`):
   - `sudo ./modules/platform-darwin/deploy/darwin/install-darwin.sh ./fswatch-agent`

## First-Run Bootstrap

`fswatch-agent` ships with zero default usernames or passwords:

1. Start `fswatch-agent service` and `fswatch-agent ui`, then browse to `http://127.0.0.1:8787/setup` (**Welcome to fswatch-agent**) and supply the one-time `<state_dir>/setup.token`, **OR** run:
   ```bash
   fswatch-agent admin bootstrap --db /var/lib/fswatch-agent/activity.db --username secadmin
   ```
2. Complete Steps 3–7 in the web wizard to select protected folders via the host Directory Browser, configure per-operation monitoring checkboxes and attempt/outcome alerting rules, apply policies live over local IPC, and verify active dashboard health.
