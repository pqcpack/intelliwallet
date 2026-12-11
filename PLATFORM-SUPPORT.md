# Platform Support & Verification Matrix

## Target Platform Matrix

| OS | Supported Versions | Native Components | Go Collector Verification Status (This Environment) | Native Target Compilation / Execution Status |
| :--- | :--- | :--- | :--- | :--- |
| **Linux** (`amd64`/`arm64`) | Kernel 5.8+ with BTF & BPF LSM (Ubuntu 22.04/24.04, RHEL 9+) | eBPF CO-RE + LSM (`fswatch.bpf.c`), `fanotify`, Linux Audit (`auditd`) | Verified (`go test -race`: eBPF decoder, Audit parser, fanotify decoder, `/proc`+SSH parsing, `GOOS=linux` build) | **Pending target host**: `clang`/`llc` absent and sandbox `CapEff=0` (unprivileged) prevents compiling `fswatch.bpf.o` and attaching eBPF/`fanotify`/`auditd` |
| **Windows** (`amd64`) | Windows Server 2016, 2019, 2022, 2025; Windows 10/11 | WDK File System Minifilter (`fswatch_minifilter.c` + `.inf`), Filter Manager port, Windows Service (`svc`), Security Event Log (`4624/5140/5145/4663/4670`), USN Journal | Verified (`go test -race`: 1368-byte wire round-trip, `NTSTATUS`, SMB impersonation vs `SYSTEM`, Event XML, USN V2, `GOOS=windows` build) | **Pending Windows WDK host**: requires WDK/MSVC build, Microsoft Attestation/EV signing for Secure Boot/DSE/HVCI, and live Windows Server RDP/SMB tests |
| **macOS** (`arm64`/`amd64`) | macOS 12 Monterey, 13 Ventura, 14 Sonoma, 15 Sequoia | Endpoint Security System Extension (`FSWatchExtension.swift` + `ESBridge.c`), FSEvents reconciliation | Verified (`go test -race`: 2032-byte wire round-trip, all 11 `AUTH_*` events, `AUTH`/`NOTIFY` correlation, `UNKNOWN` fallback, SSH session attribution, `GOOS=darwin` build) | **Pending macOS Xcode host**: requires Xcode SDK, Apple Developer ID + `com.apple.developer.endpoint-security.client` entitlement, notarization, TCC FDA, and live `systemextensionsctl` tests |

## Known Limitations

- **File Copy Attribution (`FILE_COPY`)**: On macOS, `ES_EVENT_TYPE_AUTH_COPYFILE` / `AUTH_CLONE` directly observe copy/clone calls (`ObservedDirectly=true`). On Linux/Windows user-space copies performed via read+write syscalls without kernel `copy_file_range` / SMB offload are recorded as `FILE_READ` + `FILE_WRITE` rather than falsely claiming direct `FILE_COPY` observation.
- **Remote IP Attribution**: `RemoteIP` is populated strictly when corroborated by SSH (`USER_LOGIN`, `SSH_CONNECTION`, `ES_EVENT_TYPE_NOTIFY_OPENSSH_LOGIN`), RDP (`4624` LogonType 10), or SMB (`5140`/`5145`/`4624` LogonType 3 + impersonation LogonID). Otherwise `Session.Correlated=false` and `RemoteIP=""`.
