# Security Architecture & Controls

## Version 1 Security Guarantees

1. **Monitor-Only Mode**: `contracts.AgentConfig.Validate()` enforces `agent.monitor_only: true`. Native callbacks never block OS discretionary/mandatory access control (`eBPF LSM` always returns `0`, `fanotify` responds `FAN_ALLOW` prior to path resolution, Endpoint Security responds `ES_AUTH_RESULT_ALLOW` / `UINT32_MAX` flags with `cache=false` before IPC dispatch).
2. **No Default File-Content Recording**: `monitoring.record_content_by_default` is forced to `false`.
3. **Path Traversal & Symlink Containment**: `core.NormalizePath` and `contracts.Validate()` reject `..` traversal segments; `RootMatcher` respects `RESOLVE_WITHIN_ROOT`, `FOLLOW`, and `NO_FOLLOW`.
4. **Tamper-Evident Audit Chain**: When `storage.enable_tamper_digest: true`, every persisted SQLite WAL row links via SHA-256 (`prev_digest -> event_digest`), verifiable via `Store.VerifyTamperChain()`.
5. **Transport & Secret Hardening**:
   - Secrets (`FSWATCH_SMTP_PASSWORD`, `FSWATCH_WEBHOOK_TOKEN`, `FSWATCH_WEBHOOK_HMAC_SECRET`) are injected via `${ENV_VAR}` references.
   - Outbound webhooks enforce HTTPS (outside loopback tests) and sign payloads via `X-FSWatch-Signature: sha256=...` HMAC.
   - Syslog requires TLS 1.2+ with configurable CA and client mTLS certificates.
   - Local SIEM logs use `0600` file permissions; config directories use `0750`/`0600` (Linux/macOS) or `SYSTEM`/`Administrators`-only ACLs (`icacls` on Windows).

## Native Driver & IPC Hardening

- **Linux**: Systemd unit ([fswatch-agent.service](file:///home/vinodb/intelliwallet/modules/platform-linux/deploy/linux/fswatch-agent.service)) runs with `NoNewPrivileges=yes`, `ProtectSystem=strict`, `PrivateTmp=yes`, and bounded capabilities (`CAP_BPF`, `CAP_PERFMON`, `CAP_SYS_ADMIN`, `CAP_DAC_READ_SEARCH`, `CAP_AUDIT_READ`).
- **Windows**:
  - Minifilter communication port `\FSWatchFilterPort` restricts connections via `FltBuildDefaultSecurityDescriptor(..., FLT_PORT_ALL_ACCESS)` (Admin/SYSTEM only) and privilege check in `FswPortConnect`.
  - Minifilter allocates from `POOL_FLAG_NON_PAGED` (`ExInitializeDriverRuntime(DrvRtPoolNxOptIn)`), compiled with `/INTEGRITYCHECK`, `/guard:cf`, and Spectre mitigation for **HVCI**, **Driver Signature Enforcement**, and **Secure Boot** compatibility once Microsoft-attested/EV-signed.
- **macOS**:
  - Endpoint Security System Extension binds its IPC socket with mode `0600` under `/var/run/fswatch-agent/` and requires Apple `com.apple.developer.endpoint-security.client` entitlement, Developer ID signing, Hardened Runtime, notarization, and TCC Full Disk Access.

## Honest Coverage & Event-Loss Accounting

- Unbounded blocking on SQLite, SMTP, or HTTP inside native callbacks is architecturally prevented via fixed ring buffers and non-blocking bounded Go channels.
- Any queue drop, kernel ring overflow, or driver/extension disconnect creates an explicit `monitoring_gaps` entry, emits an administrative alert, flips `HealthStatus` away from `HEALTHY`, and runs platform reconciliation upon recovery.
