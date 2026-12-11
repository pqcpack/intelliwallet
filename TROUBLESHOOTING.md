# Troubleshooting

## Collector Health States (`HealthStatus`)

- **`HEALTHY`**: Collector connected, zero unreported drops, no active monitoring gap.
- **`DEGRADED`**: Partial collector failure (e.g., eBPF object missing or `fanotify` disabled while Audit is active, or zero privileged backends running).
- **`GAP_DETECTED`**: Ring buffer overflow, userspace queue drop, or native lost event counter increased; remains active until stabilization & reconciliation finish.
- **`DISCONNECTED`**: Native driver port (`\FSWatchFilterPort`) or macOS Endpoint Security socket (`/var/run/fswatch-agent/es.sock`) disconnected.

## Common Issues & Resolutions

1. **Linux: `eBPF object missing` or `CAP_BPF/CAP_SYS_ADMIN` error**
   - Compile `modules/platform-linux/ebpf/fswatch.bpf.o` with `make -C modules/platform-linux/ebpf`.
   - Ensure kernel boot args include `lsm=...,bpf` for BPF LSM hooks (`/sys/kernel/security/lsm` contains `bpf`).
   - Verify service capabilities (`CAP_BPF`, `CAP_PERFMON`, `CAP_SYS_ADMIN`, `CAP_AUDIT_READ`).

2. **Windows: `FilterConnectCommunicationPort` returns `0x80070005` (Access Denied) or `0x80070002`**
   - Verify the Minifilter is loaded: `fltmc filters` must list `fswatch_minifilter`.
   - Service must run as `LocalSystem` or Administrator (`FltBuildDefaultSecurityDescriptor` restricts port access).
   - If driver fails to load under Secure Boot / HVCI, verify Microsoft Attestation Signature (`signtool verify /kp /v`).

3. **Windows: SMB file activity shows `SYSTEM` instead of remote user**
   - Enable Windows Security Audit policies (`Audit File Share` Event 5140/5145 and `Audit Logon` Event 4624) so `SecurityEventLogWatcher` correlates `LogonID` + remote IP with the Minifilter's impersonation token.

4. **macOS: `es_new_client` fails (`ES_NEW_CLIENT_RESULT_ERR_NOT_ENTITLED` / `NOT_PERMITTED`)**
   - Confirm `com.apple.developer.endpoint-security.client` is embedded in the signed `.systemextension` provisioning profile.
   - Grant **Full Disk Access** to both the System Extension and `fswatch-agent`, and approve the extension in System Settings / `systemextensionsctl list`.

5. **macOS: `Outcome=UNKNOWN` on denied open/read attempts**
   - Expected when VFS/POSIX/MAC denies access *after* Endpoint Security responds `ALLOW` in monitor-only mode; Apple ES does not emit a `NOTIFY` event on VFS failure, so the attempt is preserved with `Outcome=UNKNOWN`.
