# Remote Administration & Network Hardening

## Default Local-Only Posture

Out of the box (`contracts.DefaultSystemSettings()`):

- `remote_admin_enabled = false`
- `remote_admin_bind_addr = "127.0.0.1:8787"`
- `remote_admin_require_tls = true`
- `remote_admin_mtls = false`

In `controlplane.Server.ListenAndServe`:

- If the parsed bind host is **not loopback** (`127.0.0.1`, `::1`, or `localhost`), the UI refuses to start unless `remote_admin_enabled == true`.
- When `remote_admin_require_tls == true` (the default), non-loopback binding **also refuses to start** unless valid `--tls-cert` and `--tls-key` PEM files are supplied (`tls.VersionTLS12` minimum).
- When `remote_admin_mtls == true` or `--tls-client-ca` is specified, the server enforces `tls.RequireAndVerifyClientCert` against the configured CA bundle.

## Recommended Deployment Topologies

### Option 1: SSH Port Forward or Private WireGuard/VPN (Strongly Recommended)

Keep `fswatch-agent ui` bound exclusively to `127.0.0.1:8787` and tunnel administrative sessions over SSH or a private management VPN:

```bash
ssh -N -L 8787:127.0.0.1:8787 admin@monitored-host.internal
```

### Option 2: Direct HTTPS + Mutual TLS on a Management Interface

Enable remote administration in **System Settings** (`remote_admin_enabled=true`, `remote_admin_mtls=true`) and start `ui` with TLS and client-certificate flags:

```bash
fswatch-agent ui \
  --state-dir /var/lib/fswatch-agent \
  --bind 10.10.20.5:8787 \
  --tls-cert /etc/fswatch-agent/ui-server.crt \
  --tls-key /etc/fswatch-agent/ui-server.key \
  --tls-client-ca /etc/fswatch-agent/admin-clients-ca.pem
```

## Network & Browser Security Guarantees

- **Service IPC Isolation**: `fswatch.sock` / `\\.\pipe\fswatch-agent-control` are strictly host-local and never exposed over TCP/HTTP even when remote UI access is enabled.
- **Strict CORS / Origin Enforcement**: Cross-origin requests whose `Origin` host differs from the request `Host` are rejected (`403 Forbidden`) by `securityHeadersMiddleware` and `csrfAndOriginMiddleware`.
- **RBAC + Session Hardening**: Strong `administrator` password bootstrap, Argon2id storage, brute-force account lockouts, short configurable `session_ttl_minutes`, `SameSite=Strict` + `Secure` cookies when TLS is enabled, CSRF tokens on all state-changing calls, and complete `admin_audit_logs` tracking with client source IP.
