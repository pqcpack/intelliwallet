# macOS Endpoint Security Deployment, Signing & Coverage Report

## 1. Entitlements & Permissions Required
- **System Extension**: `com.apple.developer.endpoint-security.client` (`true`), `com.apple.security.app-sandbox` (`false`) — requires Apple approval and a Developer ID provisioning profile containing this entitlement.
- **Host Application**: `com.apple.developer.system-extension.install` (`true`) to activate via `OSSystemExtensionManager`.
- **TCC**: Full Disk Access (FDA) must be granted (via MDM PPPC payload or System Settings -> Privacy & Security -> Full Disk Access) for both the System Extension and `fswatch-agent`.
- **System Extension Approval**: Approve via System Settings or MDM `com.apple.system-extension-policy`. Verify active extension with `systemextensionsctl list`.

## 2. Signing, Notarization & Supported Versions
- Supported OS: macOS 12 Monterey, macOS 13 Ventura, macOS 14 Sonoma, macOS 15 Sequoia (`LSMinimumSystemVersion: 12.0`).
- Sign host app & embedded `.systemextension` using `codesign --force --options runtime --timestamp --entitlements ... --sign "Developer ID Application: ..."` and notarize via `xcrun notarytool submit --wait` + `xcrun stapler staple`.

## 3. Separate Test Report: Visible Attempts Where Final OS Denial Cannot Be Established
Because Apple's Endpoint Security framework invokes `AUTH_*` callbacks *before* macOS VFS/POSIX/MAC permission checks run—and version 1 is strictly monitor-only (`ES_AUTH_RESULT_ALLOW` / full `es_respond_flags_result` without blocking)—the kernel evaluates POSIX modes, ACLs, SIP, and sandbox rules *after* `fswatch-agent` replies `ALLOW`:
- **Behavior when allowed**: macOS subsequently emits a matching `ES_EVENT_TYPE_NOTIFY_*` event -> `fswatch-agent` correlates via `(PID, PIDVersion, Operation, Path)` and records `Outcome=ALLOWED` or `Outcome=COMPLETED`.
- **Behavior when denied by OS**: macOS VFS fails the syscall (`EACCES`/`EPERM`), and **Apple Endpoint Security does NOT emit a `NOTIFY_*` event** for a failed/denied open/readdir/unlink/rename/setacl/exec!
- **Observed guarantee in `fswatch-agent`**:
  - The initial `ATTEMPT` (`EventPhase=ATTEMPT`, `Outcome=PENDING`) is emitted and persisted immediately.
  - When `AttemptCorrelationWindow` expires with no matching `NOTIFY_*` event, `core.CorrelationEngine.DrainExpired` records a `PhaseResult` entry with `Outcome=UNKNOWN` and note `"correlation window expired without native post-operation result"`, preserving the original access attempt rather than discarding it or misreporting success.
  - Supplementary FSEvents / BSM OpenBSM audit logs can assist reconciliation where enabled on supported versions, while honest `Outcome=UNKNOWN` avoids fabricating unproven denials.
