# Local IPC Security Architecture

The web control plane (`fswatch-agent ui`) and CLI status/diagnostic commands communicate with the privileged filesystem monitoring daemon (`fswatch-agent service`) strictly over OS-native local inter-process communication. The privileged IPC endpoint is never bound to TCP/UDP or exposed on a network interface.

## Transport & Access Control Lists

| OS | Default Endpoint (`DefaultIPCAddress`) | Native OS Security Enforcement |
| :--- | :--- | :--- |
| **Linux** | Unix domain socket `<state_dir>/fswatch.sock` | `os.Chmod(addr, 0o600)` inside `0750` state directory; removes stale socket cleanly on start/close. |
| **macOS** | Unix domain socket `<state_dir>/fswatch.sock` | `0600` owner-only socket file permissions inside `0750` state directory. |
| **Windows** | Named Pipe `\\.\pipe\fswatch-agent-control` | Explicit Win32 SDDL `D:P(A;;GA;;;SY)(A;;GA;;;BA)` restricting full pipe access exclusively to `LocalSystem` (`SY`) and Builtin Administrators (`BA`). |

## Mutual Authentication & Wire Protocol

1. **256-Bit Authentication Token (`EnsureIPCToken`)**:
   - On startup, a 32-byte CSPRNG secret is written hex-encoded to `<state_dir>/ipc.token` with `0600` file permissions.
   - Every `contracts.ControlRequest` carries `AuthToken`.
   - `handleAuthenticatedRequest` validates the presented token using `subtle.ConstantTimeCompare` before dispatching any action. Invalid tokens fail immediately with `OK: false, Error: "IPC authentication failed"`, and the token is scrubbed from the struct before reaching the handler.
2. **Bounded Length-Prefixed Framing**:
   - Each frame uses a 4-byte little-endian payload length followed by JSON (`maxIPCFrameBytes = 8 MiB`). Oversized or malformed payloads are rejected before memory allocation growth can occur.
3. **Socket Deadlines**:
   - Unix IPC connections enforce a 15-second read/write deadline (`SetDeadline`) to prevent slow or stalled local clients from holding service goroutines.

## Independent Service-Side Validation

Because `fswatch-agent ui` runs with lower privilege than `fswatch-agent service`, the service **never trusts IPC callers implicitly**:

- For `ApplyRevision`: `Engine.NewIPCHandler` unmarshals `ConfigSnapshot`, runs `configuration.ValidateProfile` independently on every `MonitoringProfile`, invokes the active platform `DirectoryBrowser.ValidatePath` on every enabled directory root (rejecting non-directories, `..` traversal, NUL bytes, and inaccessible or spoofed paths), and reloads `collector.ReloadRoots` before committing engine state.
- For `BrowseRoots` / `BrowseDirectories` / `ValidatePath`: only directory metadata (`contracts.DirectoryEntry`) is returned. Regular files, file contents, and arbitrary command execution endpoints do not exist on the IPC protocol.
