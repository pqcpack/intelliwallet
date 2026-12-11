# Authentication & Role-Based Access Control (RBAC)

## Zero Default Credentials & First-Run Setup Wizard

`fswatch-agent` ships with **no built-in or default username or password**. Complete the 7-step First-Run Setup Wizard (`/setup` — *"Welcome to fswatch-agent"*) using the host's one-time `0600` setup token (`<state_dir>/setup.token`), or run the local administrative bootstrap command:

```bash
fswatch-agent admin bootstrap --db ./data/activity.db --username secadmin
```

Alternatively, supply `FSWATCH_BOOTSTRAP_PASSWORD` non-interactively (minimum 12 characters). Both `BootstrapAdmin` and `BootstrapAdminWithSetupToken` refuse execution once any `administrator` exists in `control_users`.

## Password Hashing, Optional TOTP MFA & Brute-Force Protection

- **Password Hashing**: Argon2id (`golang.org/x/crypto/argon2`) with PHC encoded output (`$argon2id$v=19$m=65536,t=2,p=4$<16-byte CSPRNG salt>$<32-byte key>`). Verification runs in constant time via `subtle.ConstantTimeCompare`.
- **Optional TOTP MFA (RFC 6238)**: Any authenticated principal may enroll a base32 160-bit CSPRNG secret (`POST /api/v1/auth/mfa/enroll`) and verify a 6-digit code. Once enabled, `control_users.mfa_enabled=1` enforces a valid 6-digit `totp_code` on `/login` and `/api/v1/auth/login`.
- **Account Lockout**: Configurable via `SystemSettings` (`max_failed_logins`, default `5`; `lockout_minutes`, default `15`). Exceeding failed attempts sets `locked_until` on `control_users` and logs `LOCKED_AFTER_FAILURES` / `LOCKED_OUT` in `configuration_audit`.
- **Disabled Accounts**: Setting `disabled=1` immediately blocks new logins (`DENIED_DISABLED`) and rejects active session lookups in `ValidateSession`.

## Session Management & Browser Hardening

- **Tokens**: Every login generates a 256-bit CSPRNG session token stored only as its SHA-256 hex digest (`control_sessions.token_hash`), plus a per-session 192-bit `csrf_token`.
- **Cookies**: `fswatch_session` uses `HttpOnly=true`, `SameSite=Strict`, and `Secure=true` whenever TLS is active.
- **Expiration**: Enforced strictly on every request (`expires_at <= now` deletes the DB row and rejects with `401 Unauthorized` / redirect to `/login`).
- **Headers**: Every response carries restrictive `Content-Security-Policy` (`default-src 'self'; script-src 'self'; object-src 'none'; frame-ancestors 'none'`), `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, and `Cache-Control: no-store`.
- **XSS Protection**: Go `html/template` contextually escapes all user-controlled and OS-supplied fields (filenames, usernames, profile names, audit summaries).

## RBAC Role Matrix

| Capability / Route Group | `viewer` | `operator` | `administrator` |
| :--- | :---: | :---: | :---: |
| View Dashboard (`/`, `/api/v1/dashboard`, `/api/v1/system/status`) | Yes | Yes | Yes |
| View Platform Capabilities (`/api/v1/platform/capabilities`) | Yes | Yes | Yes |
| View Protected Folders & Revisions (`GET /folders`, `GET /monitoring/profiles*`, `GET /configuration/revisions`) | Yes | Yes | Yes |
| View Security Alerts, Live Activity, Access Attempts, System Changes, Alert History and live streams (`/alerts*`, `/activity`, `/attempts`, `/system-changes`, `/alert-history`, `GET /api/v1/events*`, `/alerts*`, `/access-attempts`, `/system-changes`, `/stream/*`) | Yes (command lines redacted, alert notes withheld) | Yes | Yes |
| Own private saved filters (`/api/v1/filters*`) | Yes | Yes | Yes |
| Share saved filters with all users | No | No | Yes |
| Alert workflow: acknowledge, investigate, assign, note, resolve, reopen, suppress (`POST /api/v1/alerts/:id/*`) | No | Yes | Yes |
| Remote Access Sessions and User & Application Activity (`/sessions`, `/principals`, `GET /api/v1/remote-sessions`, `/users/activity`, `/applications/activity`) | No | Yes | Yes |
| Export CSV/JSON/PDF (`POST /api/v1/export`) | No | Yes | Yes |
| View alert rules (`/alert-rules`, `GET /api/v1/alert-rules*`) | No | Yes | Yes |
| Create, edit or delete alert rules (`POST`/`PUT`/`DELETE /api/v1/alert-rules*`) | No | No | Yes |
| Browse Host Directories (`GET /api/v1/filesystem/roots`, `/directories`) | No | Yes | Yes |
| Validate/Apply/Create/Edit/Enable/Disable/Delete Profiles (`POST`/`PUT`/`DELETE /monitoring/profiles*`, `/configuration/validate\|apply`) | No | Yes | Yes |
| View Audit History HTML (`/audit`) | No | Yes | Yes |
| Query Audit History API (`GET /api/v1/audit`) | No | No | Yes |
| Rollback Configuration Revisions (`POST /api/v1/configuration/rollback/:revision`) | No | No | Yes |
| Modify System & Alert Settings (`/settings`, `PUT /api/v1/settings`, `/alerts/settings`) | No | No | Yes |
| Manage RBAC User Accounts (`GET`/`POST` `/api/v1/users`, `PUT /api/v1/users/:id`) | No | No | Yes |

Unauthorized access returns `403 Forbidden` (API) or `403`/`303` redirect (`/login` when unauthenticated). Every login success, login failure, user change, configuration mutation, rollback, alert workflow action, saved-filter change, alert-rule change and export is recorded in `admin_audit_logs`.
