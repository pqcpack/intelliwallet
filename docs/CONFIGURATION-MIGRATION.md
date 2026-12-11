# Configuration Migration: YAML to Authoritative SQLite WAL

## Authoritative SQLite Model

Starting with the Web Control Plane architecture, **`activity.db` (SQLite WAL)** is the single authoritative runtime source for:

- `monitoring_profiles`: Protected roots, scope flags, exclusion rules, `OperationPolicy` checkboxes, `AccessAttemptPolicy`, and `AlertPolicy`.
- `system_settings`: Notification transports, retention, alert rate-limiting/grouping, lockout thresholds, session TTL, and remote administration posture.
- `configuration_revisions` & `configuration_state`: Immutable versioned configuration snapshots, activation results, rollback indicators, and active revision pointer.
- `users`, `web_sessions`, `admin_audit_logs`: RBAC accounts, hashed sessions, and administrative audit history.

A `config.yml` or `config.yaml` file is **no longer required** to install, bootstrap, or start `fswatch-agent service` or `fswatch-agent ui`.

## Schema & Startup Behavior

1. `configuration.OpenRepository` opens SQLite with `PRAGMA journal_mode=WAL; PRAGMA synchronous=NORMAL; PRAGMA busy_timeout=5000; PRAGMA foreign_keys=ON;` and runs embedded migrations (`modules/configuration/migrations/001_config.sql`).
2. `fswatch-agent service` calls `repo.GetActiveSnapshot(ctx)`:
   - On a clean first boot (`ActiveRevision == 0`), the service starts cleanly with zero active roots until an administrator adds protected folders via the web UI or imports a backup.
   - If a previously active revision (`ActiveRevision > 0`) fails to parse or load, `RunServiceFromSQLite` returns an explicit `DEGRADED/FAILED` error instead of silently running unconfigured.
3. Configuration survives UI restarts, service restarts, OS reboots, and agent upgrades automatically.

## Migrating Existing YAML Configurations

Legacy YAML deployments can import their existing policies into SQLite once using the optional `config import` command:

```bash
# 1. Initialize an administrator account first (minimum 12-char password)
fswatch-agent admin bootstrap --db /var/lib/fswatch-agent/activity.db --username secadmin

# 2. Import legacy YAML paths and notification settings into a SQLite revision
fswatch-agent config import --db /var/lib/fswatch-agent/activity.db --file /etc/fswatch-agent/config.yaml

# 3. Start service & UI without runtime YAML dependency
fswatch-agent service --state-dir /var/lib/fswatch-agent --db /var/lib/fswatch-agent/activity.db
fswatch-agent ui --state-dir /var/lib/fswatch-agent --db /var/lib/fswatch-agent/activity.db
```

## Backup Export & Disaster Recovery

Administrators can export a human-readable YAML backup of all active monitoring profiles and system settings at any time (with secrets redacted or portable per deployment workflow):

```bash
fswatch-agent config export --db /var/lib/fswatch-agent/activity.db --file backup-profiles.yml
```

To roll back a bad change made via the web UI without editing YAML, use **Audit History** or `POST /api/v1/configuration/rollback/:revision` as an `administrator`.
