# Configuration Reference

## Authoritative SQLite Configuration (Default)

Runtime configuration is stored authoritatively in SQLite WAL (`activity.db`) managed by `configuration.ConfigurationManager` and administered through the web control plane (`fswatch-agent ui`, see [CONFIGURATION-UI.md](file:///home/vinodb/intelliwallet/docs/CONFIGURATION-UI.md)):

- `monitoring_profiles`, `monitoring_roots`, `operation_policies`, `alert_policies`: Protected roots, scope flags, granular operation checkboxes, and separate `AccessAttemptPolicy` (`capture_attempt`, `capture_result`, outcome alert triggers).
- `configuration_revisions`, `configuration_state`, `configuration_audit`: Immutable configuration snapshots, activation results, rollback history, and admin/auth audit trail.
- `system_settings`, `control_users`, `control_sessions`: SMTP/Webhook/Syslog delivery, retention, throttling, Argon2id + optional TOTP MFA RBAC principals, and loopback/TLS/mTLS remote admin controls.

## Optional YAML Backup / Migration

`config.yml` is never required for startup or operation. Administrators may export or import YAML backups cleanly via CLI:

```bash
fswatch-agent config export --db /var/lib/fswatch-agent/activity.db --file backup.yml
fswatch-agent config import --db /var/lib/fswatch-agent/activity.db --file backup.yml
```

Legacy schema templates for standalone testing or import (`config.example.yml`, `configs/config.*.yaml`) are validated by `contracts.AgentConfig.Validate()` in [config.go](file:///home/vinodb/intelliwallet/modules/contracts/config.go). See [CONFIGURATION-MIGRATION.md](file:///home/vinodb/intelliwallet/docs/CONFIGURATION-MIGRATION.md) and [WEB-ARCHITECTURE.md](file:///home/vinodb/intelliwallet/docs/WEB-ARCHITECTURE.md).
