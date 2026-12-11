package configuration

import (
	"context"
	"encoding/json"
	"fmt"

	"github.com/fswatch-agent/contracts"
	"github.com/google/uuid"
)

// ControlCaller abstracts authenticated local IPC calls to the privileged monitoring service.
type ControlCaller interface {
	Call(ctx context.Context, req contracts.ControlRequest) (contracts.ControlResponse, error)
}

// ConfigurationManager coordinates SQLite transactional configuration changes, live IPC activation,
// automatic rollback on activation failure, and administrative audit logging.
type ConfigurationManager struct {
	repo   *Repository
	client ControlCaller
	token  string
}

// Manager preserves compatibility with callers referencing configuration.Manager.
type Manager = ConfigurationManager

// NewConfigurationManager creates a ConfigurationManager backed by SQLite Repository and IPC client.
func NewConfigurationManager(repo *Repository, client ControlCaller, ipcToken string) *ConfigurationManager {
	return &ConfigurationManager{repo: repo, client: client, token: ipcToken}
}

// NewManager creates a ConfigurationManager backed by SQLite Repository and IPC client.
func NewManager(repo *Repository, client ControlCaller, ipcToken string) *ConfigurationManager {
	return NewConfigurationManager(repo, client, ipcToken)
}

// Repository returns the underlying SQLite configuration repository.
func (m *ConfigurationManager) Repository() *Repository {
	return m.repo
}

// CreateProfile creates a new MonitoringProfile, generates a revision, and activates live monitoring.
func (m *ConfigurationManager) CreateProfile(ctx context.Context, p contracts.MonitoringProfile, actor, sourceIP string) (contracts.MonitoringProfile, contracts.ConfigurationRevision, error) {
	return m.SaveProfileAndActivate(ctx, p, actor, sourceIP, true)
}

// UpdateProfile updates an existing MonitoringProfile, generates a revision, and activates live monitoring.
func (m *ConfigurationManager) UpdateProfile(ctx context.Context, p contracts.MonitoringProfile, actor, sourceIP string) (contracts.MonitoringProfile, contracts.ConfigurationRevision, error) {
	return m.SaveProfileAndActivate(ctx, p, actor, sourceIP, false)
}

// DeleteProfile deletes a MonitoringProfile and updates live monitoring atomically.
func (m *ConfigurationManager) DeleteProfile(ctx context.Context, id, actor, sourceIP string) (contracts.ConfigurationRevision, error) {
	return m.DeleteProfileAndActivate(ctx, id, actor, sourceIP)
}

// EnableProfile enables a MonitoringProfile and updates live monitoring atomically.
func (m *ConfigurationManager) EnableProfile(ctx context.Context, id, actor, sourceIP string) (contracts.ConfigurationRevision, error) {
	return m.ToggleProfileAndActivate(ctx, id, true, actor, sourceIP)
}

// DisableProfile disables a MonitoringProfile and updates live monitoring atomically.
func (m *ConfigurationManager) DisableProfile(ctx context.Context, id, actor, sourceIP string) (contracts.ConfigurationRevision, error) {
	return m.ToggleProfileAndActivate(ctx, id, false, actor, sourceIP)
}

// ValidateProfile validates profile semantics cleanly.
func (m *ConfigurationManager) ValidateProfile(p contracts.MonitoringProfile) error {
	return ValidateProfile(p)
}

// GetProfiles returns all configured MonitoringProfiles from SQLite.
func (m *ConfigurationManager) GetProfiles(ctx context.Context) ([]contracts.MonitoringProfile, error) {
	return m.repo.ListProfiles(ctx)
}

// GenerateRevision persists a new configuration snapshot revision ready for activation.
func (m *ConfigurationManager) GenerateRevision(ctx context.Context, actor, summary string) (contracts.ConfigurationRevision, error) {
	return m.repo.CreateSnapshotRevisionTx(ctx, actor, summary)
}

// ApplyConfiguration captures and activates the current SQLite configuration against the privileged service.
func (m *ConfigurationManager) ApplyConfiguration(ctx context.Context, actor, sourceIP string) (contracts.ConfigurationRevision, error) {
	return m.ApplyCurrentAndActivate(ctx, actor, sourceIP)
}

// RollbackConfiguration restores targetRev and activates it on the privileged service.
func (m *ConfigurationManager) RollbackConfiguration(ctx context.Context, targetRev int64, actor, sourceIP string) (contracts.ConfigurationRevision, error) {
	return m.RollbackAndActivate(ctx, targetRev, actor, sourceIP)
}

// SaveProfileAndActivate validates, persists a new revision, sends it over IPC to the service,
// activates live collectors, and rolls back automatically if activation fails.
func (m *Manager) SaveProfileAndActivate(ctx context.Context, p contracts.MonitoringProfile, actor, sourceIP string, isCreate bool) (contracts.MonitoringProfile, contracts.ConfigurationRevision, error) {
	// 1. Validate profile and directory path via service DirectoryBrowser when IPC connected.
	if err := ValidateProfile(p); err != nil {
		return p, contracts.ConfigurationRevision{}, err
	}
	if m.client != nil && p.Enabled {
		valResp, err := m.callIPC(ctx, contracts.ControlRequest{
			Action: "ValidatePath",
			Path:   p.Path,
		})
		if err != nil || !valResp.OK {
			errMsg := "service unreachable for path validation"
			if err != nil {
				errMsg = err.Error()
			} else if valResp.Error != "" {
				errMsg = valResp.Error
			}
			_ = m.repo.InsertAuditRecord(ctx, contracts.AuditRecord{
				Username: actor, Action: "VALIDATE_PATH", Target: p.Path, SourceIP: sourceIP, Result: "FAILED: " + errMsg,
			})
			return p, contracts.ConfigurationRevision{}, fmt.Errorf("path validation failed: %s", errMsg)
		}
	}

	var beforeStr string
	if !isCreate && p.ID != "" {
		if old, err := m.repo.GetProfile(ctx, p.ID); err == nil {
			b, _ := json.Marshal(old)
			beforeStr = string(b)
		}
	}

	saved, rev, err := m.repo.UpsertProfileTx(ctx, p, actor, isCreate)
	if err != nil {
		return saved, rev, err
	}

	afterBytes, _ := json.Marshal(saved)
	finalRev, actErr := m.activateRevision(ctx, rev, actor, sourceIP, "SAVE_PROFILE", saved.Path, beforeStr, string(afterBytes))
	return saved, finalRev, actErr
}

// DeleteProfileAndActivate deletes a profile transactionally and activates the updated config.
func (m *Manager) DeleteProfileAndActivate(ctx context.Context, id, actor, sourceIP string) (contracts.ConfigurationRevision, error) {
	old, _ := m.repo.GetProfile(ctx, id)
	beforeBytes, _ := json.Marshal(old)

	rev, err := m.repo.DeleteProfileTx(ctx, id, actor)
	if err != nil {
		return rev, err
	}
	return m.activateRevision(ctx, rev, actor, sourceIP, "DELETE_PROFILE", old.Path, string(beforeBytes), "")
}

// ToggleProfileAndActivate enables or disables a profile and activates the updated config.
func (m *Manager) ToggleProfileAndActivate(ctx context.Context, id string, enabled bool, actor, sourceIP string) (contracts.ConfigurationRevision, error) {
	rev, err := m.repo.SetProfileEnabledTx(ctx, id, enabled, actor)
	if err != nil {
		return rev, err
	}
	action := "DISABLE_PROFILE"
	if enabled {
		action = "ENABLE_PROFILE"
	}
	return m.activateRevision(ctx, rev, actor, sourceIP, action, id, "", fmt.Sprintf(`{"enabled":%t}`, enabled))
}

// SaveSettingsAndActivate saves system settings and applies them to the running service.
func (m *Manager) SaveSettingsAndActivate(ctx context.Context, settings contracts.SystemSettings, actor, sourceIP string) (contracts.ConfigurationRevision, error) {
	old, _ := m.repo.GetSystemSettings(ctx)
	old.SMTPPassword = ""
	old.WebhookSecret = ""
	beforeBytes, _ := json.Marshal(old)

	rev, err := m.repo.SaveSystemSettingsTx(ctx, settings, actor)
	if err != nil {
		return rev, err
	}
	sanitized := settings
	sanitized.SMTPPassword = ""
	sanitized.WebhookSecret = ""
	afterBytes, _ := json.Marshal(sanitized)
	return m.activateRevision(ctx, rev, actor, sourceIP, "UPDATE_SETTINGS", "system_settings", string(beforeBytes), string(afterBytes))
}

// ApplyCurrentAndActivate creates a snapshot revision and activates it against the service.
func (m *Manager) ApplyCurrentAndActivate(ctx context.Context, actor, sourceIP string) (contracts.ConfigurationRevision, error) {
	rev, err := m.repo.CreateSnapshotRevisionTx(ctx, actor, "APPLY_CONFIGURATION")
	if err != nil {
		return rev, err
	}
	return m.activateRevision(ctx, rev, actor, sourceIP, "APPLY_CONFIGURATION", "config", "", "")
}

// RollbackAndActivate restores a previous active revision and activates it on the service.
func (m *Manager) RollbackAndActivate(ctx context.Context, targetRev int64, actor, sourceIP string) (contracts.ConfigurationRevision, error) {
	rev, err := m.repo.PrepareRollbackRevision(ctx, targetRev, actor)
	if err != nil {
		return rev, err
	}
	return m.activateRevision(ctx, rev, actor, sourceIP, "ROLLBACK_CONFIGURATION", fmt.Sprintf("revision:%d", targetRev), "", "")
}

func (m *Manager) activateRevision(ctx context.Context, rev contracts.ConfigurationRevision, actor, sourceIP, action, target, beforeJSON, afterJSON string) (contracts.ConfigurationRevision, error) {
	if m.client == nil {
		reason := "no IPC connection to monitoring service; rolled back pending configuration"
		_ = m.repo.MarkRevisionRolledBack(ctx, rev.Revision, rev.PreviousRevision, reason)
		rev.RollbackRequired = true
		rev.ActivationError = reason
		rev.Status = "ROLLED_BACK"
		_ = m.repo.InsertAuditRecord(ctx, contracts.AuditRecord{
			Username: actor, Action: action, Target: target, Before: beforeJSON, After: afterJSON,
			SourceIP: sourceIP, Result: "ROLLED_BACK: " + reason, Revision: rev.Revision,
		})
		return rev, fmt.Errorf("%s", reason)
	}

	resp, err := m.callIPC(ctx, contracts.ControlRequest{
		Action:   "ApplyRevision",
		Revision: rev.Revision,
		Payload:  []byte(rev.SnapshotJSON),
	})
	if err != nil || !resp.OK {
		reason := "service activation error"
		if err != nil {
			reason = err.Error()
		} else if resp.Error != "" {
			reason = resp.Error
		}
		_ = m.repo.MarkRevisionRolledBack(ctx, rev.Revision, rev.PreviousRevision, reason)
		rev.ActivationSucceeded = false
		rev.RollbackRequired = true
		rev.ActivationError = reason
		rev.Status = "ROLLED_BACK"
		_ = m.repo.InsertAuditRecord(ctx, contracts.AuditRecord{
			Username: actor, Action: action, Target: target, Before: beforeJSON, After: afterJSON,
			SourceIP: sourceIP, Result: "ROLLED_BACK: " + reason, Revision: rev.Revision,
		})
		return rev, fmt.Errorf("configuration activation failed (rolled back to revision %d): %s", rev.PreviousRevision, reason)
	}

	if err := m.repo.MarkRevisionActivated(ctx, rev.Revision); err != nil {
		return rev, err
	}
	rev.ActivationSucceeded = true
	rev.RollbackRequired = false
	rev.Status = "ACTIVE"
	_ = m.repo.InsertAuditRecord(ctx, contracts.AuditRecord{
		Username: actor, Action: action, Target: target, Before: beforeJSON, After: afterJSON,
		SourceIP: sourceIP, Result: "ACTIVE", Revision: rev.Revision,
	})
	return rev, nil
}

func (m *Manager) callIPC(ctx context.Context, req contracts.ControlRequest) (contracts.ControlResponse, error) {
	req.RequestID = uuid.NewString()
	req.AuthToken = m.token
	return m.client.Call(ctx, req)
}
