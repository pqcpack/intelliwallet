package agentsync

import (
	"context"
	"errors"
	"fmt"
	"sync"

	"github.com/fswatch-agent/configuration"
	"github.com/fswatch-agent/contracts"
	"gopkg.in/yaml.v3"
)

// PolicyApplier applies a verified central policy to the local monitoring service.
// Implementations must leave the last-known-good configuration active when they fail.
type PolicyApplier interface {
	Apply(ctx context.Context, p contracts.MonitoringPolicy) (configRevision int64, err error)
}

// ManagerApplier applies policies through the existing configuration path: the policy's profiles
// replace the local profile set in ONE SQLite revision (local system settings are preserved), and
// the revision is activated over authenticated IPC. The service re-validates every profile and
// path; on any activation failure configuration.Manager restores the previously active
// (last-known-good) revision.
type ManagerApplier struct {
	Repo    *configuration.Repository
	Manager *configuration.Manager
}

// Apply implements PolicyApplier.
func (m *ManagerApplier) Apply(ctx context.Context, p contracts.MonitoringPolicy) (int64, error) {
	if m == nil || m.Repo == nil || m.Manager == nil {
		return 0, errors.New("policy applier is not configured")
	}
	for i, prof := range p.Profiles {
		if err := configuration.ValidateProfile(prof); err != nil {
			return 0, fmt.Errorf("profile[%d] %q rejected: %w", i, prof.Name, err)
		}
	}
	settings, err := m.Repo.GetSystemSettings(ctx)
	if err != nil {
		return 0, fmt.Errorf("read local settings: %w", err)
	}
	raw, err := yaml.Marshal(configuration.ConfigSnapshot{Profiles: p.Profiles, Settings: settings})
	if err != nil {
		return 0, err
	}
	actor := fmt.Sprintf("fswatch-server-policy:%s@v%d", p.PolicyID, p.Version)
	if _, err := m.Repo.ImportYAML(ctx, raw, actor); err != nil {
		return 0, fmt.Errorf("stage policy: %w", err)
	}
	rev, err := m.Manager.ApplyCurrentAndActivate(ctx, actor, "fswatch-server")
	if err != nil {
		return rev.Revision, err
	}
	return rev.Revision, nil
}

// NewManagerApplier opens the agent configuration repository and an IPC-backed manager.
func NewManagerApplier(dbPath, stateDir, ipcAddr string) (*ManagerApplier, func() error, error) {
	repo, err := configuration.OpenRepository(dbPath)
	if err != nil {
		return nil, nil, err
	}
	tok, err := configuration.EnsureIPCToken(stateDir)
	if err != nil {
		_ = repo.Close()
		return nil, nil, err
	}
	if ipcAddr == "" {
		ipcAddr = configuration.DefaultIPCAddress(stateDir)
	}
	mgr := configuration.NewManager(repo, configuration.NewIPCClient(ipcAddr), tok)
	return &ManagerApplier{Repo: repo, Manager: mgr}, repo.Close, nil
}

// LazyManagerApplier opens the configuration repository on first use, so the sync client can start
// alongside the service without racing its SQLite schema initialization.
type LazyManagerApplier struct {
	DBPath, StateDir, IPCAddr string

	mu    sync.Mutex
	inner *ManagerApplier
	close func() error
}

// Apply implements PolicyApplier.
func (l *LazyManagerApplier) Apply(ctx context.Context, p contracts.MonitoringPolicy) (int64, error) {
	l.mu.Lock()
	if l.inner == nil {
		inner, closeFn, err := NewManagerApplier(l.DBPath, l.StateDir, l.IPCAddr)
		if err != nil {
			l.mu.Unlock()
			return 0, fmt.Errorf("open local configuration: %w", err)
		}
		l.inner, l.close = inner, closeFn
	}
	inner := l.inner
	l.mu.Unlock()
	return inner.Apply(ctx, p)
}

// Close releases the repository if it was opened.
func (l *LazyManagerApplier) Close() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.close == nil {
		return nil
	}
	err := l.close()
	l.inner, l.close = nil, nil
	return err
}
