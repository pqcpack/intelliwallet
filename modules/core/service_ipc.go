package core

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"os"
	"runtime"
	"strings"
	"time"

	"github.com/fswatch-agent/configuration"
	"github.com/fswatch-agent/contracts"
)

// RunServiceFromSQLite launches the privileged monitoring service using SQLite as the
// authoritative configuration store (no YAML required) and opens the authenticated local IPC server.
func RunServiceFromSQLite(
	ctx context.Context,
	dbPath string,
	stateDir string,
	ipcAddr string,
	factory contracts.CollectorFactory,
	browserFactory contracts.BrowserFactory,
) error {
	if strings.TrimSpace(stateDir) == "" {
		stateDir = "./data"
	}
	if strings.TrimSpace(dbPath) == "" {
		dbPath = stateDir + "/activity.db"
	}
	if strings.TrimSpace(ipcAddr) == "" {
		ipcAddr = configuration.DefaultIPCAddress(stateDir)
	}

	repo, err := configuration.OpenRepository(dbPath)
	if err != nil {
		return fmt.Errorf("open configuration database: %w", err)
	}
	defer repo.Close()

	snap, cfgStatus, err := repo.GetActiveSnapshot(ctx)
	if err != nil && cfgStatus.ActiveRevision > 0 {
		// Fail loudly rather than silently running with zero policies when an active revision fails to load.
		return fmt.Errorf("DEGRADED/FAILED: load active configuration revision %d: %w", cfgStatus.ActiveRevision, err)
	}

	cfg := configuration.BuildAgentConfig(dbPath, stateDir, snap)
	source, err := factory(cfg)
	if err != nil {
		return fmt.Errorf("create platform collector: %w", err)
	}
	var browser contracts.DirectoryBrowser
	if browserFactory != nil {
		browser = browserFactory()
	}

	hasAdmin, _ := repo.HasAnyAdmin(ctx)
	if !hasAdmin {
		_, _ = configuration.EnsureSetupToken(stateDir)
	}

	logger := slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo}))
	token, err := configuration.EnsureIPCToken(stateDir)
	if err != nil {
		return fmt.Errorf("initialize IPC authentication token: %w", err)
	}

	runSvc := func(runCtx context.Context) error {
		eng, err := NewEngineOptions(cfg, source, logger, true)
		if err != nil {
			return err
		}
		eng.SetVolumeResolver(BrowserVolumeResolver(browser))
		// Seed initial active profiles map on the engine
		_ = eng.ReloadSnapshot(runCtx, snap, dbPath, stateDir)

		ipcSrv := configuration.NewIPCServer(ipcAddr, token, eng.NewIPCHandler(repo, browser, dbPath, stateDir))
		if err := ipcSrv.Start(runCtx); err != nil {
			return fmt.Errorf("start local IPC server: %w", err)
		}
		defer ipcSrv.Close()

		return eng.Run(runCtx)
	}

	if host, ok := source.(contracts.ServiceHost); ok {
		handled, err := host.RunService(ctx, runSvc)
		if handled {
			return err
		}
	}
	return runSvc(ctx)
}

// NewIPCHandler builds the authenticated ControlRequest handler for the privileged service.
func (e *Engine) NewIPCHandler(repo *configuration.Repository, browser contracts.DirectoryBrowser, dbPath, stateDir string) configuration.IPCHandler {
	return func(ctx context.Context, req contracts.ControlRequest) contracts.ControlResponse {
		switch req.Action {
		case "GetStatus":
			dash := e.BuildDashboardSnapshot(ctx, repo)
			b, _ := json.Marshal(dash)
			return contracts.ControlResponse{OK: true, Payload: b}

		case "GetHealth":
			h := e.Health()
			_, cfgSt, _ := repo.GetActiveSnapshot(ctx)
			cfgSt.ServiceConnected = true
			b, _ := json.Marshal(map[string]any{"health": h, "config_status": cfgSt})
			return contracts.ControlResponse{OK: true, Payload: b}

		case "GetConfig":
			snap, cfgSt, err := repo.GetActiveSnapshot(ctx)
			if err != nil {
				return contracts.ControlResponse{OK: false, Error: err.Error()}
			}
			cfgSt.ServiceConnected = true
			b, _ := json.Marshal(map[string]any{"snapshot": snap, "status": cfgSt})
			return contracts.ControlResponse{OK: true, Payload: b}

		case "GetDiagnostics":
			diag := map[string]any{
				"collector":  e.source.Name(),
				"health":     e.Health(),
				"metrics":    e.Metrics().Snapshot(),
				"goroutines": runtime.NumGoroutine(),
			}
			if dp, ok := e.source.(contracts.DiagnosticProvider); ok {
				diag["platform"] = dp.Diagnostics(ctx)
			}
			if dcp, ok := e.source.(contracts.DynamicCapabilityProvider); ok {
				diag["capabilities"] = dcp.DynamicCapabilities(ctx)
			} else {
				diag["capabilities"] = e.source.Capabilities()
			}
			b, _ := json.Marshal(diag)
			return contracts.ControlResponse{OK: true, Payload: b}

		case "GetCapabilities":
			var caps contracts.PlatformCapabilities
			if dcp, ok := e.source.(contracts.DynamicCapabilityProvider); ok {
				caps = dcp.DynamicCapabilities(ctx)
			} else {
				caps = e.source.Capabilities()
			}
			b, _ := json.Marshal(caps)
			return contracts.ControlResponse{OK: true, Payload: b}

		case "BrowseRoots":
			if browser == nil {
				return contracts.ControlResponse{OK: false, Error: "directory browser unavailable"}
			}
			roots, err := browser.Roots(ctx)
			if err != nil {
				return contracts.ControlResponse{OK: false, Error: err.Error()}
			}
			b, _ := json.Marshal(roots)
			return contracts.ControlResponse{OK: true, Payload: b}

		case "BrowseDirectories":
			if browser == nil {
				return contracts.ControlResponse{OK: false, Error: "directory browser unavailable"}
			}
			entries, total, err := browser.List(ctx, req.Path, req.Search, req.Offset, req.Limit)
			if err != nil {
				return contracts.ControlResponse{OK: false, Error: err.Error()}
			}
			b, _ := json.Marshal(map[string]any{"entries": entries, "total": total})
			return contracts.ControlResponse{OK: true, Payload: b}

		case "ValidatePath":
			if browser == nil {
				return contracts.ControlResponse{OK: false, Error: "directory browser unavailable"}
			}
			entry, err := browser.ValidatePath(ctx, req.Path)
			if err != nil {
				return contracts.ControlResponse{OK: false, Error: err.Error()}
			}
			if entry.AccessDenied || !entry.IsDir {
				return contracts.ControlResponse{OK: false, Error: "directory is inaccessible or not a directory"}
			}
			b, _ := json.Marshal(entry)
			return contracts.ControlResponse{OK: true, Payload: b}

		case "ValidateConfig":
			var snap configuration.ConfigSnapshot
			if err := json.Unmarshal(req.Payload, &snap); err != nil {
				return contracts.ControlResponse{OK: false, Error: fmt.Sprintf("invalid config payload: %v", err)}
			}
			for _, p := range snap.Profiles {
				if err := configuration.ValidateProfile(p); err != nil {
					return contracts.ControlResponse{OK: false, Error: err.Error()}
				}
				if p.Enabled && browser != nil {
					entry, err := browser.ValidatePath(ctx, p.Path)
					if err != nil || !entry.IsDir || entry.AccessDenied {
						return contracts.ControlResponse{OK: false, Error: fmt.Sprintf("path %q rejected by service: %v", p.Path, err)}
					}
				}
			}
			return contracts.ControlResponse{OK: true}

		case "ApplyRevision", "ApplyConfig":
			var snap configuration.ConfigSnapshot
			if err := json.Unmarshal(req.Payload, &snap); err != nil {
				return contracts.ControlResponse{OK: false, Error: fmt.Sprintf("invalid configuration payload: %v", err)}
			}
			// Service independently validates every profile & enabled directory path before activating!
			for _, p := range snap.Profiles {
				if err := configuration.ValidateProfile(p); err != nil {
					return contracts.ControlResponse{OK: false, Error: fmt.Sprintf("profile %q rejected: %v", p.Name, err)}
				}
				if p.Enabled && browser != nil {
					entry, err := browser.ValidatePath(ctx, p.Path)
					if err != nil || !entry.IsDir || entry.AccessDenied {
						return contracts.ControlResponse{OK: false, Error: fmt.Sprintf("path %q rejected by service: %v", p.Path, err)}
					}
				}
			}
			if err := e.ReloadSnapshot(ctx, snap, dbPath, stateDir); err != nil {
				return contracts.ControlResponse{OK: false, Error: err.Error()}
			}
			return contracts.ControlResponse{OK: true}

		case "RollbackRevision":
			if req.Revision <= 0 {
				return contracts.ControlResponse{OK: false, Error: "positive target revision required"}
			}
			rev, err := repo.PrepareRollbackRevision(ctx, req.Revision, "ipc-rollback")
			if err != nil {
				return contracts.ControlResponse{OK: false, Error: err.Error()}
			}
			var snap configuration.ConfigSnapshot
			if err := json.Unmarshal([]byte(rev.SnapshotJSON), &snap); err != nil {
				_ = repo.MarkRevisionRolledBack(ctx, rev.Revision, rev.PreviousRevision, err.Error())
				return contracts.ControlResponse{OK: false, Error: err.Error()}
			}
			if err := e.ReloadSnapshot(ctx, snap, dbPath, stateDir); err != nil {
				_ = repo.MarkRevisionRolledBack(ctx, rev.Revision, rev.PreviousRevision, err.Error())
				return contracts.ControlResponse{OK: false, Error: err.Error()}
			}
			_ = repo.MarkRevisionActivated(ctx, rev.Revision)
			b, _ := json.Marshal(rev)
			return contracts.ControlResponse{OK: true, Payload: b}

		case "ReloadAlertRules":
			// Rules are read from the service's own SQLite database; the request carries no rule
			// content, so the UI process cannot inject anything beyond what it already persisted.
			n, err := e.ReloadAlertRules(ctx)
			if err != nil {
				return contracts.ControlResponse{OK: false, Error: err.Error()}
			}
			b, _ := json.Marshal(map[string]int{"active_rules": n})
			return contracts.ControlResponse{OK: true, Payload: b}

		default:
			return contracts.ControlResponse{OK: false, Error: "unknown IPC action: " + req.Action}
		}
	}
}

// BuildDashboardSnapshot assembles live metrics, collector health, SQLite counts, and config status.
func (e *Engine) BuildDashboardSnapshot(ctx context.Context, repo *configuration.Repository) contracts.DashboardSnapshot {
	h := e.Health()
	m := e.Metrics().Snapshot()
	stats, _ := e.Store().QueryDashboardStats(ctx)
	gaps, _ := e.Store().QueryMonitoringGaps(ctx)

	var cfgSt contracts.ConfigurationStatus
	var rootCount int
	if repo != nil {
		snap, st, _ := repo.GetActiveSnapshot(ctx)
		cfgSt = st
		for _, p := range snap.Profiles {
			if p.Enabled {
				rootCount++
			}
		}
	}
	cfgSt.ServiceConnected = true
	cfgSt.ActiveProfileCount = rootCount

	qCap := e.snapshotConfig().Performance.IngestQueueSize
	if qCap <= 0 {
		qCap = 10000
	}
	qUtil := float64(len(e.ingestCh)) / float64(qCap) * 100.0
	eps := 0.0
	if m.UptimeSeconds > 0 {
		eps = float64(m.EventsReceived) / m.UptimeSeconds
	}

	var activeGaps []contracts.MonitoringGap
	for _, g := range gaps {
		if g.EndedAt == nil {
			activeGaps = append(activeGaps, g)
		}
	}

	return contracts.DashboardSnapshot{
		AgentStatus:         string(h.State),
		OS:                  runtime.GOOS,
		AgentVersion:        "1.0.0",
		CollectorHealth:     h,
		ConfigStatus:        cfgSt,
		ProtectedRootCount:  rootCount,
		MonitoredFSCount:    rootCount,
		EventCount:          stats.EventCount,
		AccessAttemptCount:  stats.AccessAttemptCount,
		AllowedCount:        stats.AllowedCount,
		DeniedCount:         stats.DeniedCount,
		FailedCount:         stats.FailedCount,
		UnknownCount:        stats.UnknownCount,
		ActiveAlertCount:    stats.AlertCount,
		MonitoringGapCount:  stats.GapCount,
		RAMUsageMB:          float64(m.HeapAllocBytes) / (1024 * 1024),
		EventsPerSec:        eps,
		QueueUtilizationPct: qUtil,
		LastEventTimestamp:  stats.LastEventAt,
		ActiveGaps:          activeGaps,
	}
}

// CallServiceIPC executes an authenticated IPC call from CLI modes (status, diagnostics).
func CallServiceIPC(ctx context.Context, stateDir, ipcAddr, action string) (contracts.ControlResponse, error) {
	if strings.TrimSpace(stateDir) == "" {
		stateDir = "./data"
	}
	if strings.TrimSpace(ipcAddr) == "" {
		ipcAddr = configuration.DefaultIPCAddress(stateDir)
	}
	tok, err := configuration.EnsureIPCToken(stateDir)
	if err != nil {
		return contracts.ControlResponse{}, err
	}
	cli := configuration.NewIPCClient(ipcAddr)
	return cli.Call(ctx, contracts.ControlRequest{
		RequestID: fmt.Sprintf("cli-%d", time.Now().UnixNano()),
		AuthToken: tok,
		Action:    action,
	})
}

// BrowserVolumeResolver reports a protected root's filesystem type (from the platform browser's
// path validation) and its mount point (the longest enumerated volume root containing it).
// Values the platform cannot determine are left empty rather than guessed.
func BrowserVolumeResolver(b contracts.DirectoryBrowser) func(context.Context, string) (contracts.DirectoryEntry, bool) {
	if b == nil {
		return nil
	}
	return func(ctx context.Context, p string) (contracts.DirectoryEntry, bool) {
		ent, err := b.ValidatePath(ctx, p)
		if err != nil {
			return contracts.DirectoryEntry{}, false
		}
		out := contracts.DirectoryEntry{Path: p, FileSystemType: ent.FileSystemType}
		if roots, err := b.Roots(ctx); err == nil {
			np := NormalizePath(p)
			caseFold := runtimeGOOS == "windows" || runtimeGOOS == "darwin"
			best := ""
			for _, r := range roots {
				mp := r.Volume
				if mp == "" {
					mp = r.Path
				}
				nm := NormalizePath(mp)
				if nm != "" && pathMatchesRoot(np, nm, true, caseFold) && len(nm) > len(best) {
					best = nm
				}
			}
			out.Volume = best
		}
		return out, out.FileSystemType != "" || out.Volume != ""
	}
}
