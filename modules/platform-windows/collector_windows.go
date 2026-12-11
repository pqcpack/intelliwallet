//go:build windows

package platformwindows

import (
	"context"
	"sync"
	"time"

	"github.com/fswatch-agent/contracts"
	"golang.org/x/sys/windows"
)

// Collector implements contracts.EventSource, contracts.Reconciler, and contracts.ServiceHost
// on Windows using the native File System Minifilter, Security Event Logs, and USN Journal.
type Collector struct {
	cfg     contracts.WindowsPlatformConfig
	volMap  *VolumeMapper
	attr    *AttributionCache
	procRes *WinProcessResolver
	port    *FilterPortClient
	secLog  *SecurityEventLogWatcher
	etw     *ETWSessionController

	mu      sync.Mutex
	started bool
	cancel  context.CancelFunc
}

// NewCollector constructs the Windows monitoring collector.
func NewCollector(cfg contracts.AgentConfig) (contracts.EventSource, error) {
	wcfg := cfg.Platform.Windows
	vm := DiscoverSystemVolumes()
	attr := NewAttributionCache(cfg.Session.SessionCacheTTL.Duration)
	pr := NewWinProcessResolver()
	return &Collector{
		cfg:     wcfg,
		volMap:  vm,
		attr:    attr,
		procRes: pr,
		port:    NewFilterPortClient(wcfg, vm, attr, pr),
		secLog:  NewSecurityEventLogWatcher(attr),
		etw:     &ETWSessionController{},
	}, nil
}

func (c *Collector) Name() string { return "platform-windows" }

func (c *Collector) Capabilities() contracts.PlatformCapabilities {
	return contracts.PlatformCapabilities{
		OS:                         "windows",
		BackendName:                "windows-minifilter-eventlog-usn",
		PreOperationAttempts:       true,
		PostOperationResults:       true,
		DirectoryListingAttempts:   true,
		ExecutionAttempts:          true,
		PermissionChangeAttempts:   true,
		RemoteSessionCorrelation:   true,
		ReconciliationSource:       "ntfs-usn-journal",
		SupportedOperations:        contracts.AllOperations(),
		NativeArtifactCompiled:     false, // requires WDK build on Windows
		RequiresElevatedPrivileges: true,
		KnownLimitations: []string{
			"Minifilter driver (.sys) must be compiled with WDK and signed for Secure Boot / DSE / HVCI",
			"Security Event Log 4624/5140/5145 correlation requires Windows Audit Object Access / Logon policies enabled",
		},
	}
}

func (c *Collector) Start(ctx context.Context, roots []contracts.ProtectedRootConfig, out chan<- contracts.Event) error {
	runCtx, cancel := context.WithCancel(ctx)
	c.mu.Lock()
	c.cancel = cancel
	c.started = true
	c.mu.Unlock()

	if c.port != nil {
		_ = c.port.UpdatePolicy(roots)
	}

	if c.cfg.EnableSecurityLog && c.secLog != nil {
		go c.secLog.Run(runCtx)
	}
	if c.cfg.EnableETW && c.etw != nil {
		_ = c.etw.Start()
	}
	go c.port.Run(runCtx, out)
	return nil
}

func (c *Collector) Stop(_ context.Context) error {
	c.mu.Lock()
	cancel := c.cancel
	c.started = false
	c.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	if c.etw != nil {
		c.etw.Stop()
	}
	c.port.closeHandle()
	return nil
}

func (c *Collector) Health() contracts.HealthStatus {
	c.mu.Lock()
	started := c.started
	c.mu.Unlock()
	if !started {
		return contracts.HealthStatus{
			State:           contracts.HealthStopped,
			Backend:         c.Name(),
			LastHeartbeatAt: time.Now().UTC(),
		}
	}
	conn, errMsg, qDrops, natLost, reply, lastEv := c.port.Health()
	var lastPtr *time.Time
	if !lastEv.IsZero() {
		lastPtr = &lastEv
	}
	if !conn {
		return contracts.HealthStatus{
			State:            contracts.HealthDisconnected,
			Backend:          c.Name(),
			Message:          errMsg,
			Connected:        false,
			DroppedEvents:    qDrops,
			NativeLostEvents: natLost,
			LastEventAt:      lastPtr,
			LastHeartbeatAt:  time.Now().UTC(),
			ActiveGap:        true,
		}
	}
	state := contracts.HealthHealthy
	if natLost > 0 || qDrops > 0 {
		state = contracts.HealthGapDetected
	}
	return contracts.HealthStatus{
		State:            state,
		Backend:          c.Name(),
		Connected:        true,
		QueueDepth:       int(reply.QueueDepth),
		QueueCapacity:    int(reply.QueueCapacity),
		DroppedEvents:    qDrops,
		NativeLostEvents: natLost,
		LastEventAt:      lastPtr,
		LastHeartbeatAt:  time.Now().UTC(),
		ActiveGap:        natLost > 0 || qDrops > 0,
	}
}

func (c *Collector) Reconcile(ctx context.Context, _ time.Time, roots []contracts.ProtectedRootConfig, out chan<- contracts.Event) (int, error) {
	if !c.cfg.EnableUSNReconcile {
		return 0, nil
	}
	total := 0
	for _, r := range roots {
		n, err := ReconcileUSNVolume(ctx, r.Path, out)
		if err == nil {
			total += n
		}
	}
	return total, nil
}

// DynamicCapabilities probes active Minifilter port state and process elevation.
func (c *Collector) DynamicCapabilities(_ context.Context) contracts.PlatformCapabilities {
	conn, _, _, _, _, _ := c.port.Health()
	elevated := windows.GetCurrentProcessToken().IsElevated()
	caps := c.Capabilities()
	caps.OperationCapabilities = WindowsCapabilitiesBaseline(conn, elevated)
	caps.PreOperationAttempts = conn
	caps.PostOperationResults = conn
	if !elevated {
		caps.PrivilegeSummary = "Requires elevated LocalSystem / Administrator service token"
	} else if !conn {
		caps.PrivilegeSummary = "Elevated, awaiting Minifilter driver port \\FSWatchFilterPort"
	} else {
		caps.PrivilegeSummary = "Minifilter port connected and elevated"
	}
	return caps
}

// ReloadRoots applies updated protected paths and operation bitmasks dynamically to the
// Minifilter communication port without restarting the Windows service.
func (c *Collector) ReloadRoots(_ context.Context, roots []contracts.ProtectedRootConfig) error {
	if c.port != nil {
		return c.port.UpdatePolicy(roots)
	}
	return nil
}
