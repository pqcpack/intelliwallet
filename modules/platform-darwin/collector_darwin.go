//go:build darwin

package platformdarwin

import (
	"context"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"time"

	"github.com/fswatch-agent/contracts"
)

// Collector connects to the native macOS Endpoint Security System Extension IPC socket
// and performs supplementary reconciliation across protected roots during coverage gaps.
type Collector struct {
	cfg        contracts.DarwinPlatformConfig
	correlator *DarwinCorrelator
	sessions   *SessionTracker

	mu          sync.Mutex
	started     bool
	connected   atomic.Bool
	cancel      context.CancelFunc
	lastErr     string
	policyVer   uint32
	activeRoots []contracts.ProtectedRootConfig
	nativeDrops atomic.Uint64
	queueDrops  atomic.Uint64
	lastEventAt atomic.Int64
}

// NewCollector builds the macOS monitoring collector from shared config.
func NewCollector(cfg contracts.AgentConfig) (contracts.EventSource, error) {
	return &Collector{
		cfg:        cfg.Platform.Darwin,
		correlator: NewDarwinCorrelator(8192),
		sessions:   NewSessionTracker(),
	}, nil
}

func (c *Collector) Name() string { return "platform-darwin" }

func (c *Collector) Capabilities() contracts.PlatformCapabilities {
	return contracts.PlatformCapabilities{
		OS:                         "darwin",
		BackendName:                "darwin-endpoint-security-fsevents",
		PreOperationAttempts:       true,
		PostOperationResults:       true,
		DirectoryListingAttempts:   true,
		ExecutionAttempts:          true,
		PermissionChangeAttempts:   true,
		RemoteSessionCorrelation:   true,
		ReconciliationSource:       "fsevents-and-stat-scan",
		SupportedOperations:        contracts.AllOperations(),
		NativeArtifactCompiled:     false, // requires Xcode + Apple ES entitlement on macOS
		RequiresElevatedPrivileges: true,
		KnownLimitations: []string{
			"Endpoint Security System Extension requires Apple Developer ID + com.apple.developer.endpoint-security.client entitlement + Full Disk Access (TCC)",
			"When macOS VFS/MAC/POSIX denies an operation AFTER ES responds ALLOW, ES emits no NOTIFY event; attempt remains recorded with Outcome=UNKNOWN",
		},
	}
}

func (c *Collector) Start(ctx context.Context, roots []contracts.ProtectedRootConfig, out chan<- contracts.Event) error {
	runCtx, cancel := context.WithCancel(ctx)
	c.mu.Lock()
	c.cancel = cancel
	c.started = true
	c.activeRoots = append([]contracts.ProtectedRootConfig(nil), roots...)
	c.mu.Unlock()

	_ = c.pushPolicyToExtension(roots)
	go c.ipcLoop(runCtx, out)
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
	c.connected.Store(false)
	return nil
}

func (c *Collector) Health() contracts.HealthStatus {
	c.mu.Lock()
	started := c.started
	errMsg := c.lastErr
	c.mu.Unlock()

	if !started {
		return contracts.HealthStatus{
			State:           contracts.HealthStopped,
			Backend:         c.Name(),
			LastHeartbeatAt: time.Now().UTC(),
		}
	}
	var lastPtr *time.Time
	if ns := c.lastEventAt.Load(); ns > 0 {
		t := time.Unix(0, ns).UTC()
		lastPtr = &t
	}
	conn := c.connected.Load()
	nDrops := c.nativeDrops.Load()
	qDrops := c.queueDrops.Load()
	if !conn {
		return contracts.HealthStatus{
			State:            contracts.HealthDisconnected,
			Backend:          c.Name(),
			Message:          errMsg,
			Connected:        false,
			DroppedEvents:    qDrops,
			NativeLostEvents: nDrops,
			LastEventAt:      lastPtr,
			LastHeartbeatAt:  time.Now().UTC(),
			ActiveGap:        true,
		}
	}
	state := contracts.HealthHealthy
	if nDrops > 0 || qDrops > 0 {
		state = contracts.HealthGapDetected
	}
	return contracts.HealthStatus{
		State:            state,
		Backend:          c.Name(),
		Connected:        true,
		DroppedEvents:    qDrops,
		NativeLostEvents: nDrops,
		LastEventAt:      lastPtr,
		LastHeartbeatAt:  time.Now().UTC(),
		ActiveGap:        nDrops > 0 || qDrops > 0,
	}
}

func (c *Collector) Reconcile(ctx context.Context, since time.Time, roots []contracts.ProtectedRootConfig, out chan<- contracts.Event) (int, error) {
	sent := 0
	for _, root := range roots {
		_ = filepath.WalkDir(root.Path, func(p string, d os.DirEntry, err error) error {
			if ctx.Err() != nil || err != nil {
				return nil
			}
			info, statErr := d.Info()
			if statErr != nil {
				return nil
			}
			if !info.ModTime().Before(since) {
				op := contracts.OpFileWrite
				obj := contracts.ObjectFile
				if d.IsDir() {
					op = contracts.OpMetadataChange
					obj = contracts.ObjectDirectory
				}
				ts := info.ModTime().UTC()
				select {
				case out <- contracts.Event{
					CorrelationID:       fmt.Sprintf("darwin-rec-%d-%s", ts.UnixNano(), p),
					SourceBackend:       "darwin-fsevents-reconcile",
					EventPhase:          contracts.PhaseReconciliation,
					Operation:           op,
					ObjectType:          obj,
					CurrentPath:         p,
					Outcome:             contracts.OutcomeCompleted,
					AttemptTimestamp:    ts,
					ResultTimestamp:     &ts,
					CollectionTimestamp: time.Now().UTC(),
					ObservedDirectly:    false,
				}:
					sent++
				default:
				}
			}
			return nil
		})
	}
	return sent, nil
}

// DynamicCapabilities probes Endpoint Security IPC connectivity and documents macOS ES outcome coverage.
func (c *Collector) DynamicCapabilities(_ context.Context) contracts.PlatformCapabilities {
	conn := c.connected.Load()
	status := contracts.CapSupported
	priv := "Endpoint Security System Extension IPC connected"
	if !conn {
		status = contracts.CapRequiresPrivilege
		priv = "Requires signed Endpoint Security System Extension + Apple entitlement + Full Disk Access (TCC)"
	}

	var opCaps []contracts.OperationCapability
	for _, op := range contracts.AllOperations() {
		st := status
		outcomesObs := conn
		lim := ""
		if !conn {
			lim = priv
		}
		if op == contracts.OpDirectoryTraverse {
			st = contracts.CapUnavailable
			outcomesObs = false
			lim = "macOS Endpoint Security does not emit dedicated per-segment chdir/traverse events independently of AUTH_READDIR/AUTH_OPEN"
		} else if op == contracts.OpFileOpen || op == contracts.OpFileRead || op == contracts.OpDirectoryList || op == contracts.OpFileDelete || op == contracts.OpFileRename || op == contracts.OpACLChange || op == contracts.OpFileExecute {
			if conn {
				st = contracts.CapPartiallySupported
			}
			lim = "AUTH_* captures attempt; when VFS/MAC denies after monitor-only ALLOW, ES emits no NOTIFY (Outcome=UNKNOWN)"
		}
		opCaps = append(opCaps, contracts.OperationCapability{
			Operation:              op,
			Label:                  string(op),
			Category:               darwinOpCategory(op),
			Status:                 st,
			AttemptsObservable:     conn,
			OutcomesObservable:     outcomesObs,
			ActorIdentified:        true,
			RemoteSessionAvailable: true,
			Limitations:            lim,
			RequiredPrivileges:     "com.apple.developer.endpoint-security.client + Full Disk Access (TCC)",
		})
	}
	caps := c.Capabilities()
	caps.PreOperationAttempts = conn
	caps.PostOperationResults = conn
	caps.OperationCapabilities = opCaps
	caps.PrivilegeSummary = priv
	return caps
}

// ReloadRoots pushes updated protected root prefixes and ES subscriptions dynamically
// over <ExtensionSocketPath>.ctl without restarting the service or System Extension.
func (c *Collector) ReloadRoots(_ context.Context, roots []contracts.ProtectedRootConfig) error {
	return c.pushPolicyToExtension(roots)
}

func (c *Collector) pushPolicyToExtension(roots []contracts.ProtectedRootConfig) error {
	c.mu.Lock()
	c.activeRoots = append([]contracts.ProtectedRootConfig(nil), roots...)
	c.policyVer++
	ver := c.policyVer
	sock := c.cfg.ExtensionSocketPath
	c.mu.Unlock()

	pkt, err := BuildDarwinESPolicyPacket(roots, ver)
	if err != nil {
		return err
	}
	if sock == "" || !c.connected.Load() {
		// Cached in activeRoots; applied immediately once ES extension connects.
		return nil
	}
	conn, err := net.DialTimeout("unix", sock+".ctl", 2*time.Second)
	if err != nil {
		return err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := conn.Write(pkt); err != nil {
		return err
	}
	var ack [1]byte
	if _, err := io.ReadFull(conn, ack[:]); err != nil {
		return err
	}
	if ack[0] != 0 {
		return fmt.Errorf("macOS ES extension rejected policy update status=%d", ack[0])
	}
	return nil
}

func darwinOpCategory(op contracts.Operation) string {
	switch op {
	case contracts.OpFileOpen, contracts.OpFileRead, contracts.OpFileWrite, contracts.OpFileExecute, contracts.OpDirectoryList, contracts.OpDirectoryTraverse, contracts.OpMetadataRead:
		return "Access monitoring"
	case contracts.OpFileCreate, contracts.OpDirectoryCreate, contracts.OpFileTruncate:
		return "Creation and modification"
	case contracts.OpFileDelete, contracts.OpDirectoryDelete, contracts.OpFileRename, contracts.OpFileMove, contracts.OpFileCopy:
		return "Deletion and movement"
	case contracts.OpPermissionChange, contracts.OpOwnerChange, contracts.OpGroupChange, contracts.OpACLChange, contracts.OpExtendedAttributeChange, contracts.OpMetadataChange, contracts.OpFileAttributeChange:
		return "Security metadata"
	default:
		return "Links"
	}
}

func (c *Collector) ipcLoop(ctx context.Context, out chan<- contracts.Event) {
	recDelay := c.cfg.ReconnectInterval.Duration
	if recDelay <= 0 {
		recDelay = 2 * time.Second
	}
	buf := make([]byte, ESWireSize)
	for {
		if ctx.Err() != nil {
			return
		}
		conn, err := (&net.Dialer{Timeout: 2 * time.Second}).DialContext(ctx, "unix", c.cfg.ExtensionSocketPath)
		if err != nil {
			c.connected.Store(false)
			c.mu.Lock()
			c.lastErr = fmt.Sprintf("connect ES socket %s: %v", c.cfg.ExtensionSocketPath, err)
			c.mu.Unlock()
			timer := time.NewTimer(recDelay)
			select {
			case <-ctx.Done():
				timer.Stop()
				return
			case <-timer.C:
			}
			continue
		}
		c.connected.Store(true)
		c.mu.Lock()
		c.lastErr = ""
		cachedRoots := append([]contracts.ProtectedRootConfig(nil), c.activeRoots...)
		c.mu.Unlock()
		if len(cachedRoots) > 0 {
			_ = c.pushPolicyToExtension(cachedRoots)
		}

		for {
			if ctx.Err() != nil {
				_ = conn.Close()
				return
			}
			_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
			_, err := io.ReadFull(conn, buf)
			if err != nil {
				if ne, ok := err.(net.Error); ok && ne.Timeout() {
					continue
				}
				_ = conn.Close()
				c.connected.Store(false)
				c.mu.Lock()
				c.lastErr = fmt.Sprintf("ES socket disconnected: %v", err)
				c.mu.Unlock()
				break
			}
			wire, err := DecodeESWireEvent(buf)
			if err != nil {
				continue
			}
			c.nativeDrops.Store(wire.DroppedCount)
			c.sessions.RecordWireSession(wire)
			if wire.EventCode >= esOpNotifySSHLogin {
				continue
			}
			ev := c.correlator.ToContractEvent(wire, c.sessions)
			c.lastEventAt.Store(time.Now().UTC().UnixNano())
			select {
			case out <- ev:
			default:
				c.queueDrops.Add(1)
			}
		}
	}
}
