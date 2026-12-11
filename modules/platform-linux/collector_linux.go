//go:build linux

package platformlinux

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/fswatch-agent/contracts"
)

// Collector combines Linux eBPF CO-RE/LSM, fanotify, and Linux Audit collectors into
// one contracts.EventSource implementation. It strictly reports degraded health when
// required kernel artifacts or capabilities are unavailable.
type Collector struct {
	cfg      contracts.LinuxPlatformConfig
	resolver *ProcSessionResolver
	ebpf     *EBPFCollector
	fanotify *FanotifyCollector

	mu         sync.Mutex
	started    bool
	runCtx     context.Context
	cancel     context.CancelFunc
	out        chan<- contracts.Event
	lastErr    string
	activeBack []string
	gaps       []contracts.MonitoringGap
	auditDrops atomic.Uint64
	lastEvent  atomic.Value // time.Time
}

// NewCollector builds the Linux monitoring collector from shared config.
func NewCollector(cfg contracts.AgentConfig) (contracts.EventSource, error) {
	lcfg := cfg.Platform.Linux
	res := NewProcSessionResolver()
	return &Collector{
		cfg:      lcfg,
		resolver: res,
		ebpf:     NewEBPFCollector(lcfg.EBPFObjectPath, res),
		fanotify: NewFanotifyCollector(lcfg.FanotifyDeadline.Duration, res),
	}, nil
}

func (c *Collector) Name() string { return "platform-linux" }

func (c *Collector) Capabilities() contracts.PlatformCapabilities {
	hasObj := c.ebpf != nil && c.ebpf.Available()
	return contracts.PlatformCapabilities{
		OS:                         "linux",
		BackendName:                "linux-ebpf-fanotify-audit",
		PreOperationAttempts:       true,
		PostOperationResults:       true,
		DirectoryListingAttempts:   true,
		ExecutionAttempts:          true,
		PermissionChangeAttempts:   true,
		RemoteSessionCorrelation:   true,
		ReconciliationSource:       "linux-audit-log",
		SupportedOperations:        contracts.AllOperations(),
		NativeArtifactCompiled:     hasObj,
		RequiresElevatedPrivileges: true,
		KnownLimitations: []string{
			"eBPF LSM requires kernel CONFIG_BPF_LSM=y, lsm=...,bpf boot parameter, and CAP_BPF/CAP_SYS_ADMIN",
			"fanotify permission/FID monitoring requires CAP_SYS_ADMIN and local mount support",
			"Linux Audit tailing requires auditd rules and CAP_DAC_READ_SEARCH or CAP_AUDIT_READ",
		},
	}
}

func (c *Collector) Start(ctx context.Context, roots []contracts.ProtectedRootConfig, out chan<- contracts.Event) error {
	runCtx, cancel := context.WithCancel(ctx)

	c.mu.Lock()
	c.runCtx = runCtx
	c.cancel = cancel
	c.out = out
	c.started = true
	c.activeBack = nil
	c.lastErr = ""
	c.mu.Unlock()

	var errs []string
	var active []string

	if c.cfg.EnableEBPF {
		if !c.ebpf.Available() {
			errs = append(errs, fmt.Sprintf("eBPF object missing at %s (compile ebpf/fswatch.bpf.o with clang)", c.cfg.EBPFObjectPath))
		} else if err := c.ebpf.Start(runCtx, out); err != nil {
			errs = append(errs, err.Error())
		} else {
			active = append(active, "ebpf")
		}
	}

	if c.cfg.EnableFanotify {
		if err := c.fanotify.Start(runCtx, roots, out); err != nil {
			errs = append(errs, err.Error())
		} else {
			active = append(active, "fanotify")
		}
	}

	if c.cfg.EnableAuditLog && c.cfg.AuditLogPath != "" {
		if f, err := os.Open(c.cfg.AuditLogPath); err != nil {
			errs = append(errs, fmt.Sprintf("audit log %s: %v", c.cfg.AuditLogPath, err))
		} else {
			_ = f.Close()
			active = append(active, "audit")
			go c.tailAuditLog(runCtx, c.cfg.AuditLogPath, out)
		}
	}

	c.mu.Lock()
	c.activeBack = active
	c.lastErr = strings.Join(errs, "; ")
	if len(active) == 0 {
		c.gaps = append(c.gaps, contracts.MonitoringGap{
			GapID:     fmt.Sprintf("linux-init-%d", time.Now().UnixNano()),
			Backend:   c.Name(),
			Reason:    "no native Linux collector active: " + c.lastErr,
			StartedAt: time.Now().UTC(),
		})
	}
	c.mu.Unlock()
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
	if c.ebpf != nil {
		_ = c.ebpf.Close()
	}
	if c.fanotify != nil {
		_ = c.fanotify.Close()
	}
	return nil
}

func (c *Collector) Health() contracts.HealthStatus {
	c.mu.Lock()
	defer c.mu.Unlock()

	var nativeLost, qDrops uint64
	if c.ebpf != nil {
		nativeLost += c.ebpf.NativeDrops()
		qDrops += c.ebpf.QueueDrops()
	}
	if c.fanotify != nil {
		nativeLost += c.fanotify.Overflows()
		qDrops += c.fanotify.QueueDrops()
	}
	qDrops += c.auditDrops.Load()

	if !c.started {
		return contracts.HealthStatus{
			State:           contracts.HealthStopped,
			Backend:         c.Name(),
			Connected:       false,
			LastHeartbeatAt: time.Now().UTC(),
		}
	}

	if len(c.activeBack) == 0 {
		return contracts.HealthStatus{
			State:            contracts.HealthDegraded,
			Backend:          c.Name(),
			Message:          c.lastErr,
			Connected:        false,
			DroppedEvents:    qDrops,
			NativeLostEvents: nativeLost,
			LastHeartbeatAt:  time.Now().UTC(),
			ActiveGap:        true,
		}
	}

	state := contracts.HealthHealthy
	activeGap := false
	if nativeLost > 0 || qDrops > 0 || c.lastErr != "" {
		state = contracts.HealthDegraded
		if nativeLost > 0 {
			activeGap = true
		}
	}
	return contracts.HealthStatus{
		State:            state,
		Backend:          c.Name(),
		Message:          fmt.Sprintf("active=%v; warnings=%s", c.activeBack, c.lastErr),
		Connected:        true,
		DroppedEvents:    qDrops,
		NativeLostEvents: nativeLost,
		LastHeartbeatAt:  time.Now().UTC(),
		ActiveGap:        activeGap,
	}
}

// Reconcile parses Linux Audit records since `since` to recover missed events during gaps.
func (c *Collector) Reconcile(ctx context.Context, since time.Time, _ []contracts.ProtectedRootConfig, out chan<- contracts.Event) (int, error) {
	if c.cfg.AuditLogPath == "" {
		return 0, nil
	}
	f, err := os.Open(c.cfg.AuditLogPath)
	if err != nil {
		return 0, err
	}
	defer f.Close()

	parser := NewAuditParser()
	events, err := parser.ParseReader(f)
	if err != nil {
		return 0, err
	}
	sent := 0
	for _, ev := range events {
		if ctx.Err() != nil {
			break
		}
		if !ev.AttemptTimestamp.Before(since) {
			ev.EventPhase = contracts.PhaseReconciliation
			ev.ObservedDirectly = false
			c.resolver.EnrichEvent(&ev)
			select {
			case out <- ev:
				sent++
			default:
				c.auditDrops.Add(1)
			}
		}
	}
	return sent, nil
}

func (c *Collector) Gaps() []contracts.MonitoringGap {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make([]contracts.MonitoringGap, len(c.gaps))
	copy(out, c.gaps)
	return out
}

// ReloadRoots applies updated protected paths dynamically without dropping coverage.
// It initializes and attaches the replacement fanotify watcher BEFORE closing the old one so
// active monitoring continues uninterrupted on failure or during transition.
func (c *Collector) ReloadRoots(_ context.Context, roots []contracts.ProtectedRootConfig) error {
	c.mu.Lock()
	runCtx := c.runCtx
	out := c.out
	oldFan := c.fanotify
	c.mu.Unlock()

	if oldFan != nil && oldFan.Active() && runCtx != nil && out != nil && c.cfg.EnableFanotify {
		nextFan := NewFanotifyCollector(c.cfg.FanotifyDeadline.Duration, c.resolver)
		if err := nextFan.Start(runCtx, roots, out); err != nil {
			// Preserve existing watcher cleanly on error.
			return err
		}
		c.mu.Lock()
		c.fanotify = nextFan
		c.mu.Unlock()
		_ = oldFan.Close()
	}
	return nil
}

func (c *Collector) tailAuditLog(ctx context.Context, auditPath string, out chan<- contracts.Event) {
	f, err := os.Open(auditPath)
	if err != nil {
		return
	}
	defer f.Close()
	_, _ = f.Seek(0, io.SeekEnd)

	poll := c.cfg.WatchAuditPollEvery.Duration
	if poll <= 0 {
		poll = 2 * time.Second
	}
	parser := NewAuditParser()
	rd := bufio.NewReader(f)

	for {
		if ctx.Err() != nil {
			return
		}
		line, err := rd.ReadString('\n')
		if len(line) > 0 {
			parser.FeedLine(line)
			if strings.HasPrefix(line, "type=EOE") || strings.HasPrefix(line, "type=PROCTITLE") {
				for _, ev := range parser.Flush() {
					c.resolver.EnrichEvent(&ev)
					select {
					case out <- ev:
					default:
						c.auditDrops.Add(1)
					}
				}
			}
			continue
		}
		if err != nil {
			for _, ev := range parser.Flush() {
				c.resolver.EnrichEvent(&ev)
				select {
				case out <- ev:
				default:
					c.auditDrops.Add(1)
				}
			}
			timer := time.NewTimer(poll)
			select {
			case <-ctx.Done():
				timer.Stop()
				return
			case <-timer.C:
			}
		}
	}
}
