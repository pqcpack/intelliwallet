//go:build linux

package platformlinux

import (
	"context"
	"encoding/binary"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/fswatch-agent/contracts"
	"golang.org/x/sys/unix"
)

// FanotifyCollector observes filesystem opens/permissions/directory events using Linux fanotify
// in strict monitor-only mode (always replying FAN_ALLOW immediately on perm events).
// It prefers FAN_MARK_MOUNT when permitted and falls back to recursive directory marking with
// dynamic new-directory watching, creation-to-watch race reconciliation, and mount/unmount tracking.
type FanotifyCollector struct {
	fd         int
	deadline   time.Duration
	enricher   *ProcSessionResolver
	overflows  atomic.Uint64
	queueDrops atomic.Uint64
	active     atomic.Bool

	mu          sync.Mutex
	roots       []contracts.ProtectedRootConfig
	mountMarked map[string]bool
	dirWatches  map[string]bool
	lastMounts  map[string]MountEntry
}

// NewFanotifyCollector creates a fanotify collector.
func NewFanotifyCollector(deadline time.Duration, enricher *ProcSessionResolver) *FanotifyCollector {
	if deadline <= 0 {
		deadline = 500 * time.Millisecond
	}
	return &FanotifyCollector{
		fd:          -1,
		deadline:    deadline,
		enricher:    enricher,
		mountMarked: make(map[string]bool),
		dirWatches:  make(map[string]bool),
	}
}

// Start opens the fanotify descriptor, marks mounts/trees, and reads metadata records.
func (f *FanotifyCollector) Start(ctx context.Context, roots []contracts.ProtectedRootConfig, out chan<- contracts.Event) error {
	fd, err := unix.FanotifyInit(
		unix.FAN_CLASS_CONTENT|unix.FAN_NONBLOCK|unix.FAN_CLOEXEC|unix.FAN_UNLIMITED_MARKS,
		unix.O_RDONLY|unix.O_LARGEFILE|unix.O_CLOEXEC,
	)
	if err != nil {
		return fmt.Errorf("fanotify_init (requires CAP_SYS_ADMIN): %w", err)
	}
	f.fd = fd
	f.mu.Lock()
	f.roots = append([]contracts.ProtectedRootConfig(nil), roots...)
	f.mu.Unlock()

	mask := uint64(unix.FAN_OPEN | unix.FAN_ACCESS | unix.FAN_MODIFY | unix.FAN_CLOSE_WRITE |
		unix.FAN_OPEN_PERM | unix.FAN_ACCESS_PERM | unix.FAN_ONDIR | unix.FAN_EVENT_ON_CHILD)

	for _, r := range roots {
		// Prefer mount-level marking when supported (covers nested subtrees & avoids mkdir-to-watch races).
		if err := unix.FanotifyMark(fd, unix.FAN_MARK_ADD|unix.FAN_MARK_MOUNT, mask, unix.AT_FDCWD, r.Path); err == nil {
			f.mu.Lock()
			f.mountMarked[r.Path] = true
			f.mu.Unlock()
			continue
		}
		// Fallback: mark directory tree recursively + reconcile child entries.
		if err := f.markTreeRecursive(r.Path, r.Recursive, mask); err != nil {
			_ = f.Close()
			return fmt.Errorf("fanotify_mark %s: %w", r.Path, err)
		}
	}

	if mf, err := os.Open("/proc/self/mountinfo"); err == nil {
		f.mu.Lock()
		f.lastMounts = ParseMountInfo(mf)
		f.mu.Unlock()
		_ = mf.Close()
	}

	f.active.Store(true)
	go f.readLoop(ctx, mask, out)
	go f.watchMountsLoop(ctx, mask, out)
	return nil
}

func (f *FanotifyCollector) markTreeRecursive(rootPath string, recursive bool, mask uint64) error {
	if !recursive {
		if err := unix.FanotifyMark(f.fd, unix.FAN_MARK_ADD, mask, unix.AT_FDCWD, rootPath); err != nil {
			return err
		}
		f.mu.Lock()
		f.dirWatches[rootPath] = true
		f.mu.Unlock()
		return nil
	}
	return filepath.WalkDir(rootPath, func(p string, d fs.DirEntry, err error) error {
		if err != nil || !d.IsDir() {
			return nil
		}
		if markErr := unix.FanotifyMark(f.fd, unix.FAN_MARK_ADD, mask, unix.AT_FDCWD, p); markErr == nil {
			f.mu.Lock()
			f.dirWatches[p] = true
			f.mu.Unlock()
		}
		return nil
	})
}

func (f *FanotifyCollector) reconcileNewDirectory(dirPath string, mask uint64, out chan<- contracts.Event) {
	_ = filepath.WalkDir(dirPath, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if d.IsDir() {
			f.mu.Lock()
			seen := f.dirWatches[p]
			f.mu.Unlock()
			if !seen {
				if unix.FanotifyMark(f.fd, unix.FAN_MARK_ADD, mask, unix.AT_FDCWD, p) == nil {
					f.mu.Lock()
					f.dirWatches[p] = true
					f.mu.Unlock()
				}
			}
			return nil
		}
		// Mitigate mkdir-to-watch race: emit PhaseReconciliation for files already created inside new dir.
		info, iErr := d.Info()
		if iErr != nil {
			return nil
		}
		ts := info.ModTime().UTC()
		ev := contracts.Event{
			CorrelationID:       fmt.Sprintf("fan-mkdir-race-%d-%s", ts.UnixNano(), p),
			SourceBackend:       "linux-fanotify-reconcile",
			EventPhase:          contracts.PhaseReconciliation,
			Operation:           contracts.OpFileCreate,
			ObjectType:          contracts.ObjectFile,
			CurrentPath:         p,
			Outcome:             contracts.OutcomeCompleted,
			AttemptTimestamp:    ts,
			ResultTimestamp:     &ts,
			CollectionTimestamp: time.Now().UTC(),
			ObservedDirectly:    false,
			Notes:               "reconciled entry discovered during new-directory watch attachment",
		}
		select {
		case out <- ev:
		default:
			f.queueDrops.Add(1)
		}
		return nil
	})
}

func (f *FanotifyCollector) watchMountsLoop(ctx context.Context, mask uint64, out chan<- contracts.Event) {
	t := time.NewTicker(3 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			mf, err := os.Open("/proc/self/mountinfo")
			if err != nil {
				continue
			}
			curr := ParseMountInfo(mf)
			_ = mf.Close()

			f.mu.Lock()
			prev := f.lastMounts
			var paths []string
			for _, r := range f.roots {
				paths = append(paths, r.Path)
			}
			f.lastMounts = curr
			f.mu.Unlock()

			if prev == nil {
				continue
			}
			mounted, unmounted := DetectMountChanges(prev, curr, paths)
			for _, m := range mounted {
				_ = unix.FanotifyMark(f.fd, unix.FAN_MARK_ADD|unix.FAN_MARK_MOUNT, mask, unix.AT_FDCWD, m.MountPoint)
				ev := contracts.Event{
					CorrelationID:       fmt.Sprintf("mount-%s-%d", m.MountID, time.Now().UnixNano()),
					SourceBackend:       "linux-mount-watcher",
					EventPhase:          contracts.PhaseReconciliation,
					Operation:           contracts.OpMetadataChange,
					ObjectType:          contracts.ObjectDirectory,
					CurrentPath:         m.MountPoint,
					Outcome:             contracts.OutcomeCompleted,
					AttemptTimestamp:    time.Now().UTC(),
					CollectionTimestamp: time.Now().UTC(),
					Notes:               fmt.Sprintf("filesystem mounted: fstype=%s source=%s", m.FSType, m.Source),
				}
				select {
				case out <- ev:
				default:
					f.queueDrops.Add(1)
				}
			}
			for _, u := range unmounted {
				f.overflows.Add(1) // signal coverage interruption on unmount
				ev := contracts.Event{
					CorrelationID:       fmt.Sprintf("unmount-%s-%d", u.MountID, time.Now().UnixNano()),
					SourceBackend:       "linux-mount-watcher",
					EventPhase:          contracts.PhaseReconciliation,
					Operation:           contracts.OpMetadataChange,
					ObjectType:          contracts.ObjectDirectory,
					CurrentPath:         u.MountPoint,
					Outcome:             contracts.OutcomeUnknown,
					AttemptTimestamp:    time.Now().UTC(),
					CollectionTimestamp: time.Now().UTC(),
					Notes:               fmt.Sprintf("filesystem unmounted: fstype=%s source=%s", u.FSType, u.Source),
				}
				select {
				case out <- ev:
				default:
					f.queueDrops.Add(1)
				}
			}
		}
	}
}

func (f *FanotifyCollector) readLoop(ctx context.Context, mask uint64, out chan<- contracts.Event) {
	defer f.active.Store(false)
	buf := make([]byte, 32768)
	pfd := []unix.PollFd{{Fd: int32(f.fd), Events: unix.POLLIN}}

	for {
		if ctx.Err() != nil {
			return
		}
		_, err := unix.Poll(pfd, 200)
		if err != nil {
			if err == unix.EINTR {
				continue
			}
			return
		}
		n, err := unix.Read(f.fd, buf)
		if err != nil {
			if err == unix.EAGAIN || err == unix.EWOULDBLOCK || err == unix.EINTR {
				continue
			}
			return
		}
		if n <= 0 {
			continue
		}
		frames, err := DecodeFanotifyBuffer(buf[:n])
		if err != nil {
			continue
		}
		now := time.Now().UTC()
		for _, frame := range frames {
			if frame.Overflow {
				f.overflows.Add(1)
				continue
			}
			// Always answer permission events BEFORE path resolution / enrichment to stay within deadline.
			if frame.RequiresPerm && frame.Meta.FD >= 0 {
				f.respondAllow(frame.Meta.FD)
			}
			resolved := ""
			if frame.Meta.FD >= 0 {
				resolved, _ = os.Readlink(fmt.Sprintf("/proc/self/fd/%d", frame.Meta.FD))
				_ = unix.Close(int(frame.Meta.FD))
			}
			if resolved != "" && frame.Meta.Mask&fanOnDir != 0 && frame.Meta.Mask&fanCreate != 0 {
				f.reconcileNewDirectory(resolved, mask, out)
			}
			ev := FanotifyFrameToEvent(frame, resolved, now)
			if f.enricher != nil {
				f.enricher.EnrichEvent(&ev)
			}
			if !f.matchesProtected(resolved) {
				continue
			}
			select {
			case out <- ev:
			default:
				f.queueDrops.Add(1)
			}
		}
	}
}

func (f *FanotifyCollector) matchesProtected(p string) bool {
	if p == "" {
		return true
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, r := range f.roots {
		clean := strings.TrimRight(r.Path, "/")
		if p == clean || strings.HasPrefix(p, clean+"/") {
			return true
		}
	}
	return len(f.roots) == 0
}

func (f *FanotifyCollector) respondAllow(eventFD int32) {
	var resp [8]byte
	binary.LittleEndian.PutUint32(resp[0:4], uint32(eventFD))
	binary.LittleEndian.PutUint32(resp[4:8], fanAllowResponse)
	_, _ = unix.Write(f.fd, resp[:])
}

// Overflows returns FAN_Q_OVERFLOW and unmount counts observed.
func (f *FanotifyCollector) Overflows() uint64 { return f.overflows.Load() }

// QueueDrops returns userspace handoff drops.
func (f *FanotifyCollector) QueueDrops() uint64 { return f.queueDrops.Load() }

// Active reports whether the fanotify reader loop is running.
func (f *FanotifyCollector) Active() bool { return f.active.Load() }

// Close closes the fanotify file descriptor.
func (f *FanotifyCollector) Close() error {
	f.active.Store(false)
	if f.fd >= 0 {
		err := unix.Close(f.fd)
		f.fd = -1
		return err
	}
	return nil
}
