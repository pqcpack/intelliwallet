//go:build linux

package platformlinux

import (
	"context"
	"errors"
	"fmt"
	"os"
	"sync/atomic"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/ringbuf"
	"github.com/fswatch-agent/contracts"
)

// EBPFCollector loads the compiled CO-RE BPF ELF object and streams ringbuf events.
type EBPFCollector struct {
	objPath     string
	coll        *ebpf.Collection
	links       []link.Link
	reader      *ringbuf.Reader
	enricher    *ProcSessionResolver
	bootBase    time.Time
	nativeDrops atomic.Uint64
	queueDrops  atomic.Uint64
	active      atomic.Bool
}

// NewEBPFCollector builds an eBPF CO-RE collector pointing at objPath.
func NewEBPFCollector(objPath string, enricher *ProcSessionResolver) *EBPFCollector {
	return &EBPFCollector{
		objPath:  objPath,
		enricher: enricher,
		bootBase: detectLinuxBootTime(),
	}
}

// Available reports whether the compiled ELF object exists on disk.
func (c *EBPFCollector) Available() bool {
	if c.objPath == "" {
		return false
	}
	st, err := os.Stat(c.objPath)
	return err == nil && !st.IsDir()
}

// Start loads the CO-RE eBPF spec, attaches LSM & tracepoint programs, and reads ringbuf events.
func (c *EBPFCollector) Start(ctx context.Context, out chan<- contracts.Event) error {
	spec, err := ebpf.LoadCollectionSpec(c.objPath)
	if err != nil {
		return fmt.Errorf("load ebpf spec %s: %w", c.objPath, err)
	}
	coll, err := ebpf.NewCollection(spec)
	if err != nil {
		return fmt.Errorf("create ebpf collection (requires CAP_BPF/CAP_SYS_ADMIN): %w", err)
	}
	c.coll = coll

	lsmProgs := []string{
		"fswatch_lsm_file_open",
		"fswatch_lsm_inode_permission",
		"fswatch_lsm_path_unlink",
		"fswatch_lsm_path_rmdir",
		"fswatch_lsm_path_rename",
		"fswatch_lsm_path_mkdir",
		"fswatch_lsm_path_symlink",
		"fswatch_lsm_path_link",
		"fswatch_lsm_path_truncate",
		"fswatch_lsm_inode_setattr",
		"fswatch_lsm_inode_setxattr",
		"fswatch_lsm_mmap_file",
		"fswatch_lsm_bprm_check",
	}
	for _, name := range lsmProgs {
		if prog, ok := coll.Programs[name]; ok {
			lk, err := link.AttachLSM(link.LSMOptions{Program: prog})
			if err != nil {
				_ = c.Close()
				return fmt.Errorf("attach lsm %s: %w", name, err)
			}
			c.links = append(c.links, lk)
		}
	}

	tpSpecs := []struct {
		name  string
		group string
		event string
	}{
		{"tp_enter_openat", "syscalls", "sys_enter_openat"},
		{"tp_exit_openat", "syscalls", "sys_exit_openat"},
	}
	for _, tp := range tpSpecs {
		if prog, ok := coll.Programs[tp.name]; ok {
			lk, err := link.Tracepoint(tp.group, tp.event, prog, nil)
			if err != nil {
				_ = c.Close()
				return fmt.Errorf("attach tracepoint %s/%s: %w", tp.group, tp.event, err)
			}
			c.links = append(c.links, lk)
		}
	}

	rbMap, ok := coll.Maps["events"]
	if !ok {
		_ = c.Close()
		return errors.New("ebpf object missing ringbuf map 'events'")
	}
	rd, err := ringbuf.NewReader(rbMap)
	if err != nil {
		_ = c.Close()
		return fmt.Errorf("open ringbuf reader: %w", err)
	}
	c.reader = rd
	c.active.Store(true)

	go c.readLoop(ctx, out)
	return nil
}

func (c *EBPFCollector) readLoop(ctx context.Context, out chan<- contracts.Event) {
	defer c.active.Store(false)
	for {
		if ctx.Err() != nil {
			return
		}
		rec, err := c.reader.Read()
		if err != nil {
			if errors.Is(err, ringbuf.ErrClosed) || ctx.Err() != nil {
				return
			}
			continue
		}
		decoded, err := DecodeEBPFRecord(rec.RawSample)
		if err != nil {
			continue
		}
		ev := decoded.ToContractEvent(time.Now().UTC(), c.bootBase)
		if c.enricher != nil {
			c.enricher.EnrichEvent(&ev)
		}
		select {
		case out <- ev:
		default:
			c.queueDrops.Add(1)
		}
		c.syncDropCounter()
	}
}

func (c *EBPFCollector) syncDropCounter() {
	if c.coll == nil {
		return
	}
	m, ok := c.coll.Maps["dropped_events"]
	if !ok {
		return
	}
	var perCPU []uint64
	if err := m.Lookup(uint32(0), &perCPU); err == nil {
		var sum uint64
		for _, v := range perCPU {
			sum += v
		}
		c.nativeDrops.Store(sum)
	}
}

// NativeDrops returns dropped sample counts reported by the eBPF ringbuf map.
func (c *EBPFCollector) NativeDrops() uint64 {
	c.syncDropCounter()
	return c.nativeDrops.Load()
}

// QueueDrops returns userspace handoff drops.
func (c *EBPFCollector) QueueDrops() uint64 {
	return c.queueDrops.Load()
}

// Active reports whether the ringbuf loop is active.
func (c *EBPFCollector) Active() bool {
	return c.active.Load()
}

// Close releases ringbuf reader, links, and collection.
func (c *EBPFCollector) Close() error {
	if c.reader != nil {
		_ = c.reader.Close()
	}
	for _, lk := range c.links {
		_ = lk.Close()
	}
	c.links = nil
	if c.coll != nil {
		c.coll.Close()
		c.coll = nil
	}
	c.active.Store(false)
	return nil
}
