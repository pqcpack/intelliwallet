//go:build windows

package platformwindows

import (
	"context"
	"encoding/binary"
	"fmt"
	"sync"
	"sync/atomic"
	"time"
	"unsafe"

	"github.com/fswatch-agent/contracts"
	"golang.org/x/sys/windows"
)

var (
	fltlibDLL                          = windows.NewLazySystemDLL("fltlib.dll")
	procFilterConnectCommunicationPort = fltlibDLL.NewProc("FilterConnectCommunicationPort")
	procFilterGetMessage               = fltlibDLL.NewProc("FilterGetMessage")
	procFilterSendMessage              = fltlibDLL.NewProc("FilterSendMessage")
)

const (
	// FILTER_MESSAGE_HEADER is 16 bytes on 64-bit Windows (ULONG ReplyLength + ULONGLONG MessageId, padded to 16).
	filterMessageHeaderSize = 16
	cmdGetHealth            = 1
)

type filterCmdRequest struct {
	Command  uint32
	Reserved uint32
}

// FilterPortClient maintains an authenticated connection to the native Windows Minifilter
// communication port, with bounded buffering, health polling, and automatic reconnect.
type FilterPortClient struct {
	portName   string
	reconnect  time.Duration
	heartbeat  time.Duration
	volMap     *VolumeMapper
	attrCache  *AttributionCache
	procLookup *WinProcessResolver

	mu          sync.Mutex
	portHandle  windows.Handle
	connected   atomic.Bool
	lastErr     string
	lastEventAt atomic.Int64
	nativeLost  atomic.Uint64
	queueDrops  atomic.Uint64
	lastHealth  HealthReply
	policyVer   uint32
	activeRoots []contracts.ProtectedRootConfig
}

// NewFilterPortClient creates a Filter Manager communication port client.
func NewFilterPortClient(cfg contracts.WindowsPlatformConfig, vm *VolumeMapper, attr *AttributionCache, pr *WinProcessResolver) *FilterPortClient {
	rec := cfg.ReconnectInterval.Duration
	if rec <= 0 {
		rec = 2 * time.Second
	}
	hb := cfg.DriverHeartbeat.Duration
	if hb <= 0 {
		hb = 5 * time.Second
	}
	return &FilterPortClient{
		portName:   cfg.DriverPortName,
		reconnect:  rec,
		heartbeat:  hb,
		volMap:     vm,
		attrCache:  attr,
		procLookup: pr,
	}
}

// Run maintains connection, reads Minifilter messages, and queries driver health until ctx cancels.
func (c *FilterPortClient) Run(ctx context.Context, out chan<- contracts.Event) {
	go c.healthLoop(ctx)

	msgBuf := make([]byte, filterMessageHeaderSize+WireEventSize)
	for {
		if ctx.Err() != nil {
			c.closeHandle()
			return
		}
		h, err := c.ensureConnected()
		if err != nil {
			c.setDisconnected(err.Error())
			timer := time.NewTimer(c.reconnect)
			select {
			case <-ctx.Done():
				timer.Stop()
				return
			case <-timer.C:
			}
			continue
		}

		r1, _, callErr := procFilterGetMessage.Call(
			uintptr(h),
			uintptr(unsafe.Pointer(&msgBuf[0])),
			uintptr(len(msgBuf)),
			0,
		)
		hr := int32(r1)
		if hr < 0 {
			c.setDisconnected(fmt.Sprintf("FilterGetMessage hr=0x%08X err=%v", uint32(hr), callErr))
			c.closeHandle()
			continue
		}

		wire, err := DecodeWireEvent(msgBuf[filterMessageHeaderSize:])
		if err != nil {
			continue
		}
		ev := wire.ToContractEvent(c.volMap)
		if c.procLookup != nil {
			c.procLookup.Enrich(&ev)
		}
		if c.attrCache != nil {
			c.attrCache.EnrichEvent(&ev, wire.Flags)
		}
		c.lastEventAt.Store(time.Now().UTC().UnixNano())

		select {
		case out <- ev:
		default:
			c.queueDrops.Add(1)
		}
	}
}

func (c *FilterPortClient) ensureConnected() (windows.Handle, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.portHandle != 0 && c.portHandle != windows.InvalidHandle {
		return c.portHandle, nil
	}
	pUTF16, err := windows.UTF16PtrFromString(c.portName)
	if err != nil {
		return 0, err
	}
	var handle windows.Handle
	r1, _, callErr := procFilterConnectCommunicationPort.Call(
		uintptr(unsafe.Pointer(pUTF16)),
		0,
		0,
		0,
		0,
		uintptr(unsafe.Pointer(&handle)),
	)
	hr := int32(r1)
	if hr < 0 {
		return 0, fmt.Errorf("FilterConnectCommunicationPort(%s) failed hr=0x%08X (%v)", c.portName, uint32(hr), callErr)
	}
	c.portHandle = handle
	c.connected.Store(true)
	c.lastErr = ""
	rootsCopy := append([]contracts.ProtectedRootConfig(nil), c.activeRoots...)
	c.policyVer++
	ver := c.policyVer
	if len(rootsCopy) > 0 {
		if pkt, perr := BuildWindowsPolicyPacket(rootsCopy, ver); perr == nil && len(pkt) > 0 {
			var ret uint32
			_, _, _ = procFilterSendMessage.Call(
				uintptr(handle),
				uintptr(unsafe.Pointer(&pkt[0])),
				uintptr(len(pkt)),
				0,
				0,
				uintptr(unsafe.Pointer(&ret)),
			)
		}
	}
	return handle, nil
}

// UpdatePolicy validates and sends live Minifilter root + IRP callback bitmask updates over the port.
func (c *FilterPortClient) UpdatePolicy(roots []contracts.ProtectedRootConfig) error {
	c.mu.Lock()
	c.activeRoots = append([]contracts.ProtectedRootConfig(nil), roots...)
	c.policyVer++
	ver := c.policyVer
	h := c.portHandle
	c.mu.Unlock()

	pkt, err := BuildWindowsPolicyPacket(roots, ver)
	if err != nil {
		return err
	}
	if h == 0 || h == windows.InvalidHandle {
		// Policy cached in activeRoots and applied automatically upon driver connect.
		return nil
	}
	var ret uint32
	r1, _, callErr := procFilterSendMessage.Call(
		uintptr(h),
		uintptr(unsafe.Pointer(&pkt[0])),
		uintptr(len(pkt)),
		0,
		0,
		uintptr(unsafe.Pointer(&ret)),
	)
	if int32(r1) < 0 {
		return fmt.Errorf("FilterSendMessage(FSW_CMD_SET_POLICY) failed hr=0x%08X (%v)", uint32(int32(r1)), callErr)
	}
	return nil
}

func (c *FilterPortClient) healthLoop(ctx context.Context) {
	t := time.NewTicker(c.heartbeat)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			c.pollDriverHealth()
		}
	}
}

func (c *FilterPortClient) pollDriverHealth() {
	c.mu.Lock()
	h := c.portHandle
	c.mu.Unlock()
	if h == 0 || h == windows.InvalidHandle {
		return
	}
	req := filterCmdRequest{Command: cmdGetHealth}
	var replyBuf [32]byte
	var retBytes uint32
	r1, _, _ := procFilterSendMessage.Call(
		uintptr(h),
		uintptr(unsafe.Pointer(&req)),
		uintptr(unsafe.Sizeof(req)),
		uintptr(unsafe.Pointer(&replyBuf[0])),
		uintptr(len(replyBuf)),
		uintptr(unsafe.Pointer(&retBytes)),
	)
	if int32(r1) < 0 {
		c.setDisconnected(fmt.Sprintf("driver health query failed hr=0x%08X", uint32(int32(r1))))
		c.closeHandle()
		return
	}
	if int(retBytes) >= 32 {
		hr := HealthReply{
			EmittedEvents:   binary.LittleEndian.Uint64(replyBuf[0:8]),
			DroppedEvents:   binary.LittleEndian.Uint64(replyBuf[8:16]),
			QueueDepth:      binary.LittleEndian.Uint32(replyBuf[16:20]),
			QueueCapacity:   binary.LittleEndian.Uint32(replyBuf[20:24]),
			ClientConnected: binary.LittleEndian.Uint32(replyBuf[24:28]),
			ActiveInstances: binary.LittleEndian.Uint32(replyBuf[28:32]),
		}
		c.nativeLost.Store(hr.DroppedEvents)
		c.mu.Lock()
		c.lastHealth = hr
		c.mu.Unlock()
	}
}

func (c *FilterPortClient) setDisconnected(msg string) {
	c.connected.Store(false)
	c.mu.Lock()
	c.lastErr = msg
	c.mu.Unlock()
}

func (c *FilterPortClient) closeHandle() {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.portHandle != 0 && c.portHandle != windows.InvalidHandle {
		_ = windows.CloseHandle(c.portHandle)
	}
	c.portHandle = 0
	c.connected.Store(false)
}

// Health returns current Minifilter port connectivity and event loss telemetry.
func (c *FilterPortClient) Health() (connected bool, errMsg string, queueDrops, nativeLost uint64, reply HealthReply, lastEv time.Time) {
	c.mu.Lock()
	errMsg = c.lastErr
	reply = c.lastHealth
	c.mu.Unlock()
	connected = c.connected.Load()
	queueDrops = c.queueDrops.Load()
	nativeLost = c.nativeLost.Load()
	if ns := c.lastEventAt.Load(); ns > 0 {
		lastEv = time.Unix(0, ns).UTC()
	}
	return
}
