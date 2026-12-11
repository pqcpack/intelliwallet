//go:build windows

package configuration

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sync"
	"time"
	"unsafe"

	"github.com/fswatch-agent/contracts"
	"golang.org/x/sys/windows"
)

const (
	pipeAccessDuplex    = 0x00000003
	pipeTypeByte        = 0x00000000
	pipeReadModeByte    = 0x00000000
	pipeWait            = 0x00000000
	pipeUnlimitedInst   = 64
	pipeBufferSize      = 65536
	pipeClientWaitError = windows.ERROR_PIPE_BUSY
)

// IPCServer listens on a SYSTEM/Administrators-secured Windows Named Pipe.
type IPCServer struct {
	addr    string
	token   string
	handler IPCHandler
	mu      sync.Mutex
	closed  bool
}

// NewIPCServer creates an authenticated Windows Named Pipe server.
func NewIPCServer(addr, token string, handler IPCHandler) *IPCServer {
	return &IPCServer{addr: addr, token: token, handler: handler}
}

// Start creates named pipe instances with DACL restricted to SYSTEM and Builtin Administrators.
func (s *IPCServer) Start(ctx context.Context) error {
	// Restrict pipe access strictly to LocalSystem (SY) and Builtin Administrators (BA).
	sd, err := windows.SecurityDescriptorFromString("D:P(A;;GA;;;SY)(A;;GA;;;BA)")
	if err != nil {
		return fmt.Errorf("build named pipe SDDL: %w", err)
	}
	sa := &windows.SecurityAttributes{
		Length:             uint32(unsafe.Sizeof(windows.SecurityAttributes{})),
		SecurityDescriptor: sd,
		InheritHandle:      0,
	}
	nameU16, err := windows.UTF16PtrFromString(s.addr)
	if err != nil {
		return err
	}

	go func() {
		for {
			s.mu.Lock()
			closed := s.closed || ctx.Err() != nil
			s.mu.Unlock()
			if closed {
				return
			}
			h, err := windows.CreateNamedPipe(
				nameU16,
				pipeAccessDuplex,
				pipeTypeByte|pipeReadModeByte|pipeWait,
				pipeUnlimitedInst,
				pipeBufferSize,
				pipeBufferSize,
				5000,
				sa,
			)
			if err != nil || h == windows.InvalidHandle {
				time.Sleep(100 * time.Millisecond)
				continue
			}
			err = windows.ConnectNamedPipe(h, nil)
			if err != nil && !errors.Is(err, windows.ERROR_PIPE_CONNECTED) {
				_ = windows.CloseHandle(h)
				continue
			}
			go s.servePipe(ctx, h)
		}
	}()
	return nil
}

func (s *IPCServer) servePipe(ctx context.Context, h windows.Handle) {
	defer func() {
		_ = windows.DisconnectNamedPipe(h)
		_ = windows.CloseHandle(h)
	}()
	rw := &pipeReadWriter{h: h}
	raw, err := readIPCFrame(rw)
	if err != nil {
		return
	}
	resp := handleAuthenticatedRequest(ctx, s.token, raw, s.handler)
	_ = writeIPCFrame(rw, resp)
}

// Close marks the named pipe server stopped.
func (s *IPCServer) Close() error {
	s.mu.Lock()
	s.closed = true
	s.mu.Unlock()
	return nil
}

// IPCClient connects to the privileged Windows service named pipe.
type IPCClient struct {
	addr string
}

// NewIPCClient creates a Windows named pipe IPC client.
func NewIPCClient(addr string) *IPCClient {
	return &IPCClient{addr: addr}
}

// Call sends one authenticated ControlRequest over the secured Windows named pipe.
func (c *IPCClient) Call(ctx context.Context, req contracts.ControlRequest) (contracts.ControlResponse, error) {
	var resp contracts.ControlResponse
	pU16, err := windows.UTF16PtrFromString(c.addr)
	if err != nil {
		return resp, err
	}
	var h windows.Handle
	deadline := time.Now().Add(5 * time.Second)
	for {
		if ctx.Err() != nil {
			return resp, ctx.Err()
		}
		h, err = windows.CreateFile(pU16, windows.GENERIC_READ|windows.GENERIC_WRITE, 0, nil, windows.OPEN_EXISTING, 0, 0)
		if err == nil {
			break
		}
		if time.Now().After(deadline) {
			return resp, fmt.Errorf("connect named pipe %s: %w", c.addr, err)
		}
		time.Sleep(50 * time.Millisecond)
	}
	defer windows.CloseHandle(h)

	rw := &pipeReadWriter{h: h}
	rawReq, err := json.Marshal(req)
	if err != nil {
		return resp, err
	}
	if err := writeIPCFrame(rw, rawReq); err != nil {
		return resp, err
	}
	rawResp, err := readIPCFrame(rw)
	if err != nil {
		return resp, err
	}
	if err := json.Unmarshal(rawResp, &resp); err != nil {
		return resp, errors.New("corrupt IPC response")
	}
	return resp, nil
}

type pipeReadWriter struct {
	h windows.Handle
}

func (p *pipeReadWriter) Read(b []byte) (int, error) {
	var n uint32
	err := windows.ReadFile(p.h, b, &n, nil)
	if n == 0 && err == nil {
		return 0, io.EOF
	}
	return int(n), err
}

func (p *pipeReadWriter) Write(b []byte) (int, error) {
	var n uint32
	err := windows.WriteFile(p.h, b, &n, nil)
	return int(n), err
}
