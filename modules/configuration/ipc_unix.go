//go:build linux || darwin

package configuration

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/fswatch-agent/contracts"
)

// IPCServer listens on a 0600-restricted Unix domain socket on Linux and macOS.
type IPCServer struct {
	addr    string
	token   string
	handler IPCHandler
	mu      sync.Mutex
	ln      net.Listener
}

// NewIPCServer creates an authenticated Unix domain socket IPC server.
func NewIPCServer(addr, token string, handler IPCHandler) *IPCServer {
	return &IPCServer{addr: addr, token: token, handler: handler}
}

// Start binds the Unix socket with 0600 permissions and serves requests until ctx cancels.
func (s *IPCServer) Start(ctx context.Context) error {
	if dir := filepath.Dir(s.addr); dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o750); err != nil {
			return err
		}
	}
	_ = os.Remove(s.addr)
	ln, err := net.Listen("unix", s.addr)
	if err != nil {
		return fmt.Errorf("listen unix IPC %s: %w", s.addr, err)
	}
	if err := os.Chmod(s.addr, 0o600); err != nil {
		_ = ln.Close()
		return err
	}
	s.mu.Lock()
	s.ln = ln
	s.mu.Unlock()

	go func() {
		<-ctx.Done()
		_ = s.Close()
	}()

	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go s.serveConn(ctx, conn)
		}
	}()
	return nil
}

func (s *IPCServer) serveConn(ctx context.Context, conn net.Conn) {
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(15 * time.Second))
	raw, err := readIPCFrame(conn)
	if err != nil {
		return
	}
	resp := handleAuthenticatedRequest(ctx, s.token, raw, s.handler)
	_ = writeIPCFrame(conn, resp)
}

// Close closes the listener and removes the socket file.
func (s *IPCServer) Close() error {
	s.mu.Lock()
	ln := s.ln
	s.ln = nil
	s.mu.Unlock()
	if ln != nil {
		err := ln.Close()
		_ = os.Remove(s.addr)
		return err
	}
	return nil
}

// IPCClient connects to the privileged service's Unix domain socket.
type IPCClient struct {
	addr string
}

// NewIPCClient creates a local IPC client.
func NewIPCClient(addr string) *IPCClient {
	return &IPCClient{addr: addr}
}

// Call executes one authenticated ControlRequest over the local Unix socket.
func (c *IPCClient) Call(ctx context.Context, req contracts.ControlRequest) (contracts.ControlResponse, error) {
	var resp contracts.ControlResponse
	d := net.Dialer{Timeout: 3 * time.Second}
	conn, err := d.DialContext(ctx, "unix", c.addr)
	if err != nil {
		return resp, fmt.Errorf("dial service IPC %s: %w", c.addr, err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))

	rawReq, err := json.Marshal(req)
	if err != nil {
		return resp, err
	}
	if err := writeIPCFrame(conn, rawReq); err != nil {
		return resp, err
	}
	rawResp, err := readIPCFrame(conn)
	if err != nil {
		return resp, err
	}
	if err := json.Unmarshal(rawResp, &resp); err != nil {
		return resp, errors.New("corrupt IPC response")
	}
	return resp, nil
}
