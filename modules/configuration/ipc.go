package configuration

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/fswatch-agent/contracts"
)

const maxIPCFrameBytes = 8 * 1024 * 1024

// DefaultIPCAddress returns the OS-appropriate local IPC endpoint for stateDir.
func DefaultIPCAddress(stateDir string) string {
	if runtime.GOOS == "windows" {
		return `\\.\pipe\fswatch-agent-control`
	}
	if strings.TrimSpace(stateDir) == "" {
		stateDir = "./data"
	}
	return filepath.Join(stateDir, "fswatch.sock")
}

// EnsureIPCToken loads or generates a 256-bit local IPC authentication token with 0600 permissions.
func EnsureIPCToken(stateDir string) (string, error) {
	if strings.TrimSpace(stateDir) == "" {
		stateDir = "./data"
	}
	if err := os.MkdirAll(stateDir, 0o750); err != nil {
		return "", err
	}
	tokPath := filepath.Join(stateDir, "ipc.token")
	if raw, err := os.ReadFile(tokPath); err == nil {
		tok := strings.TrimSpace(string(raw))
		if len(tok) >= 32 {
			return tok, nil
		}
	}
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	tok := hex.EncodeToString(buf)
	if err := os.WriteFile(tokPath, []byte(tok+"\n"), 0o600); err != nil {
		return "", err
	}
	return tok, nil
}

// EnsureSetupToken creates or reads a one-time first-run administrator setup token stored 0600 in stateDir.
func EnsureSetupToken(stateDir string) (string, error) {
	if strings.TrimSpace(stateDir) == "" {
		stateDir = "./data"
	}
	if err := os.MkdirAll(stateDir, 0o750); err != nil {
		return "", err
	}
	tokPath := filepath.Join(stateDir, "setup.token")
	if raw, err := os.ReadFile(tokPath); err == nil {
		tok := strings.TrimSpace(string(raw))
		if len(tok) >= 24 {
			return tok, nil
		}
	}
	buf := make([]byte, 24)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	tok := hex.EncodeToString(buf)
	if err := os.WriteFile(tokPath, []byte(tok+"\n"), 0o600); err != nil {
		return "", err
	}
	return tok, nil
}

// VerifySetupToken compares candidate against <stateDir>/setup.token in constant time.
func VerifySetupToken(stateDir, candidate string) bool {
	if strings.TrimSpace(stateDir) == "" {
		stateDir = "./data"
	}
	raw, err := os.ReadFile(filepath.Join(stateDir, "setup.token"))
	if err != nil {
		return false
	}
	expected := strings.TrimSpace(string(raw))
	cand := strings.TrimSpace(candidate)
	if len(expected) < 24 || len(cand) != len(expected) {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(cand), []byte(expected)) == 1
}

// ConsumeSetupToken deletes the one-time setup token after administrator creation.
func ConsumeSetupToken(stateDir string) {
	if strings.TrimSpace(stateDir) == "" {
		stateDir = "./data"
	}
	_ = os.Remove(filepath.Join(stateDir, "setup.token"))
}

// IPCHandler processes authenticated ControlRequests inside the privileged monitoring service.
type IPCHandler func(ctx context.Context, req contracts.ControlRequest) contracts.ControlResponse

func handleAuthenticatedRequest(ctx context.Context, expectedToken string, rawReq []byte, handler IPCHandler) []byte {
	var req contracts.ControlRequest
	if err := json.Unmarshal(rawReq, &req); err != nil {
		resp, _ := json.Marshal(contracts.ControlResponse{OK: false, Error: "invalid IPC request encoding"})
		return resp
	}
	if expectedToken != "" && subtle.ConstantTimeCompare([]byte(req.AuthToken), []byte(expectedToken)) != 1 {
		resp, _ := json.Marshal(contracts.ControlResponse{RequestID: req.RequestID, OK: false, Error: "IPC authentication failed"})
		return resp
	}
	req.AuthToken = ""
	out := handler(ctx, req)
	if out.RequestID == "" {
		out.RequestID = req.RequestID
	}
	respBytes, err := json.Marshal(out)
	if err != nil {
		fallback, _ := json.Marshal(contracts.ControlResponse{RequestID: req.RequestID, OK: false, Error: err.Error()})
		return fallback
	}
	return respBytes
}

func writeIPCFrame(w io.Writer, payload []byte) error {
	if len(payload) > maxIPCFrameBytes {
		return fmt.Errorf("IPC frame exceeds %d bytes", maxIPCFrameBytes)
	}
	var hdr [4]byte
	binary.LittleEndian.PutUint32(hdr[:], uint32(len(payload)))
	if _, err := w.Write(hdr[:]); err != nil {
		return err
	}
	_, err := w.Write(payload)
	return err
}

func readIPCFrame(r io.Reader) ([]byte, error) {
	var hdr [4]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return nil, err
	}
	n := binary.LittleEndian.Uint32(hdr[:])
	if n == 0 || n > maxIPCFrameBytes {
		return nil, errors.New("invalid IPC frame size")
	}
	buf := make([]byte, n)
	if _, err := io.ReadFull(r, buf); err != nil {
		return nil, err
	}
	return buf, nil
}
