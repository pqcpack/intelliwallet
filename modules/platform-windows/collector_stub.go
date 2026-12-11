//go:build !windows

package platformwindows

import (
	"errors"

	"github.com/fswatch-agent/contracts"
)

// NewCollector returns an error when invoked on non-Windows operating systems.
func NewCollector(_ contracts.AgentConfig) (contracts.EventSource, error) {
	return nil, errors.New("platform-windows collector is only supported on Windows")
}

// NewDirectoryBrowser returns nil on non-Windows operating systems.
func NewDirectoryBrowser() contracts.DirectoryBrowser { return nil }
