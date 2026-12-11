//go:build !darwin

package platformdarwin

import (
	"errors"

	"github.com/fswatch-agent/contracts"
)

// NewCollector returns an error when invoked on non-macOS operating systems.
func NewCollector(_ contracts.AgentConfig) (contracts.EventSource, error) {
	return nil, errors.New("platform-darwin collector is only supported on macOS")
}

// NewDirectoryBrowser returns nil on non-macOS operating systems.
func NewDirectoryBrowser() contracts.DirectoryBrowser { return nil }
