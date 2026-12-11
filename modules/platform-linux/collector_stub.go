//go:build !linux

package platformlinux

import (
	"errors"

	"github.com/fswatch-agent/contracts"
)

// NewCollector returns an error when invoked on non-Linux operating systems.
func NewCollector(_ contracts.AgentConfig) (contracts.EventSource, error) {
	return nil, errors.New("platform-linux collector is only supported on Linux")
}

// NewDirectoryBrowser returns nil on non-Linux operating systems.
func NewDirectoryBrowser() contracts.DirectoryBrowser { return nil }
