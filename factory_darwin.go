//go:build darwin

package main

import (
	"github.com/fswatch-agent/contracts"
	platformdarwin "github.com/fswatch-agent/platform-darwin"
)

func newPlatformCollector(cfg contracts.AgentConfig) (contracts.EventSource, error) {
	return platformdarwin.NewCollector(cfg)
}

func newDirectoryBrowser() contracts.DirectoryBrowser {
	return platformdarwin.NewDirectoryBrowser()
}
