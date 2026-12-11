//go:build windows

package main

import (
	"github.com/fswatch-agent/contracts"
	platformwindows "github.com/fswatch-agent/platform-windows"
)

func newPlatformCollector(cfg contracts.AgentConfig) (contracts.EventSource, error) {
	return platformwindows.NewCollector(cfg)
}

func newDirectoryBrowser() contracts.DirectoryBrowser {
	return platformwindows.NewDirectoryBrowser()
}
