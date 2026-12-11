//go:build linux

package main

import (
	"github.com/fswatch-agent/contracts"
	platformlinux "github.com/fswatch-agent/platform-linux"
)

func newPlatformCollector(cfg contracts.AgentConfig) (contracts.EventSource, error) {
	return platformlinux.NewCollector(cfg)
}

func newDirectoryBrowser() contracts.DirectoryBrowser {
	return platformlinux.NewDirectoryBrowser()
}
