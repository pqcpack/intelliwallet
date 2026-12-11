//go:build !linux && !windows && !darwin

package main

import (
	"context"
	"errors"
	"fmt"
	"runtime"

	"github.com/fswatch-agent/contracts"
)

func newPlatformCollector(_ contracts.AgentConfig) (contracts.EventSource, error) {
	return nil, fmt.Errorf("unsupported operating system: %s", runtime.GOOS)
}

func newDirectoryBrowser() contracts.DirectoryBrowser {
	return unsupportedBrowser{}
}

type unsupportedBrowser struct{}

func (unsupportedBrowser) Roots(context.Context) ([]contracts.DirectoryEntry, error) {
	return nil, errors.New("unsupported operating system")
}

func (unsupportedBrowser) List(context.Context, string, string, int, int) ([]contracts.DirectoryEntry, int, error) {
	return nil, 0, errors.New("unsupported operating system")
}

func (unsupportedBrowser) ValidatePath(context.Context, string) (contracts.DirectoryEntry, error) {
	return contracts.DirectoryEntry{}, errors.New("unsupported operating system")
}
