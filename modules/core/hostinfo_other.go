//go:build !linux && !darwin && !freebsd && !windows

package core

func probeHostVersion() HostVersionInfo { return HostVersionInfo{} }
