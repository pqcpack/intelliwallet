//go:build windows

package core

import (
	"fmt"

	"golang.org/x/sys/windows"
)

func probeHostVersion() HostVersionInfo {
	v := windows.RtlGetVersion()
	if v == nil {
		return HostVersionInfo{}
	}
	return HostVersionInfo{
		OSVersion:     fmt.Sprintf("Windows %d.%d build %d", v.MajorVersion, v.MinorVersion, v.BuildNumber),
		KernelVersion: fmt.Sprintf("NT %d.%d.%d", v.MajorVersion, v.MinorVersion, v.BuildNumber),
	}
}
