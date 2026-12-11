//go:build linux || freebsd

package core

import (
	"os"

	"golang.org/x/sys/unix"
)

func probeHostVersion() HostVersionInfo {
	var info HostVersionInfo
	var uts unix.Utsname
	if err := unix.Uname(&uts); err == nil {
		info.KernelVersion = unix.ByteSliceToString(uts.Sysname[:]) + " " + unix.ByteSliceToString(uts.Release[:])
	}
	for _, p := range []string{"/etc/os-release", "/usr/lib/os-release"} {
		if raw, err := os.ReadFile(p); err == nil {
			info.OSVersion = parseOSRelease(string(raw))
			break
		}
	}
	return info
}
