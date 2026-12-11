//go:build darwin

package core

import "golang.org/x/sys/unix"

func probeHostVersion() HostVersionInfo {
	var info HostVersionInfo
	var uts unix.Utsname
	if err := unix.Uname(&uts); err == nil {
		info.KernelVersion = unix.ByteSliceToString(uts.Sysname[:]) + " " + unix.ByteSliceToString(uts.Release[:])
	}
	if v, err := unix.Sysctl("kern.osproductversion"); err == nil && v != "" {
		info.OSVersion = "macOS " + v
	}
	return info
}
