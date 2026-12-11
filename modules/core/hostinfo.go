package core

import (
	"os"
	"runtime"
	"strings"
	"sync"
)

// HostVersionInfo carries host operating-system version facts used to enrich stored events.
// Empty fields mean the value could not be determined (never guessed).
type HostVersionInfo struct {
	OSVersion     string `json:"os_version,omitempty"`
	KernelVersion string `json:"kernel_version,omitempty"`
}

var (
	hostInfoOnce   sync.Once
	hostInfoCached HostVersionInfo
)

// HostVersion returns cached host OS/kernel version facts probed once per process.
func HostVersion() HostVersionInfo {
	hostInfoOnce.Do(func() {
		hostInfoCached = probeHostVersion()
		hostInfoCached.OSVersion = strings.TrimSpace(hostInfoCached.OSVersion)
		hostInfoCached.KernelVersion = strings.TrimSpace(hostInfoCached.KernelVersion)
	})
	return hostInfoCached
}

// parseOSRelease extracts PRETTY_NAME (or NAME + VERSION_ID) from /etc/os-release content.
func parseOSRelease(raw string) string {
	vals := map[string]string{}
	for _, line := range strings.Split(raw, "\n") {
		line = strings.TrimSpace(line)
		k, v, ok := strings.Cut(line, "=")
		if !ok || strings.HasPrefix(line, "#") {
			continue
		}
		vals[k] = strings.Trim(v, `"'`)
	}
	if p := vals["PRETTY_NAME"]; p != "" {
		return p
	}
	return strings.TrimSpace(vals["NAME"] + " " + vals["VERSION_ID"])
}

var (
	hostnameOnce sync.Once
	hostnameVal  string
)

// hostnameCached returns the same host identity the Enricher stamps on events.
func hostnameCached() (string, error) {
	hostnameOnce.Do(func() {
		h, _ := os.Hostname()
		if h == "" {
			h = "unknown-host"
		}
		hostnameVal = h
	})
	return hostnameVal, nil
}

const runtimeGOOS = runtime.GOOS
