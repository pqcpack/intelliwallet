package platformlinux

import (
	"bufio"
	"io"
	"strings"
)

// MountEntry represents one mounted filesystem parsed from /proc/self/mountinfo.
type MountEntry struct {
	MountID    string
	MountPoint string
	FSType     string
	Source     string
}

// ParseMountInfo parses Linux /proc/self/mountinfo lines.
func ParseMountInfo(r io.Reader) map[string]MountEntry {
	out := make(map[string]MountEntry)
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		line := sc.Text()
		parts := strings.SplitN(line, " - ", 2)
		if len(parts) != 2 {
			continue
		}
		left := strings.Fields(parts[0])
		right := strings.Fields(parts[1])
		if len(left) < 5 || len(right) < 2 {
			continue
		}
		mp := strings.ReplaceAll(left[4], `\040`, " ")
		out[mp] = MountEntry{
			MountID:    left[0],
			MountPoint: mp,
			FSType:     right[0],
			Source:     right[1],
		}
	}
	return out
}

// DetectMountChanges compares previous and current mount tables and returns newly mounted
// and newly unmounted mount points affecting any protected root path.
func DetectMountChanges(prev, curr map[string]MountEntry, protectedPaths []string) (mounted []MountEntry, unmounted []MountEntry) {
	relevant := func(mp string) bool {
		if len(protectedPaths) == 0 {
			return true
		}
		for _, p := range protectedPaths {
			if mp == p || strings.HasPrefix(p, strings.TrimRight(mp, "/")+"/") || strings.HasPrefix(mp, strings.TrimRight(p, "/")+"/") {
				return true
			}
		}
		return false
	}
	for mp, e := range curr {
		if !relevant(mp) {
			continue
		}
		if old, ok := prev[mp]; !ok || old.MountID != e.MountID {
			mounted = append(mounted, e)
		}
	}
	for mp, e := range prev {
		if !relevant(mp) {
			continue
		}
		if _, ok := curr[mp]; !ok {
			unmounted = append(unmounted, e)
		}
	}
	return mounted, unmounted
}
