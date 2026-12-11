package platformwindows

import (
	"strings"
	"sync"

	"github.com/fswatch-agent/contracts"
)

// VolumeMapper translates NT device volume names (\Device\HarddiskVolume3) to DOS drive roots (C:\)
// or volume GUID roots while preserving UNC and NT fallback forms.
type VolumeMapper struct {
	mu      sync.RWMutex
	ntToDOS map[string]string
}

// NewVolumeMapper creates an NT-to-DOS volume mapper seeded with optional initial pairs.
func NewVolumeMapper(initial map[string]string) *VolumeMapper {
	m := make(map[string]string, len(initial))
	for k, v := range initial {
		m[strings.ToLower(strings.TrimRight(k, `\`))] = strings.TrimRight(v, `\`)
	}
	return &VolumeMapper{ntToDOS: m}
}

// Register maps an NT device path (e.g. \Device\HarddiskVolume3) to a DOS root (e.g. C:).
func (vm *VolumeMapper) Register(ntDevice, dosDrive string) {
	if vm == nil || ntDevice == "" || dosDrive == "" {
		return
	}
	vm.mu.Lock()
	defer vm.mu.Unlock()
	vm.ntToDOS[strings.ToLower(strings.TrimRight(ntDevice, `\`))] = strings.TrimRight(dosDrive, `\`)
}

// ResolveNTToDOS converts `\Device\HarddiskVolume3\foo` -> `C:\foo` if mapped, or `\Device\Mup\srv\share\foo` -> `\\srv\share\foo`.
func (vm *VolumeMapper) ResolveNTToDOS(raw string) string {
	if raw == "" {
		return ""
	}
	lower := strings.ToLower(raw)
	if strings.HasPrefix(lower, `\device\mup\`) {
		return `\\` + raw[len(`\Device\Mup\`):]
	}
	if strings.HasPrefix(lower, `\device\lanmanredirector\;`) {
		// \Device\LanmanRedirector\;Z:0000000000012345\server\share\path
		rest := raw[len(`\Device\LanmanRedirector\;`):]
		if idx := strings.IndexByte(rest, '\\'); idx >= 0 {
			return `\\` + rest[idx+1:]
		}
	}
	if vm == nil {
		return raw
	}
	vm.mu.RLock()
	defer vm.mu.RUnlock()
	for ntPrefix, dos := range vm.ntToDOS {
		if lower == ntPrefix {
			return dos + `\`
		}
		if strings.HasPrefix(lower, ntPrefix+`\`) {
			return dos + raw[len(ntPrefix):]
		}
	}
	return raw
}

// ClassifyWindowsPath translates NT/MUP paths, detects Alternate Data Streams, UNC paths,
// symlinks, junctions, and reparse points, and normalizes separators.
func ClassifyWindowsPath(raw string, flags uint32, vm *VolumeMapper) (normPath string, adsName string, objType contracts.ObjectType) {
	resolved := vm.ResolveNTToDOS(strings.TrimSpace(raw))
	if strings.HasPrefix(resolved, `\\?\UNC\`) {
		resolved = `\\` + strings.TrimPrefix(resolved, `\\?\UNC\`)
	} else if strings.HasPrefix(resolved, `\\?\`) {
		resolved = strings.TrimPrefix(resolved, `\\?\`)
	}

	objType = contracts.ObjectUnknown
	switch {
	case flags&winFlagIsSymlink != 0:
		objType = contracts.ObjectSymlink
	case flags&winFlagIsJunction != 0:
		objType = contracts.ObjectJunction
	case flags&winFlagIsReparse != 0:
		objType = contracts.ObjectReparsePoint
	case flags&winFlagIsDirectory != 0:
		objType = contracts.ObjectDirectory
	default:
		objType = contracts.ObjectFile
	}

	// Detect NTFS Alternate Data Stream (skip drive letter colon at index 1).
	searchStart := 0
	if len(resolved) >= 2 && resolved[1] == ':' {
		searchStart = 2
	}
	if idx := strings.IndexByte(resolved[searchStart:], ':'); idx >= 0 {
		cut := searchStart + idx
		adsName = resolved[cut+1:]
		if adsName != "" && !strings.EqualFold(adsName, "$DATA") {
			objType = contracts.ObjectAlternateDataStream
		} else if flags&winFlagHasADS != 0 && adsName != "" {
			objType = contracts.ObjectAlternateDataStream
		}
	}

	normPath = strings.ReplaceAll(resolved, `\`, `/`)
	return normPath, adsName, objType
}
