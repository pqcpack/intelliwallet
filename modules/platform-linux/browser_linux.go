//go:build linux

package platformlinux

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"time"

	"github.com/fswatch-agent/contracts"
)

// LinuxDirectoryBrowser provides secure, read-only, directory-only filesystem discovery
// over Linux mount points and directories without following symlinks or exposing file contents.
type LinuxDirectoryBrowser struct{}

// NewDirectoryBrowser creates the Linux DirectoryBrowser implementation.
func NewDirectoryBrowser() contracts.DirectoryBrowser {
	return &LinuxDirectoryBrowser{}
}

func (b *LinuxDirectoryBrowser) Roots(_ context.Context) ([]contracts.DirectoryEntry, error) {
	mf, err := os.Open("/proc/self/mountinfo")
	if err != nil {
		return []contracts.DirectoryEntry{{Name: "/", Path: "/", Volume: "/", IsDir: true, IsMountPoint: true, Selectable: true}}, nil
	}
	defer mf.Close()

	mounts := ParseMountInfo(mf)
	seen := make(map[string]bool)
	var out []contracts.DirectoryEntry
	for mp, entry := range mounts {
		if isPseudoFS(entry.FSType, mp) || seen[mp] {
			continue
		}
		seen[mp] = true
		var permStr string
		var dev uint64
		var modPtr *time.Time
		if info, err := os.Lstat(mp); err == nil {
			permStr = info.Mode().Perm().String()
			dev = devID(info)
			mt := info.ModTime().UTC()
			modPtr = &mt
		}
		out = append(out, contracts.DirectoryEntry{
			Name:           mp,
			Path:           mp,
			Volume:         entry.Source,
			FileSystemType: entry.FSType,
			Permissions:    permStr,
			DeviceID:       dev,
			ModTime:        modPtr,
			IsDir:          true,
			IsMountPoint:   true,
			Selectable:     true,
		})
	}
	if !seen["/"] {
		out = append(out, contracts.DirectoryEntry{Name: "/", Path: "/", Volume: "rootfs", IsDir: true, IsMountPoint: true, Selectable: true})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Path < out[j].Path })
	return out, nil
}

func (b *LinuxDirectoryBrowser) List(_ context.Context, dirPath string, search string, offset, limit int) ([]contracts.DirectoryEntry, int, error) {
	clean, err := sanitizeLinuxDirPath(dirPath)
	if err != nil {
		return nil, 0, err
	}
	rootInfo, err := os.Lstat(clean)
	if err != nil {
		if os.IsPermission(err) {
			return nil, 0, fmt.Errorf("access denied: %s", clean)
		}
		return nil, 0, err
	}
	if rootInfo.Mode()&os.ModeSymlink != 0 {
		return nil, 0, fmt.Errorf("refusing symlink directory %q", clean)
	}
	if !rootInfo.IsDir() {
		return nil, 0, fmt.Errorf("%q is not a directory", clean)
	}
	rootDev := devID(rootInfo)

	entries, err := os.ReadDir(clean)
	if err != nil {
		return nil, 0, err
	}
	needle := strings.ToLower(strings.TrimSpace(search))
	var matched []contracts.DirectoryEntry
	for _, de := range entries {
		if !de.IsDir() && de.Type()&fs.ModeSymlink == 0 {
			// Never expose regular files or file contents.
			continue
		}
		name := de.Name()
		if needle != "" && !strings.Contains(strings.ToLower(name), needle) {
			continue
		}
		childPath := filepath.Join(clean, name)
		linfo, lerr := os.Lstat(childPath)
		if lerr != nil {
			matched = append(matched, contracts.DirectoryEntry{
				Name:         name,
				Path:         childPath,
				IsDir:        true,
				AccessDenied: os.IsPermission(lerr),
				Selectable:   false,
				Error:        lerr.Error(),
			})
			continue
		}
		isLink := linfo.Mode()&os.ModeSymlink != 0
		if !linfo.IsDir() && !isLink {
			continue
		}
		isMount := !isLink && rootDev != 0 && devID(linfo) != rootDev
		mt := linfo.ModTime().UTC()
		matched = append(matched, contracts.DirectoryEntry{
			Name:         name,
			Path:         childPath,
			Permissions:  linfo.Mode().Perm().String(),
			DeviceID:     devID(linfo),
			ModTime:      &mt,
			IsDir:        linfo.IsDir(),
			IsSymlink:    isLink,
			IsMountPoint: isMount,
			Selectable:   !isLink && linfo.IsDir(),
		})
	}
	sort.Slice(matched, func(i, j int) bool { return matched[i].Name < matched[j].Name })
	total := len(matched)
	if limit <= 0 || limit > 200 {
		limit = 100
	}
	if offset < 0 {
		offset = 0
	}
	if offset >= total {
		return []contracts.DirectoryEntry{}, total, nil
	}
	end := offset + limit
	if end > total {
		end = total
	}
	return matched[offset:end], total, nil
}

func (b *LinuxDirectoryBrowser) ValidatePath(_ context.Context, dirPath string) (contracts.DirectoryEntry, error) {
	clean, err := sanitizeLinuxDirPath(dirPath)
	if err != nil {
		return contracts.DirectoryEntry{}, err
	}
	info, err := os.Lstat(clean)
	if err != nil {
		return contracts.DirectoryEntry{Path: clean, AccessDenied: os.IsPermission(err), Error: err.Error()}, err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return contracts.DirectoryEntry{Path: clean, IsSymlink: true, Selectable: false}, errors.New("symlinks are not permitted as protected roots without explicit follow policy")
	}
	if !info.IsDir() {
		return contracts.DirectoryEntry{Path: clean, IsDir: false}, errors.New("path must be an existing directory")
	}
	mt := info.ModTime().UTC()
	return contracts.DirectoryEntry{
		Name:           filepath.Base(clean),
		Path:           clean,
		FileSystemType: fsTypeForPath(clean),
		Permissions:    info.Mode().Perm().String(),
		DeviceID:       devID(info),
		ModTime:        &mt,
		IsDir:          true,
		Selectable:     true,
	}, nil
}

func fsTypeForPath(clean string) string {
	mf, err := os.Open("/proc/self/mountinfo")
	if err != nil {
		return ""
	}
	defer mf.Close()
	mounts := ParseMountInfo(mf)
	bestLen := -1
	var fsType string
	for mp, e := range mounts {
		if clean == mp || mp == "/" || strings.HasPrefix(clean, strings.TrimRight(mp, "/")+"/") {
			if len(mp) > bestLen {
				bestLen = len(mp)
				fsType = e.FSType
			}
		}
	}
	return fsType
}

func sanitizeLinuxDirPath(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		raw = "/"
	}
	if strings.ContainsRune(raw, 0) {
		return "", errors.New("path contains null byte")
	}
	for _, seg := range strings.Split(raw, "/") {
		if seg == ".." {
			return "", errors.New("path traversal '..' is forbidden")
		}
	}
	clean := filepath.Clean(raw)
	if !strings.HasPrefix(clean, "/") {
		return "", errors.New("Linux path must be absolute")
	}
	if clean == "/proc" || strings.HasPrefix(clean, "/proc/") || clean == "/sys" || strings.HasPrefix(clean, "/sys/") {
		return "", fmt.Errorf("pseudo-filesystem path %q is not selectable", clean)
	}
	return clean, nil
}

func isPseudoFS(fsType, mp string) bool {
	switch fsType {
	case "proc", "sysfs", "devtmpfs", "devpts", "cgroup", "cgroup2", "pstore", "securityfs", "debugfs", "tracefs", "bpf", "hugetlbfs", "mqueue", "autofs", "fusectl", "configfs", "efivarfs", "nsfs", "ramfs", "overlay":
		return true
	}
	return strings.HasPrefix(mp, "/proc") || strings.HasPrefix(mp, "/sys") || strings.HasPrefix(mp, "/dev/")
}

func devID(info fs.FileInfo) uint64 {
	if st, ok := info.Sys().(*syscall.Stat_t); ok && st != nil {
		return uint64(st.Dev)
	}
	return 0
}
