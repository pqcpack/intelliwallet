//go:build windows

package platformwindows

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/fswatch-agent/contracts"
	"golang.org/x/sys/windows"
)

// WindowsDirectoryBrowser implements contracts.DirectoryBrowser for DOS drives, volumes, and UNC shares
// without following symlinks/junctions or exposing file contents.
type WindowsDirectoryBrowser struct{}

// NewDirectoryBrowser creates the Windows DirectoryBrowser implementation.
func NewDirectoryBrowser() contracts.DirectoryBrowser {
	return &WindowsDirectoryBrowser{}
}

func (b *WindowsDirectoryBrowser) Roots(_ context.Context) ([]contracts.DirectoryEntry, error) {
	mask, err := windows.GetLogicalDrives()
	if err != nil {
		return nil, err
	}
	var out []contracts.DirectoryEntry
	for i := 0; i < 26; i++ {
		if mask&(1<<uint(i)) == 0 {
			continue
		}
		drive := fmt.Sprintf("%c:\\", 'A'+i)
		pU16, _ := windows.UTF16PtrFromString(drive)
		dt := windows.GetDriveType(pU16)
		// Skip CD-ROM / non-existent root types if no media; include Fixed, Remote, Removable, Ramdisk
		out = append(out, contracts.DirectoryEntry{
			Name:           drive,
			Path:           drive,
			Volume:         drive,
			FileSystemType: winFSName(drive),
			IsDir:          true,
			IsMountPoint:   true,
			Selectable:     dt != windows.DRIVE_NO_ROOT_DIR,
		})
	}
	return out, nil
}

func (b *WindowsDirectoryBrowser) List(_ context.Context, dirPath string, search string, offset, limit int) ([]contracts.DirectoryEntry, int, error) {
	clean, err := SanitizeWindowsDirPath(dirPath)
	if err != nil {
		return nil, 0, err
	}
	info, err := os.Lstat(clean)
	if err != nil {
		return nil, 0, err
	}
	if isWindowsReparseOrSymlink(clean, info) {
		return nil, 0, fmt.Errorf("refusing symlink/reparse directory %q", clean)
	}
	if !info.IsDir() {
		return nil, 0, fmt.Errorf("%q is not a directory", clean)
	}

	entries, err := os.ReadDir(clean)
	if err != nil {
		return nil, 0, err
	}
	needle := strings.ToLower(strings.TrimSpace(search))
	var matched []contracts.DirectoryEntry
	for _, de := range entries {
		if !de.IsDir() && de.Type()&os.ModeSymlink == 0 {
			continue
		}
		name := de.Name()
		if needle != "" && !strings.Contains(strings.ToLower(name), needle) {
			continue
		}
		child := filepath.Join(clean, name)
		linfo, lerr := os.Lstat(child)
		if lerr != nil {
			matched = append(matched, contracts.DirectoryEntry{
				Name: name, Path: child, IsDir: true, AccessDenied: os.IsPermission(lerr), Error: lerr.Error(),
			})
			continue
		}
		reparse := isWindowsReparseOrSymlink(child, linfo)
		if !linfo.IsDir() && !reparse {
			continue
		}
		mt := linfo.ModTime().UTC()
		matched = append(matched, contracts.DirectoryEntry{
			Name:           name,
			Path:           child,
			Permissions:    linfo.Mode().Perm().String(),
			ModTime:        &mt,
			IsDir:          linfo.IsDir(),
			IsSymlink:      linfo.Mode()&os.ModeSymlink != 0,
			IsReparsePoint: reparse,
			Selectable:     !reparse && linfo.IsDir(),
		})
	}
	sort.Slice(matched, func(i, j int) bool { return strings.ToLower(matched[i].Name) < strings.ToLower(matched[j].Name) })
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

func (b *WindowsDirectoryBrowser) ValidatePath(_ context.Context, dirPath string) (contracts.DirectoryEntry, error) {
	clean, err := SanitizeWindowsDirPath(dirPath)
	if err != nil {
		return contracts.DirectoryEntry{}, err
	}
	info, err := os.Lstat(clean)
	if err != nil {
		return contracts.DirectoryEntry{Path: clean, AccessDenied: os.IsPermission(err), Error: err.Error()}, err
	}
	if isWindowsReparseOrSymlink(clean, info) {
		return contracts.DirectoryEntry{Path: clean, IsReparsePoint: true, Selectable: false}, errors.New("reparse points and symlinks are blocked unless explicitly enabled")
	}
	if !info.IsDir() {
		return contracts.DirectoryEntry{Path: clean}, errors.New("path must be an existing directory")
	}
	mt := info.ModTime().UTC()
	vol := filepath.VolumeName(clean)
	if vol != "" && !strings.HasSuffix(vol, `\`) {
		vol += `\`
	}
	return contracts.DirectoryEntry{
		Name:           filepath.Base(clean),
		Path:           clean,
		Volume:         filepath.VolumeName(clean),
		FileSystemType: winFSName(vol),
		Permissions:    info.Mode().Perm().String(),
		ModTime:        &mt,
		IsDir:          true,
		Selectable:     true,
	}, nil
}

func winFSName(root string) string {
	if root == "" || strings.HasPrefix(root, `\\`) {
		return ""
	}
	pU16, err := windows.UTF16PtrFromString(root)
	if err != nil {
		return ""
	}
	var fsBuf [64]uint16
	if err := windows.GetVolumeInformation(pU16, nil, 0, nil, nil, nil, &fsBuf[0], uint32(len(fsBuf))); err != nil {
		return ""
	}
	return windows.UTF16ToString(fsBuf[:])
}

func isWindowsReparseOrSymlink(p string, info os.FileInfo) bool {
	if info.Mode()&os.ModeSymlink != 0 {
		return true
	}
	pU16, err := windows.UTF16PtrFromString(p)
	if err != nil {
		return false
	}
	attrs, err := windows.GetFileAttributes(pU16)
	if err != nil {
		return false
	}
	return attrs&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0
}
