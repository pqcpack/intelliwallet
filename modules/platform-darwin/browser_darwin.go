//go:build darwin

package platformdarwin

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/fswatch-agent/contracts"
)

// DarwinDirectoryBrowser implements secure directory-only browsing for macOS volumes and protected paths.
type DarwinDirectoryBrowser struct{}

// NewDirectoryBrowser creates the macOS DirectoryBrowser implementation.
func NewDirectoryBrowser() contracts.DirectoryBrowser {
	return &DarwinDirectoryBrowser{}
}

func (b *DarwinDirectoryBrowser) Roots(_ context.Context) ([]contracts.DirectoryEntry, error) {
	candidates := []string{"/", "/Users", "/Applications", "/Library/Application Support"}
	if vols, err := os.ReadDir("/Volumes"); err == nil {
		for _, v := range vols {
			if v.IsDir() {
				candidates = append(candidates, filepath.Join("/Volumes", v.Name()))
			}
		}
	}
	var out []contracts.DirectoryEntry
	for _, p := range candidates {
		info, err := os.Lstat(p)
		if err != nil {
			continue
		}
		if info.IsDir() {
			mt := info.ModTime().UTC()
			out = append(out, contracts.DirectoryEntry{
				Name:           p,
				Path:           p,
				Volume:         p,
				FileSystemType: "apfs",
				Permissions:    info.Mode().Perm().String(),
				ModTime:        &mt,
				IsDir:          true,
				IsMountPoint:   p == "/" || strings.HasPrefix(p, "/Volumes/"),
				Selectable:     true,
			})
		}
	}
	return out, nil
}

func (b *DarwinDirectoryBrowser) List(_ context.Context, dirPath string, search string, offset, limit int) ([]contracts.DirectoryEntry, int, error) {
	clean, err := sanitizeDarwinDirPath(dirPath)
	if err != nil {
		return nil, 0, err
	}
	info, err := os.Lstat(clean)
	if err != nil {
		return nil, 0, err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return nil, 0, fmt.Errorf("refusing symlink directory %q", clean)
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
		if !de.IsDir() && de.Type()&fs.ModeSymlink == 0 {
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
		isLink := linfo.Mode()&os.ModeSymlink != 0
		if !linfo.IsDir() && !isLink {
			continue
		}
		mt := linfo.ModTime().UTC()
		matched = append(matched, contracts.DirectoryEntry{
			Name:        name,
			Path:        child,
			Permissions: linfo.Mode().Perm().String(),
			ModTime:     &mt,
			IsDir:       linfo.IsDir(),
			IsSymlink:   isLink,
			Selectable:  !isLink && linfo.IsDir(),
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

func (b *DarwinDirectoryBrowser) ValidatePath(_ context.Context, dirPath string) (contracts.DirectoryEntry, error) {
	clean, err := sanitizeDarwinDirPath(dirPath)
	if err != nil {
		return contracts.DirectoryEntry{}, err
	}
	info, err := os.Lstat(clean)
	if err != nil {
		return contracts.DirectoryEntry{Path: clean, AccessDenied: os.IsPermission(err), Error: err.Error()}, err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return contracts.DirectoryEntry{Path: clean, IsSymlink: true}, errors.New("symlinks are blocked as protected roots without explicit follow policy")
	}
	if !info.IsDir() {
		return contracts.DirectoryEntry{Path: clean}, errors.New("path must be an existing directory")
	}
	mt := info.ModTime().UTC()
	return contracts.DirectoryEntry{
		Name:           filepath.Base(clean),
		Path:           clean,
		FileSystemType: "apfs",
		Permissions:    info.Mode().Perm().String(),
		ModTime:        &mt,
		IsDir:          true,
		Selectable:     true,
	}, nil
}

func sanitizeDarwinDirPath(raw string) (string, error) {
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
		return "", errors.New("macOS path must be absolute")
	}
	return clean, nil
}
