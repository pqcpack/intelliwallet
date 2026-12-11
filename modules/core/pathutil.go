package core

import (
	"path"
	"strings"

	"github.com/fswatch-agent/contracts"
)

// NormalizePath canonicalizes POSIX, DOS, NT device, and UNC paths cleanly without
// stripping Windows volume/ADS markers or allowing ".." directory traversal.
func NormalizePath(raw string) string {
	p := strings.TrimSpace(raw)
	if p == "" {
		return ""
	}
	// Preserve UNC prefix //server/share and extended Windows prefix \\?\
	if strings.HasPrefix(p, `\\?\UNC\`) {
		p = `\\` + strings.TrimPrefix(p, `\\?\UNC\`)
	} else if strings.HasPrefix(p, `\\?\`) {
		p = strings.TrimPrefix(p, `\\?\`)
	}

	isUNC := strings.HasPrefix(p, `\\`) || strings.HasPrefix(p, `//`)
	isNT := strings.HasPrefix(p, `\Device\`) || strings.HasPrefix(p, `/Device/`)

	slashed := strings.ReplaceAll(p, `\`, `/`)
	if isUNC {
		trimmed := strings.TrimLeft(slashed, "/")
		cleaned := path.Clean("/" + trimmed)
		if cleaned == "/" {
			return "//"
		}
		return "/" + cleaned // produces //server/share/...
	}
	if isNT {
		cleaned := path.Clean(slashed)
		return strings.ReplaceAll(cleaned, `/`, `\`)
	}

	// Windows drive path (e.g., C:/dir/file or C:\dir\file)
	if len(slashed) >= 2 && isASCIIAlpha(slashed[0]) && slashed[1] == ':' {
		drive := strings.ToUpper(slashed[:2])
		rest := slashed[2:]
		if rest == "" {
			return drive + `/`
		}
		if !strings.HasPrefix(rest, "/") {
			rest = "/" + rest
		}
		cleaned := path.Clean(rest)
		return drive + cleaned
	}

	return path.Clean(slashed)
}

// ContainsTraversal reports whether a raw path attempts ".." directory traversal.
func ContainsTraversal(raw string) bool {
	slashed := strings.ReplaceAll(raw, `\`, `/`)
	for _, seg := range strings.Split(slashed, "/") {
		if seg == ".." {
			return true
		}
	}
	return false
}

// StripADS separates an NTFS Alternate Data Stream suffix (e.g., C:/a/b.txt:hidden:$DATA)
// returning basePath and streamName.
func StripADS(normPath string) (basePath string, streamName string) {
	if normPath == "" {
		return "", ""
	}
	// Skip drive colon at index 1 (e.g. C:/...)
	searchFrom := 0
	if len(normPath) >= 2 && isASCIIAlpha(normPath[0]) && normPath[1] == ':' {
		searchFrom = 2
	}
	idx := strings.IndexByte(normPath[searchFrom:], ':')
	if idx < 0 {
		return normPath, ""
	}
	cut := searchFrom + idx
	return normPath[:cut], normPath[cut+1:]
}

// RootMatcher checks whether a candidate path belongs to a configured protected root
// and does not match an exclusion rule.
type RootMatcher struct {
	roots []compiledRoot
}

type compiledRoot struct {
	cfg           contracts.ProtectedRootConfig
	normPath      string
	caseFold      bool
	exclusions    []string
	singleFileSet bool
}

// NewRootMatcher compiles protected roots into a fast path matcher.
func NewRootMatcher(roots []contracts.ProtectedRootConfig) *RootMatcher {
	out := make([]compiledRoot, 0, len(roots))
	for _, r := range roots {
		np := NormalizePath(r.Path)
		ex := make([]string, 0, len(r.IncludeExclusions))
		for _, e := range r.IncludeExclusions {
			ex = append(ex, NormalizePath(e))
		}
		out = append(out, compiledRoot{
			cfg:        r,
			normPath:   np,
			caseFold:   looksWindowsPath(np),
			exclusions: ex,
		})
	}
	return &RootMatcher{roots: out}
}

// Match returns the matching ProtectedRootConfig and true if candidate falls inside a
// configured root and is not excluded.
func (m *RootMatcher) Match(candidate string) (contracts.ProtectedRootConfig, bool) {
	if m == nil || len(m.roots) == 0 || candidate == "" {
		return contracts.ProtectedRootConfig{}, false
	}
	norm := NormalizePath(candidate)
	base, _ := StripADS(norm)
	for _, r := range m.roots {
		if !pathMatchesRoot(base, r.normPath, r.cfg.Recursive, r.caseFold) {
			continue
		}
		if isExcluded(base, r.exclusions, r.caseFold) {
			return contracts.ProtectedRootConfig{}, false
		}
		return r.cfg, true
	}
	return contracts.ProtectedRootConfig{}, false
}

func pathMatchesRoot(target, root string, recursive, caseFold bool) bool {
	t := target
	r := root
	if caseFold {
		t = strings.ToLower(t)
		r = strings.ToLower(r)
	}
	if t == r {
		return true
	}
	prefix := strings.TrimRight(r, `/\`)
	sep := `/`
	if strings.HasPrefix(r, `\Device\`) {
		sep = `\`
	}
	if prefix == "" {
		prefix = sep
	}
	if recursive {
		if prefix == sep {
			return strings.HasPrefix(t, sep)
		}
		return strings.HasPrefix(t, prefix+sep)
	}
	// Non-recursive: match root itself or immediate children only.
	if !strings.HasPrefix(t, prefix+sep) {
		return false
	}
	rest := strings.TrimPrefix(t, prefix+sep)
	return !strings.ContainsAny(rest, `/\`)
}

func isExcluded(target string, exclusions []string, caseFold bool) bool {
	t := target
	if caseFold {
		t = strings.ToLower(t)
	}
	for _, ex := range exclusions {
		e := ex
		if caseFold {
			e = strings.ToLower(e)
		}
		if e == "" {
			continue
		}
		if strings.ContainsAny(e, "*?[") {
			if ok, _ := path.Match(e, t); ok {
				return true
			}
			if ok, _ := path.Match(e, path.Base(t)); ok {
				return true
			}
		}
		if t == e || strings.HasPrefix(t, strings.TrimRight(e, "/\\")+"/") {
			return true
		}
	}
	return false
}

func looksWindowsPath(p string) bool {
	if len(p) >= 2 && isASCIIAlpha(p[0]) && p[1] == ':' {
		return true
	}
	return strings.HasPrefix(p, `//`) || strings.HasPrefix(p, `\Device\`)
}

func isASCIIAlpha(b byte) bool {
	return (b >= 'A' && b <= 'Z') || (b >= 'a' && b <= 'z')
}
