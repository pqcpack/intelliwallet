package core

import (
	"path/filepath"
	"strings"

	"github.com/fswatch-agent/contracts"
)

// This file is the single definition of "system" and "executable" locations shared by the SQL
// filter engine (event categories) and the PolicyEngine detections, so the two never diverge.

// systemPathPrefixes lists well-known operating-system directories (normalized, lowercase for
// Windows-style paths). Matching is prefix-based on directory boundaries.
var systemPathPrefixes = []string{
	// Linux / Unix
	"/etc", "/boot", "/bin", "/sbin", "/usr/bin", "/usr/sbin", "/usr/lib", "/usr/lib64",
	"/usr/libexec", "/lib", "/lib64", "/usr/local/bin", "/usr/local/sbin", "/var/spool/cron",
	// macOS
	"/System", "/Library/LaunchDaemons", "/Library/LaunchAgents", "/Library/Preferences",
	"/Library/Security", "/private/etc", "/usr/local/etc",
	// Windows
	`C:\Windows\System32`, `C:\Windows\SysWOW64`, `C:\Windows\System32\config`,
	`C:\Windows\System32\drivers`, `C:\Windows\System32\Tasks`, `C:\Program Files`,
	`C:\Program Files (x86)`, `C:\ProgramData\Microsoft\Windows\Start Menu\Programs\Startup`,
}

// systemConfigPrefixes is the subset of system locations holding OS/service configuration.
var systemConfigPrefixes = []string{
	"/etc", "/private/etc", "/usr/local/etc", "/Library/Preferences", "/Library/LaunchDaemons",
	"/Library/LaunchAgents", "/var/spool/cron",
	`C:\Windows\System32\config`, `C:\Windows\System32\Tasks`, `C:\Windows\System32\drivers\etc`,
}

// binaryDirPrefixes lists directories whose files are executables by convention.
var binaryDirPrefixes = []string{
	"/bin", "/sbin", "/usr/bin", "/usr/sbin", "/usr/local/bin", "/usr/local/sbin", "/usr/libexec",
	"/opt/homebrew/bin", "/Applications",
	`C:\Windows\System32`, `C:\Windows\SysWOW64`, `C:\Program Files`, `C:\Program Files (x86)`,
}

// executableExtensions lists file extensions (lowercase, without dot) treated as executable code.
var executableExtensions = []string{
	"exe", "dll", "sys", "drv", "ocx", "scr", "com", "msi", "ps1", "bat", "cmd", "vbs",
	"so", "ko", "dylib", "kext", "sh", "bin", "elf", "app",
}

// modificationOperations lists operations that change content, names, or security metadata.
var modificationOperations = []contracts.Operation{
	contracts.OpFileWrite, contracts.OpFileTruncate, contracts.OpFileCreate, contracts.OpDirectoryCreate,
	contracts.OpFileDelete, contracts.OpDirectoryDelete, contracts.OpFileRename, contracts.OpFileMove,
	contracts.OpPermissionChange, contracts.OpOwnerChange, contracts.OpGroupChange, contracts.OpACLChange,
	contracts.OpMetadataChange, contracts.OpFileAttributeChange, contracts.OpExtendedAttributeChange,
	contracts.OpSymlinkCreate, contracts.OpHardlinkCreate,
}

// replacementOperations lists operations able to replace executable content or names.
var replacementOperations = []contracts.Operation{
	contracts.OpFileWrite, contracts.OpFileTruncate, contracts.OpFileCreate,
	contracts.OpFileRename, contracts.OpFileMove, contracts.OpHardlinkCreate, contracts.OpSymlinkCreate,
}

func opIn(op contracts.Operation, set []contracts.Operation) bool {
	for _, o := range set {
		if o == op {
			return true
		}
	}
	return false
}

// pathHasAnyPrefix reports whether p equals or is beneath any prefix, using directory boundaries.
// Comparison is case-insensitive for Windows-style paths and case-sensitive otherwise.
func pathHasAnyPrefix(p string, prefixes []string) bool {
	if p == "" {
		return false
	}
	np := NormalizePath(p)
	for _, pref := range prefixes {
		npref := NormalizePath(pref)
		if pathMatchesRoot(np, npref, true, looksWindowsPath(npref)) {
			return true
		}
	}
	return false
}

// IsSystemPath reports whether p lies within a well-known OS system directory.
func IsSystemPath(p string) bool { return pathHasAnyPrefix(p, systemPathPrefixes) }

// IsSystemConfigPath reports whether p lies within a well-known OS configuration directory.
func IsSystemConfigPath(p string) bool { return pathHasAnyPrefix(p, systemConfigPrefixes) }

// IsExecutablePath reports whether p looks like executable code by location or extension, or
// whether observed metadata carries executable permission bits.
func IsExecutablePath(p string, metas ...*contracts.FileMetadata) bool {
	if p == "" {
		return false
	}
	ext := strings.ToLower(strings.TrimPrefix(filepath.Ext(p), "."))
	if ext == "" && looksWindowsPath(p) {
		// filepath.Ext does not split on backslashes on Unix builds.
		if i := strings.LastIndexAny(p, `\/`); i >= 0 {
			base := p[i+1:]
			if j := strings.LastIndex(base, "."); j >= 0 {
				ext = strings.ToLower(base[j+1:])
			}
		}
	}
	for _, e := range executableExtensions {
		if ext == e {
			return true
		}
	}
	if pathHasAnyPrefix(p, binaryDirPrefixes) {
		return true
	}
	for _, m := range metas {
		if m != nil && m.Mode&0o111 != 0 && m.Mode&0o40000 == 0 {
			return true
		}
	}
	return false
}

// eventTargetPaths returns the paths an event can affect (current, old and new names).
func eventTargetPaths(ev contracts.Event) []string {
	out := make([]string, 0, 3)
	for _, p := range []string{ev.CurrentPath, ev.NewPath, ev.OldPath} {
		if p != "" {
			out = append(out, p)
		}
	}
	return out
}

// sqlPrefixClause builds a parameterized "column equals or is beneath any of prefixes" predicate.
// Prefixes are normalized exactly like stored paths (Enricher uses NormalizePath), so a user typing
// `C:\Windows` matches stored `C:/Windows/...`. LIKE is ASCII case-insensitive in SQLite, which is
// correct for Windows/macOS paths and a documented, conservative over-match on Linux.
func sqlPrefixClause(col string, prefixes []string) (string, []any) {
	parts := make([]string, 0, len(prefixes))
	args := make([]any, 0, len(prefixes)*2)
	for _, p := range prefixes {
		norm := NormalizePath(p)
		if norm == "" {
			continue
		}
		sep := "/"
		if strings.HasPrefix(norm, `\Device\`) {
			sep = `\`
		}
		clean := strings.TrimRight(norm, `/\`)
		if clean == "" {
			// Root "/" matches every absolute path.
			parts = append(parts, "("+col+" LIKE ? ESCAPE '!')")
			args = append(args, escapeLike(sep)+"%")
			continue
		}
		parts = append(parts, "("+col+" LIKE ? ESCAPE '!' OR "+col+" LIKE ? ESCAPE '!')")
		args = append(args, escapeLike(clean), escapeLike(clean+sep)+"%")
	}
	if len(parts) == 0 {
		return "", nil
	}
	return "(" + strings.Join(parts, " OR ") + ")", args
}

// escapeLike escapes SQL LIKE wildcards in user or constant input using '!' as the escape char,
// so values containing % or _ (common in paths) match literally.
func escapeLike(v string) string {
	r := strings.NewReplacer("!", "!!", "%", "!%", "_", "!_")
	return r.Replace(v)
}
