package platformwindows

import (
	"errors"
	"path"
	"strings"

	"github.com/fswatch-agent/contracts"
)

// SanitizeWindowsDirPath validates DOS drive paths (C:\...) and UNC paths (\\server\share\...)
// while strictly blocking ".." traversal, null bytes, and path-injection patterns.
func SanitizeWindowsDirPath(raw string) (string, error) {
	p := strings.TrimSpace(raw)
	if p == "" {
		return "", errors.New("Windows directory path must not be empty")
	}
	if strings.ContainsRune(p, 0) {
		return "", errors.New("path contains null byte")
	}
	slashed := strings.ReplaceAll(p, `\`, `/`)
	for _, seg := range strings.Split(slashed, "/") {
		if seg == ".." {
			return "", errors.New("path traversal '..' is forbidden")
		}
	}
	if strings.HasPrefix(p, `\\?\`) || strings.HasPrefix(p, `//?/`) {
		return "", errors.New("raw extended device prefix \\\\?\\ is forbidden in browser")
	}
	// Reject NT kernel object paths in UI browser
	if strings.HasPrefix(strings.ToLower(p), `\device\`) {
		return "", errors.New("use DOS drive or UNC path rather than \\Device\\ path")
	}
	// UNC path: \\server\share\...
	if strings.HasPrefix(slashed, "//") {
		rest := strings.TrimLeft(slashed, "/")
		parts := strings.Split(rest, "/")
		if len(parts) < 2 || parts[0] == "" || parts[1] == "" {
			return "", errors.New("UNC path must specify \\\\server\\share")
		}
		cleaned := path.Clean("/" + rest)
		return `\\` + strings.ReplaceAll(strings.TrimPrefix(cleaned, "/"), "/", `\`), nil
	}
	// DOS drive path: C:\...
	if len(slashed) >= 2 && ((slashed[0] >= 'A' && slashed[0] <= 'Z') || (slashed[0] >= 'a' && slashed[0] <= 'z')) && slashed[1] == ':' {
		drive := strings.ToUpper(slashed[:2])
		rest := slashed[2:]
		if rest == "" || rest == "/" {
			return drive + `\`, nil
		}
		cleaned := path.Clean("/" + strings.TrimLeft(rest, "/"))
		return drive + strings.ReplaceAll(cleaned, "/", `\`), nil
	}
	return "", errors.New("Windows path must be a drive path (C:\\...) or UNC path (\\\\server\\share)")
}

// WindowsCapabilitiesBaseline constructs the baseline dynamic capability matrix for Windows.
func WindowsCapabilitiesBaseline(driverConnected, elevated bool) []contracts.OperationCapability {
	status := contracts.CapSupported
	reason := "Minifilter port connected and running elevated"
	if !elevated {
		status = contracts.CapRequiresPrivilege
		reason = "Windows service requires Administrator / LocalSystem privileges to connect to \\FSWatchFilterPort"
	} else if !driverConnected {
		status = contracts.CapRequiresPrivilege
		reason = "fswatch_minifilter.sys driver not loaded or communication port disconnected"
	}

	var out []contracts.OperationCapability
	for _, op := range contracts.AllOperations() {
		st := status
		lim := reason
		obsAttempt := driverConnected
		obsOutcome := driverConnected
		if op == contracts.OpFileCopy {
			st = contracts.CapPartiallySupported
			lim = "Windows user-space file copies are observed as FILE_READ + FILE_WRITE (unless CopyOffload/SMB)"
		}
		if op == contracts.OpFileExecute && driverConnected {
			lim = "Observed via IRP_MJ_CREATE with FILE_EXECUTE desired access"
		}
		out = append(out, contracts.OperationCapability{
			Operation:              op,
			Label:                  string(op),
			Category:               winOpCategory(op),
			Status:                 st,
			AttemptsObservable:     obsAttempt,
			OutcomesObservable:     obsOutcome,
			ActorIdentified:        true,
			RemoteSessionAvailable: true,
			Limitations:            lim,
			RequiredPrivileges:     "LocalSystem / SeSecurityPrivilege + signed fswatch_minifilter.sys",
		})
	}
	return out
}

func winOpCategory(op contracts.Operation) string {
	switch op {
	case contracts.OpFileOpen, contracts.OpFileRead, contracts.OpFileWrite, contracts.OpFileExecute, contracts.OpDirectoryList, contracts.OpDirectoryTraverse, contracts.OpMetadataRead:
		return "Access monitoring"
	case contracts.OpFileCreate, contracts.OpDirectoryCreate, contracts.OpFileTruncate:
		return "Creation and modification"
	case contracts.OpFileDelete, contracts.OpDirectoryDelete, contracts.OpFileRename, contracts.OpFileMove, contracts.OpFileCopy:
		return "Deletion and movement"
	case contracts.OpPermissionChange, contracts.OpOwnerChange, contracts.OpGroupChange, contracts.OpACLChange, contracts.OpExtendedAttributeChange, contracts.OpMetadataChange, contracts.OpFileAttributeChange:
		return "Security metadata"
	default:
		return "Links"
	}
}
