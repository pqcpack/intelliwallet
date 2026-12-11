//go:build linux

package platformlinux

import (
	"context"
	"os"
	"strings"

	"github.com/fswatch-agent/contracts"
)

// DynamicCapabilities probes actual Linux host capabilities (compiled BPF ELF, BPF LSM,
// effective kernel capabilities, fanotify, and audit log readability) rather than returning
// static assumptions.
func (c *Collector) DynamicCapabilities(_ context.Context) contracts.PlatformCapabilities {
	hasObj := c.ebpf != nil && c.ebpf.Available()
	hasLSM := linuxHasBPFLSM()
	hasCap := linuxHasEffectiveCaps()
	hasAudit := c.cfg.AuditLogPath != "" && fileReadable(c.cfg.AuditLogPath)

	privStatus := contracts.CapSupported
	privReason := "running with kernel monitoring capabilities"
	if !hasCap {
		privStatus = contracts.CapRequiresPrivilege
		privReason = "requires CAP_BPF/CAP_SYS_ADMIN/CAP_AUDIT_READ (effective capabilities are currently empty)"
	} else if !hasObj {
		privStatus = contracts.CapPartiallySupported
		privReason = "eBPF ELF object missing; compile ebpf/fswatch.bpf.o with clang"
	}

	var opCaps []contracts.OperationCapability
	for _, op := range contracts.AllOperations() {
		st := privStatus
		attemptsObs := hasCap && (hasObj || c.cfg.EnableFanotify)
		outcomesObs := hasCap && (hasObj || hasAudit)
		lim := ""
		if !hasCap {
			lim = privReason
		} else if !hasObj {
			lim = privReason
		}
		if op == contracts.OpFileCopy {
			st = contracts.CapPartiallySupported
			lim = "Linux user-space copies appear as FILE_READ + FILE_WRITE unless copy_file_range is used"
		}
		if (op == contracts.OpACLChange || op == contracts.OpMetadataRead || op == contracts.OpDirectoryTraverse) && !hasLSM && hasCap {
			st = contracts.CapPartiallySupported
			lim = "requires kernel CONFIG_BPF_LSM=y and lsm=...,bpf boot parameter for pre-op LSM observation"
		}
		if op == contracts.OpFileWrite {
			if lim != "" {
				lim += "; "
			}
			lim += "fanotify does not observe direct mmap/msync page writes (covered via eBPF lsm/mmap_file)"
		}
		opCaps = append(opCaps, contracts.OperationCapability{
			Operation:              op,
			Label:                  string(op),
			Category:               opCategory(op),
			Status:                 st,
			AttemptsObservable:     attemptsObs,
			OutcomesObservable:     outcomesObs,
			ActorIdentified:        true,
			RemoteSessionAvailable: true,
			Limitations:            lim,
			RequiredPrivileges:     "CAP_BPF, CAP_PERFMON, CAP_SYS_ADMIN, CAP_DAC_READ_SEARCH, CAP_AUDIT_READ",
		})
	}

	caps := c.Capabilities()
	caps.NativeArtifactCompiled = hasObj
	caps.PreOperationAttempts = hasCap && (hasObj || c.cfg.EnableFanotify)
	caps.PostOperationResults = hasCap && (hasObj || hasAudit)
	caps.OperationCapabilities = opCaps
	caps.PrivilegeSummary = privReason
	return caps
}

func linuxHasBPFLSM() bool {
	raw, err := os.ReadFile("/sys/kernel/security/lsm")
	if err != nil {
		return false
	}
	for _, item := range strings.Split(strings.TrimSpace(string(raw)), ",") {
		if strings.TrimSpace(item) == "bpf" {
			return true
		}
	}
	return false
}

func linuxHasEffectiveCaps() bool {
	raw, err := os.ReadFile("/proc/self/status")
	if err != nil {
		return false
	}
	for _, line := range strings.Split(string(raw), "\n") {
		if strings.HasPrefix(line, "CapEff:") {
			val := strings.TrimSpace(strings.TrimPrefix(line, "CapEff:"))
			return val != "" && strings.TrimLeft(val, "0") != ""
		}
	}
	return false
}

func fileReadable(p string) bool {
	f, err := os.Open(p)
	if err != nil {
		return false
	}
	_ = f.Close()
	return true
}

func opCategory(op contracts.Operation) string {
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
