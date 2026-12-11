package contracts

import "testing"

func TestAllOperationsValid(t *testing.T) {
	ops := AllOperations()
	if len(ops) != 24 {
		t.Fatalf("expected 24 canonical operations, got %d", len(ops))
	}
	seen := make(map[Operation]bool, len(ops))
	for _, op := range ops {
		if !op.IsValid() {
			t.Fatalf("operation %q reported invalid", op)
		}
		if seen[op] {
			t.Fatalf("duplicate operation %q", op)
		}
		seen[op] = true
	}
	if Operation("UNKNOWN_OP").IsValid() {
		t.Fatal("expected UNKNOWN_OP to be invalid")
	}
}

func TestConfigValidationEnforcesSecurityInvariants(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Monitoring.ProtectedPaths = []ProtectedRootConfig{{
		ID:          "secrets",
		Path:        "/etc/secrets",
		Recursive:   true,
		SymlinkMode: SymlinkResolveWithinRoot,
	}}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("expected valid default config, got %v", err)
	}

	badMonitorOnly := cfg
	badMonitorOnly.Agent.MonitorOnly = false
	if err := badMonitorOnly.Validate(); err == nil {
		t.Fatal("expected monitor_only=false to be rejected")
	}

	badContent := cfg
	badContent.Monitoring.RecordContentByDefault = true
	if err := badContent.Validate(); err == nil {
		t.Fatal("expected record_content_by_default=true to be rejected")
	}

	badTraversal := cfg
	badTraversal.Monitoring.ProtectedPaths = []ProtectedRootConfig{{Path: "/etc/../etc/shadow"}}
	if err := badTraversal.Validate(); err == nil {
		t.Fatal("expected path traversal segment '..' to be rejected")
	}
}
