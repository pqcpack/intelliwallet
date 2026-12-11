package main

import (
	"context"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/fswatch-agent/configuration"
	"github.com/fswatch-agent/contracts"
	"github.com/fswatch-agent/core"
)

type archTestCollector struct{}

func (a *archTestCollector) Name() string { return "arch-test-collector" }
func (a *archTestCollector) Capabilities() contracts.PlatformCapabilities {
	return contracts.PlatformCapabilities{OS: "test", BackendName: "arch-test"}
}
func (a *archTestCollector) Start(context.Context, []contracts.ProtectedRootConfig, chan<- contracts.Event) error {
	return nil
}
func (a *archTestCollector) Stop(context.Context) error { return nil }
func (a *archTestCollector) Health() contracts.HealthStatus {
	return contracts.HealthStatus{State: contracts.HealthHealthy, Backend: a.Name(), Connected: true}
}

func TestMinimalArchitectureCollectorContract(t *testing.T) {
	var src contracts.EventSource = &archTestCollector{}
	if src.Name() != "arch-test-collector" || !src.Health().Connected {
		t.Fatalf("unexpected arch test collector state: %+v", src.Health())
	}
}

func TestWorkspaceArchitectureIsolation(t *testing.T) {
	// 1. main.go must contain zero platform-specific imports or OS monitoring logic.
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, "main.go", nil, parser.ImportsOnly)
	if err != nil {
		t.Fatalf("parse main.go: %v", err)
	}
	for _, imp := range f.Imports {
		path := strings.Trim(imp.Path.Value, `"`)
		if strings.Contains(path, "platform-") || strings.Contains(path, "golang.org/x/sys") || path == "syscall" {
			t.Fatalf("main.go contains forbidden OS-specific import %q", path)
		}
	}

	// 2. Common modules (contracts, core, configuration, controlplane) must never import any platform-* module.
	//    controlplane must also stay completely free of golang.org/x/sys or syscall.
	for _, modDir := range []string{"modules/contracts", "modules/core", "modules/configuration", "modules/controlplane"} {
		entries, err := os.ReadDir(modDir)
		if err != nil {
			t.Fatalf("readdir %s: %v", modDir, err)
		}
		for _, e := range entries {
			if e.IsDir() || !strings.HasSuffix(e.Name(), ".go") {
				continue
			}
			pf, err := parser.ParseFile(fset, filepath.Join(modDir, e.Name()), nil, parser.ImportsOnly)
			if err != nil {
				t.Fatalf("parse %s: %v", e.Name(), err)
			}
			for _, imp := range pf.Imports {
				p := strings.Trim(imp.Path.Value, `"`)
				if strings.Contains(p, "platform-linux") || strings.Contains(p, "platform-windows") || strings.Contains(p, "platform-darwin") {
					t.Fatalf("%s/%s imports forbidden platform module %q", modDir, e.Name(), p)
				}
				if modDir == "modules/controlplane" && (strings.Contains(p, "golang.org/x/sys") || p == "syscall") {
					t.Fatalf("%s/%s imports forbidden OS-specific package %q", modDir, e.Name(), p)
				}
			}
		}
	}

	// 3. Platform modules must never import one another or core.
	plats := []string{"platform-linux", "platform-windows", "platform-darwin"}
	for _, self := range plats {
		modDir := filepath.Join("modules", self)
		entries, err := os.ReadDir(modDir)
		if err != nil {
			t.Fatalf("readdir %s: %v", modDir, err)
		}
		for _, e := range entries {
			if e.IsDir() || !strings.HasSuffix(e.Name(), ".go") {
				continue
			}
			pf, err := parser.ParseFile(fset, filepath.Join(modDir, e.Name()), nil, parser.ImportsOnly)
			if err != nil {
				t.Fatalf("parse %s/%s: %v", self, e.Name(), err)
			}
			for _, imp := range pf.Imports {
				p := strings.Trim(imp.Path.Value, `"`)
				if strings.Contains(p, "github.com/fswatch-agent/core") {
					t.Fatalf("%s/%s must not import core", self, e.Name())
				}
				for _, other := range plats {
					if other != self && strings.Contains(p, other) {
						t.Fatalf("%s/%s imports sibling platform module %q", self, e.Name(), p)
					}
				}
			}
		}
	}
}

func TestConfigTemplatesValidateCleanly(t *testing.T) {
	t.Setenv("SMTP_PASSWORD", "secret")
	t.Setenv("ALERT_WEBHOOK_URL", "https://siem.example.internal/hook")
	t.Setenv("ALERT_WEBHOOK_SECRET", "hmac")
	t.Setenv("FSWATCH_SMTP_USER", "mailer")
	t.Setenv("FSWATCH_SMTP_PASSWORD", "secret")
	t.Setenv("FSWATCH_WEBHOOK_TOKEN", "tok")
	t.Setenv("FSWATCH_WEBHOOK_HMAC_SECRET", "hmac")
	t.Setenv("FSWATCH_DARWIN_TEAM_ID", "TEAM123456")

	for _, file := range []string{
		"config.example.yml",
		"configs/config.linux.yaml",
		"configs/config.windows.yaml",
		"configs/config.darwin.yaml",
	} {
		cfg, err := core.LoadConfig(file)
		if err != nil {
			t.Fatalf("LoadConfig(%s) failed: %v", file, err)
		}
		if !cfg.Agent.MonitorOnly {
			t.Fatalf("%s must enforce monitor_only=true", file)
		}
	}
}

func TestCLIAdminBootstrapAndYAMLBackupModes(t *testing.T) {
	tmp := t.TempDir()
	dbPath := filepath.Join(tmp, "activity.db")
	stateDir := filepath.Join(tmp, "state")

	// 1. admin bootstrap requires >=12 char password and creates the first admin without defaults.
	if err := runCLI([]string{"admin", "bootstrap", "--state-dir", stateDir, "--db", dbPath, "--username", "secadmin", "--password", "StrongBootstrapPass!123"}); err != nil {
		t.Fatalf("admin bootstrap: %v", err)
	}
	// Second bootstrap attempt must fail cleanly.
	if err := runCLI([]string{"admin", "bootstrap", "--state-dir", stateDir, "--db", dbPath, "--username", "other", "--password", "StrongBootstrapPass!123"}); err == nil {
		t.Fatalf("expected duplicate admin bootstrap to fail")
	}

	// 2. Seed one monitoring profile, export YAML backup, and import into a second SQLite database.
	repo1, err := configuration.OpenRepository(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	watchDir := filepath.Join(tmp, "watched")
	_ = os.MkdirAll(watchDir, 0o755)
	_, _, err = repo1.UpsertProfileTx(context.Background(), contracts.MonitoringProfile{
		Name:                "CLIBackupTest",
		Path:                watchDir,
		Enabled:             true,
		Recursive:           true,
		SymlinkPolicy:       contracts.SymlinkNoFollow,
		MountBoundaryPolicy: contracts.MountBoundaryStayOnDevice,
		OperationPolicies:   contracts.DefaultOperationPolicy(),
	}, "secadmin", true)
	repo1.Close()
	if err != nil {
		t.Fatalf("UpsertProfileTx: %v", err)
	}

	ymlBackup := filepath.Join(tmp, "backup.yml")
	if err := runCLI([]string{"config", "export", "--state-dir", stateDir, "--db", dbPath, "--file", ymlBackup}); err != nil {
		t.Fatalf("config export: %v", err)
	}

	db2Path := filepath.Join(tmp, "restored.db")
	if err := runCLI([]string{"config", "import", "--state-dir", stateDir, "--db", db2Path, "--file", ymlBackup, "--actor", "restore-cli"}); err != nil {
		t.Fatalf("config import: %v", err)
	}
	repo2, err := configuration.OpenRepository(db2Path)
	if err != nil {
		t.Fatal(err)
	}
	defer repo2.Close()
	profs, err := repo2.ListProfiles(context.Background())
	if err != nil || len(profs) != 1 || profs[0].Name != "CLIBackupTest" {
		t.Fatalf("imported SQLite profiles mismatch: err=%v profs=%+v", err, profs)
	}
}
