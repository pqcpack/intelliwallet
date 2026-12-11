package configuration

import (
	"context"
	"encoding/base32"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/fswatch-agent/contracts"
)

type fakeIPC struct {
	allow bool
	err   string
}

func (f fakeIPC) Call(_ context.Context, req contracts.ControlRequest) (contracts.ControlResponse, error) {
	if req.Action == "ValidatePath" {
		return contracts.ControlResponse{OK: true}, nil
	}
	if !f.allow {
		return contracts.ControlResponse{OK: false, Error: f.err}, nil
	}
	return contracts.ControlResponse{OK: true}, nil
}

func TestArgon2idBootstrapLockoutAndSessions(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "cfg.db")
	repo, err := OpenRepository(dbPath)
	if err != nil {
		t.Fatalf("OpenRepository: %v", err)
	}
	defer repo.Close()

	ctx := context.Background()
	if _, err := repo.BootstrapAdmin(ctx, "secadmin", "short"); err == nil {
		t.Fatal("expected weak bootstrap password to be rejected")
	}
	acc, err := repo.BootstrapAdmin(ctx, "secadmin", "VeryStrongPass!2026")
	if err != nil {
		t.Fatalf("BootstrapAdmin: %v", err)
	}
	if acc.Role != contracts.RoleAdministrator || !VerifyPasswordArgon2id("VeryStrongPass!2026", acc.PasswordHash) {
		t.Fatal("Argon2id verification failed")
	}
	if _, err := repo.BootstrapAdmin(ctx, "secadmin2", "AnotherStrongPass!2026"); err == nil {
		t.Fatal("expected duplicate admin bootstrap to be rejected")
	}

	// Failed-login lockout check
	for i := 0; i < 5; i++ {
		if _, _, err := repo.Authenticate(ctx, "secadmin", "wrong-pass", "127.0.0.1"); err == nil {
			t.Fatal("expected failed login error")
		}
	}
	if _, _, err := repo.Authenticate(ctx, "secadmin", "VeryStrongPass!2026", "127.0.0.1"); err == nil || !strings.Contains(err.Error(), "locked") {
		t.Fatalf("expected account lockout after 5 failures, got %v", err)
	}

	// Create operator and authenticate cleanly
	if _, err := repo.CreateUser(ctx, "ops1", "OperatorPass!2026", contracts.RoleOperator); err != nil {
		t.Fatalf("CreateUser: %v", err)
	}
	tok, sess, err := repo.Authenticate(ctx, "ops1", "OperatorPass!2026", "127.0.0.1")
	if err != nil {
		t.Fatalf("Authenticate operator: %v", err)
	}
	if got, err := repo.ValidateSession(ctx, tok); err != nil || got.Role != contracts.RoleOperator || got.CSRFToken != sess.CSRFToken {
		t.Fatalf("ValidateSession failed: %+v err=%v", got, err)
	}
	_ = repo.RevokeSession(ctx, tok)
	if _, err := repo.ValidateSession(ctx, tok); err == nil {
		t.Fatal("expected revoked session to fail validation")
	}
}

func TestConfigActivationRollbackAndYAMLBackup(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "config_act.db")
	repo, err := OpenRepository(dbPath)
	if err != nil {
		t.Fatalf("OpenRepository: %v", err)
	}
	defer repo.Close()

	ctx := context.Background()
	goodMgr := NewManager(repo, fakeIPC{allow: true}, "tok")

	p1 := contracts.MonitoringProfile{
		Name:                "ssh-configs",
		Path:                "/etc/ssh",
		OS:                  runtime.GOOS,
		Enabled:             true,
		Recursive:           true,
		SymlinkPolicy:       contracts.SymlinkNoFollow,
		MountBoundaryPolicy: contracts.MountBoundaryStayOnDevice,
		OperationPolicies:   contracts.DefaultOperationPolicy(),
		AlertPolicies:       contracts.AlertPolicy{Enabled: true, AlertDenied: true, Severity: contracts.SeverityHigh},
	}
	saved1, rev1, err := goodMgr.SaveProfileAndActivate(ctx, p1, "admin", "127.0.0.1", true)
	if err != nil || !rev1.ActivationSucceeded || rev1.Status != "ACTIVE" {
		t.Fatalf("SaveProfileAndActivate failed: rev=%+v err=%v", rev1, err)
	}

	// Now simulate service activation rejection -> MUST roll back to rev1!
	badMgr := NewManager(repo, fakeIPC{allow: false, err: "simulated driver reload failure"}, "tok")
	p2 := saved1
	p2.Path = "/srv/broken"
	_, rev2, err := badMgr.SaveProfileAndActivate(ctx, p2, "admin", "127.0.0.1", false)
	if err == nil || !rev2.RollbackRequired || rev2.Status != "ROLLED_BACK" {
		t.Fatalf("expected rollback on failed activation, got rev=%+v err=%v", rev2, err)
	}

	snap, st, err := repo.GetActiveSnapshot(ctx)
	if err != nil || st.ActiveRevision != rev1.Revision || len(snap.Profiles) != 1 || snap.Profiles[0].Path != "/etc/ssh" {
		t.Fatalf("active snapshot should still be /etc/ssh rev=%d, got st=%+v profiles=%+v err=%v", rev1.Revision, st, snap.Profiles, err)
	}

	// Optional YAML backup export & import
	yamlBytes, err := repo.ExportYAML(ctx)
	if err != nil || !strings.Contains(string(yamlBytes), "/etc/ssh") {
		t.Fatalf("ExportYAML failed: %v", err)
	}
	if _, err := repo.ImportYAML(ctx, yamlBytes, "admin"); err != nil {
		t.Fatalf("ImportYAML failed: %v", err)
	}
}

func TestAuthenticatedLocalIPCServerAndClient(t *testing.T) {
	dir := t.TempDir()
	sock := filepath.Join(dir, "test.sock")
	tok, err := EnsureIPCToken(dir)
	if err != nil {
		t.Fatalf("EnsureIPCToken: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	srv := NewIPCServer(sock, tok, func(_ context.Context, req contracts.ControlRequest) contracts.ControlResponse {
		if req.Action == "Ping" {
			return contracts.ControlResponse{OK: true, Payload: []byte(`{"pong":true}`)}
		}
		return contracts.ControlResponse{OK: false, Error: errors.New("unknown action").Error()}
	})
	if err := srv.Start(ctx); err != nil {
		t.Fatalf("IPCServer.Start: %v", err)
	}
	defer srv.Close()

	cli := NewIPCClient(sock)
	// Unauthorized request with bad token must be rejected
	unauthResp, err := cli.Call(ctx, contracts.ControlRequest{RequestID: "1", AuthToken: "wrong-token", Action: "Ping"})
	if err != nil || unauthResp.OK {
		t.Fatalf("expected unauthenticated IPC rejection, got resp=%+v err=%v", unauthResp, err)
	}

	okResp, err := cli.Call(ctx, contracts.ControlRequest{RequestID: "2", AuthToken: tok, Action: "Ping"})
	if err != nil || !okResp.OK {
		t.Fatalf("expected authorized IPC success, got resp=%+v err=%v", okResp, err)
	}
}

func TestNormalizedTablesSetupTokenAndTOTPMFA(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "norm.db")
	repo, err := OpenRepository(dbPath)
	if err != nil {
		t.Fatalf("OpenRepository: %v", err)
	}
	defer repo.Close()

	ctx := context.Background()

	// Verify all 8 required tables exist.
	for _, tbl := range []string{
		"monitoring_profiles", "monitoring_roots", "operation_policies", "alert_policies",
		"configuration_revisions", "configuration_audit", "control_users", "control_sessions",
	} {
		var name string
		if err := repo.db.QueryRowContext(ctx, `SELECT name FROM sqlite_master WHERE type='table' AND name=?`, tbl).Scan(&name); err != nil {
			t.Fatalf("missing required normalized SQLite table %q: %v", tbl, err)
		}
	}

	// Verify ConfigurationManager lifecycle populates monitoring_roots, operation_policies, alert_policies, configuration_audit.
	mgr := NewConfigurationManager(repo, fakeIPC{allow: true}, "tok")
	p, rev, err := mgr.CreateProfile(ctx, contracts.MonitoringProfile{
		Name:                "norm-root",
		Path:                dir,
		OS:                  runtime.GOOS,
		Enabled:             true,
		Recursive:           true,
		SymlinkPolicy:       contracts.SymlinkNoFollow,
		MountBoundaryPolicy: contracts.MountBoundaryStayOnDevice,
		OperationPolicies:   contracts.DefaultOperationPolicy(),
		AlertPolicies:       contracts.AlertPolicy{Enabled: true, AlertDenied: true, Severity: contracts.SeverityCritical},
	}, "setup-admin", "127.0.0.1")
	if err != nil || !rev.ActivationSucceeded {
		t.Fatalf("CreateProfile: rev=%+v err=%v", rev, err)
	}
	var cnt int
	for _, q := range []string{
		`SELECT COUNT(1) FROM monitoring_roots WHERE profile_id=? AND enabled=1`,
		`SELECT COUNT(1) FROM operation_policies WHERE profile_id=? AND open_attempt=1`,
		`SELECT COUNT(1) FROM alert_policies WHERE profile_id=? AND severity='CRITICAL'`,
	} {
		if err := repo.db.QueryRowContext(ctx, q, p.ID).Scan(&cnt); err != nil || cnt != 1 {
			t.Fatalf("query %q expected 1 row, got cnt=%d err=%v", q, cnt, err)
		}
	}

	// Verify one-time setup token bootstrap & deletion.
	setupTok, err := EnsureSetupToken(dir)
	if err != nil {
		t.Fatalf("EnsureSetupToken: %v", err)
	}
	if _, err := repo.BootstrapAdminWithSetupToken(ctx, dir, "bad-token", "rootadmin", "VeryStrongPass!2026"); err == nil {
		t.Fatal("expected invalid setup token to be rejected")
	}
	adminAcc, err := repo.BootstrapAdminWithSetupToken(ctx, dir, setupTok, "rootadmin", "VeryStrongPass!2026")
	if err != nil {
		t.Fatalf("BootstrapAdminWithSetupToken: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "setup.token")); !os.IsNotExist(err) {
		t.Fatalf("expected one-time setup.token to be deleted after bootstrap")
	}

	// Verify optional RFC 6238 TOTP MFA.
	secret, err := GenerateTOTPSecret()
	if err != nil {
		t.Fatalf("GenerateTOTPSecret: %v", err)
	}
	if err := repo.SetUserMFA(ctx, adminAcc.UserID, true, secret); err != nil {
		t.Fatalf("SetUserMFA: %v", err)
	}
	if _, _, err := repo.Authenticate(ctx, "rootadmin", "VeryStrongPass!2026", "127.0.0.1"); err == nil {
		t.Fatal("expected MFA-enabled account login without code to fail")
	}
	rawKey, _ := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(secret)
	code := hotpCode(rawKey, uint64(time.Now().UTC().Unix()/30))
	if _, _, err := repo.AuthenticateWithMFA(ctx, "rootadmin", "VeryStrongPass!2026", code, "127.0.0.1"); err != nil {
		t.Fatalf("expected valid TOTP code login to succeed, got %v", err)
	}
}

func BenchmarkSQLiteApplyConfiguration(b *testing.B) {
	dir := b.TempDir()
	repo, err := OpenRepository(filepath.Join(dir, "bench_cfg.db"))
	if err != nil {
		b.Fatal(err)
	}
	defer repo.Close()
	mgr := NewConfigurationManager(repo, fakeIPC{allow: true}, "tok")
	ctx := context.Background()
	p := contracts.MonitoringProfile{
		Name:                "bench-root",
		Path:                dir,
		OS:                  runtime.GOOS,
		Enabled:             true,
		Recursive:           true,
		SymlinkPolicy:       contracts.SymlinkNoFollow,
		MountBoundaryPolicy: contracts.MountBoundaryStayOnDevice,
		OperationPolicies:   contracts.DefaultOperationPolicy(),
		AlertPolicies:       contracts.AlertPolicy{Enabled: true, AlertDenied: true, Severity: contracts.SeverityHigh},
	}
	saved, _, err := mgr.CreateProfile(ctx, p, "bench", "127.0.0.1")
	if err != nil {
		b.Fatal(err)
	}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, _, err := mgr.UpdateProfile(ctx, saved, "bench", "127.0.0.1"); err != nil {
			b.Fatal(err)
		}
	}
}
