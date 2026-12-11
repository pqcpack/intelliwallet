package controlplane

import (
	"bufio"
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha1"
	"database/sql"
	"encoding/base32"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/fswatch-agent/configuration"
	"github.com/fswatch-agent/contracts"
	"github.com/fswatch-agent/core"
)

// testCollector implements contracts.EventSource and contracts.LiveReloader for end-to-end
// controlplane -> IPC -> Engine -> Collector integration tests.
type testCollector struct {
	mu           sync.Mutex
	roots        []contracts.ProtectedRootConfig
	reloads      int
	failNextLoad bool
}

func (c *testCollector) Name() string { return "test-collector" }

func (c *testCollector) Capabilities() contracts.PlatformCapabilities {
	return contracts.PlatformCapabilities{
		OS:                       "test",
		BackendName:              "test-collector",
		PreOperationAttempts:     true,
		PostOperationResults:     true,
		DirectoryListingAttempts: true,
		ExecutionAttempts:        true,
		PermissionChangeAttempts: true,
	}
}

func (c *testCollector) DynamicCapabilities(context.Context) contracts.PlatformCapabilities {
	caps := c.Capabilities()
	caps.PrivilegeSummary = "Test probe OK"
	caps.OperationCapabilities = []contracts.OperationCapability{
		{Operation: contracts.OpFileOpen, Label: "Open Attempts", Category: "access", Status: contracts.CapSupported, AttemptsObservable: true, OutcomesObservable: true, ActorIdentified: true},
		{Operation: contracts.OpFileCopy, Label: "File Copy", Category: "delete_move", Status: contracts.CapPartiallySupported, AttemptsObservable: false, OutcomesObservable: true, Limitations: "Copy inferred in userspace"},
		{Operation: contracts.OpFileExecute, Label: "Execute", Category: "access", Status: contracts.CapRequiresPrivilege, AttemptsObservable: true, RequiredPrivileges: "root/SYSTEM/ES"},
	}
	return caps
}

func (c *testCollector) Start(ctx context.Context, _ []contracts.ProtectedRootConfig, _ chan<- contracts.Event) error {
	<-ctx.Done()
	return nil
}

func (c *testCollector) Stop(context.Context) error { return nil }

func (c *testCollector) Health() contracts.HealthStatus {
	return contracts.HealthStatus{State: contracts.HealthHealthy, Connected: true, Message: "ok"}
}

func (c *testCollector) ReloadRoots(_ context.Context, roots []contracts.ProtectedRootConfig) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.failNextLoad {
		c.failNextLoad = false
		return errors.New("simulated native collector load failure")
	}
	c.roots = append([]contracts.ProtectedRootConfig(nil), roots...)
	c.reloads++
	return nil
}

// testBrowser implements contracts.DirectoryBrowser scoped strictly inside rootDir.
type testBrowser struct {
	rootDir string
}

func (b *testBrowser) Roots(context.Context) ([]contracts.DirectoryEntry, error) {
	return []contracts.DirectoryEntry{{
		Name:       filepath.Base(b.rootDir),
		Path:       b.rootDir,
		Volume:     "testvol",
		IsDir:      true,
		Selectable: true,
	}}, nil
}

func (b *testBrowser) List(_ context.Context, path, search string, offset, limit int) ([]contracts.DirectoryEntry, int, error) {
	clean, err := b.sanitize(path)
	if err != nil {
		return nil, 0, err
	}
	entries, err := os.ReadDir(clean)
	if err != nil {
		return nil, 0, err
	}
	var out []contracts.DirectoryEntry
	for _, de := range entries {
		if !de.IsDir() {
			continue // Never expose regular files in DirectoryBrowser
		}
		if search != "" && !strings.Contains(strings.ToLower(de.Name()), strings.ToLower(search)) {
			continue
		}
		out = append(out, contracts.DirectoryEntry{
			Name:       de.Name(),
			Path:       filepath.Join(clean, de.Name()),
			IsDir:      true,
			Selectable: true,
		})
	}
	total := len(out)
	if offset > total {
		return nil, total, nil
	}
	end := offset + limit
	if limit <= 0 || end > total {
		end = total
	}
	return out[offset:end], total, nil
}

func (b *testBrowser) ValidatePath(_ context.Context, path string) (contracts.DirectoryEntry, error) {
	clean, err := b.sanitize(path)
	if err != nil {
		return contracts.DirectoryEntry{Path: path, Error: err.Error()}, err
	}
	info, err := os.Lstat(clean)
	if err != nil {
		return contracts.DirectoryEntry{Path: clean, Error: err.Error()}, err
	}
	if !info.IsDir() {
		return contracts.DirectoryEntry{Path: clean, IsDir: false}, errors.New("not a directory")
	}
	return contracts.DirectoryEntry{Name: filepath.Base(clean), Path: clean, IsDir: true, Selectable: true}, nil
}

func (b *testBrowser) sanitize(p string) (string, error) {
	if strings.Contains(p, "..") || strings.ContainsRune(p, '\x00') {
		return "", errors.New("path traversal or null byte rejected")
	}
	if p == "" {
		return b.rootDir, nil
	}
	abs, err := filepath.Abs(p)
	if err != nil {
		return "", err
	}
	rel, err := filepath.Rel(b.rootDir, abs)
	if err != nil || strings.HasPrefix(rel, "..") {
		return "", errors.New("path outside allowed browse root")
	}
	return abs, nil
}

type failingCaller struct {
	inner     configuration.ControlCaller
	failApply bool
}

func (f *failingCaller) Call(ctx context.Context, req contracts.ControlRequest) (contracts.ControlResponse, error) {
	if f.failApply && req.Action == "ApplyRevision" {
		return contracts.ControlResponse{RequestID: req.RequestID, OK: false, Error: "IPC activation refused by test harness"}, nil
	}
	return f.inner.Call(ctx, req)
}

func setupControlPlaneHarness(t *testing.T) (*Server, *core.Engine, *testCollector, *configuration.Repository, string, string) {
	t.Helper()
	tmp := t.TempDir()
	stateDir := filepath.Join(tmp, "state")
	dbPath := filepath.Join(stateDir, "activity.db")
	browseRoot := filepath.Join(tmp, "fsroot")
	subA := filepath.Join(browseRoot, "sensitive", "nested")
	if err := os.MkdirAll(subA, 0o755); err != nil {
		t.Fatal(err)
	}
	// Regular file must NOT appear in DirectoryBrowser listings and must be rejected by ValidatePath.
	if err := os.WriteFile(filepath.Join(browseRoot, "secret.txt"), []byte("top-secret"), 0o600); err != nil {
		t.Fatal(err)
	}

	repo, err := configuration.OpenRepository(dbPath)
	if err != nil {
		t.Fatalf("OpenRepository: %v", err)
	}
	t.Cleanup(func() { _ = repo.Close() })

	ctx := context.Background()
	if _, err := repo.BootstrapAdmin(ctx, "secadmin", "SuperStrongAdminPass!123"); err != nil {
		t.Fatalf("BootstrapAdmin: %v", err)
	}
	if _, err := repo.CreateUser(ctx, "secoperator", "OperatorPass!123", contracts.RoleOperator); err != nil {
		t.Fatalf("CreateUser operator: %v", err)
	}
	if _, err := repo.CreateUser(ctx, "secviewer", "ViewerPass!123", contracts.RoleViewer); err != nil {
		t.Fatalf("CreateUser viewer: %v", err)
	}

	snap, _, err := repo.GetActiveSnapshot(ctx)
	if err != nil {
		t.Fatalf("GetActiveSnapshot: %v", err)
	}
	cfg := configuration.BuildAgentConfig(dbPath, stateDir, snap)
	col := &testCollector{}
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	eng, err := core.NewEngineOptions(cfg, col, logger, true)
	if err != nil {
		t.Fatalf("NewEngineOptions: %v", err)
	}
	_ = eng.ReloadSnapshot(ctx, snap, dbPath, stateDir)

	token, err := configuration.EnsureIPCToken(stateDir)
	if err != nil {
		t.Fatalf("EnsureIPCToken: %v", err)
	}
	ipcAddr := configuration.DefaultIPCAddress(stateDir)
	browser := &testBrowser{rootDir: browseRoot}
	ipcSrv := configuration.NewIPCServer(ipcAddr, token, eng.NewIPCHandler(repo, browser, dbPath, stateDir))
	runCtx, cancel := context.WithCancel(context.Background())
	if err := ipcSrv.Start(runCtx); err != nil {
		cancel()
		t.Fatalf("ipcSrv.Start: %v", err)
	}
	go func() { _ = eng.Run(runCtx) }()
	t.Cleanup(func() {
		cancel()
		_ = ipcSrv.Close()
	})

	srv, err := NewServer(Options{
		DBPath:   dbPath,
		StateDir: stateDir,
		IPCAddr:  ipcAddr,
		BindAddr: "127.0.0.1:0",
		IPCToken: token,
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	t.Cleanup(func() { _ = srv.Close() })

	return srv, eng, col, repo, browseRoot, dbPath
}

func apiLogin(t *testing.T, ts *httptest.Server, username, password string) (*http.Client, string) {
	t.Helper()
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	cli := &http.Client{
		Jar: jar,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	body, _ := json.Marshal(map[string]string{"username": username, "password": password})
	resp, err := cli.Post(ts.URL+"/api/v1/auth/login", "application/json", bytes.NewReader(body))
	if err != nil {
		t.Fatalf("login post: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		raw, _ := io.ReadAll(resp.Body)
		t.Fatalf("login status %d for %s: %s", resp.StatusCode, username, string(raw))
	}
	var out struct {
		CSRFToken string `json:"csrf_token"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		t.Fatalf("decode login response: %v", err)
	}
	return cli, out.CSRFToken
}

func doJSONReq(t *testing.T, cli *http.Client, method, urlStr, csrf, origin string, body any) (*http.Response, []byte) {
	t.Helper()
	var r io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		r = bytes.NewReader(raw)
	}
	req, err := http.NewRequest(method, urlStr, r)
	if err != nil {
		t.Fatal(err)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if csrf != "" {
		req.Header.Set("X-CSRF-Token", csrf)
	}
	if origin != "" {
		req.Header.Set("Origin", origin)
	}
	resp, err := cli.Do(req)
	if err != nil {
		t.Fatalf("%s %s: %v", method, urlStr, err)
	}
	rawResp, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	return resp, rawResp
}

func TestControlPlaneSecurityAuthCSRFOriginXSSAndRBAC(t *testing.T) {
	srv, _, _, repo, browseRoot, dbPath := setupControlPlaneHarness(t)
	ts := httptest.NewServer(srv.Router())
	defer ts.Close()

	// 1. Unauthenticated access must fail closed (API -> 401, UI -> 303 to /login).
	anon := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, _ := doJSONReq(t, anon, http.MethodGet, ts.URL+"/api/v1/dashboard", "", "", nil)
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("unauthenticated API expected 401, got %d", resp.StatusCode)
	}
	resp, _ = doJSONReq(t, anon, http.MethodGet, ts.URL+"/", "", "", nil)
	if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != "/login" {
		t.Fatalf("unauthenticated UI expected 303 -> /login, got %d %q", resp.StatusCode, resp.Header.Get("Location"))
	}

	// 2. Security headers present on login page.
	resp, _ = doJSONReq(t, anon, http.MethodGet, ts.URL+"/login", "", "", nil)
	if resp.Header.Get("X-Frame-Options") != "DENY" || resp.Header.Get("Content-Security-Policy") == "" {
		t.Fatalf("missing security headers on /login: %+v", resp.Header)
	}

	// 3. Authenticate all 3 roles and enforce CSRF & Origin validation.
	adminCli, adminCSRF := apiLogin(t, ts, "secadmin", "SuperStrongAdminPass!123")
	opCli, opCSRF := apiLogin(t, ts, "secoperator", "OperatorPass!123")
	viewCli, viewCSRF := apiLogin(t, ts, "secviewer", "ViewerPass!123")

	profPayload := contracts.MonitoringProfile{
		Name:                "<script>alert('xss')</script>Sensitive",
		Description:         "XSS & checkbox test",
		Path:                filepath.Join(browseRoot, "sensitive"),
		Enabled:             true,
		Recursive:           true,
		SymlinkPolicy:       contracts.SymlinkNoFollow,
		MountBoundaryPolicy: contracts.MountBoundaryStayOnDevice,
		OperationPolicies:   contracts.DefaultOperationPolicy(),
		AlertPolicies:       contracts.AlertPolicy{Enabled: true, AlertDenied: true, AlertFailed: true, Severity: contracts.SeverityHigh},
	}

	// Missing CSRF token -> 403
	resp, _ = doJSONReq(t, adminCli, http.MethodPost, ts.URL+"/api/v1/monitoring/profiles", "", "", profPayload)
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("missing CSRF expected 403, got %d", resp.StatusCode)
	}
	// Cross-origin request -> 403
	resp, _ = doJSONReq(t, adminCli, http.MethodPost, ts.URL+"/api/v1/monitoring/profiles", adminCSRF, "https://evil.example", profPayload)
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("bad Origin expected 403, got %d", resp.StatusCode)
	}

	// 4. Viewer RBAC enforcement: read allowed, mutations / browse / settings / rollback / audit denied.
	resp, _ = doJSONReq(t, viewCli, http.MethodGet, ts.URL+"/api/v1/dashboard", "", "", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("viewer GET dashboard expected 200, got %d", resp.StatusCode)
	}
	for _, tc := range []struct {
		method string
		path   string
		body   any
	}{
		{http.MethodGet, "/api/v1/filesystem/roots", nil},
		{http.MethodPost, "/api/v1/monitoring/profiles", profPayload},
		{http.MethodPut, "/api/v1/settings", contracts.DefaultSystemSettings()},
		{http.MethodGet, "/api/v1/audit", nil},
		{http.MethodPost, "/api/v1/configuration/rollback/1", nil},
		{http.MethodGet, "/settings", nil},
		{http.MethodGet, "/audit", nil},
	} {
		resp, _ = doJSONReq(t, viewCli, tc.method, ts.URL+tc.path, viewCSRF, "", tc.body)
		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("viewer %s %s expected 403, got %d", tc.method, tc.path, resp.StatusCode)
		}
	}

	// 5. Operator RBAC: can browse & manage profiles, denied settings / users / rollback / API audit.
	resp, _ = doJSONReq(t, opCli, http.MethodGet, ts.URL+"/api/v1/filesystem/roots", "", "", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("operator GET roots expected 200, got %d", resp.StatusCode)
	}
	for _, tc := range []struct {
		method string
		path   string
		body   any
	}{
		{http.MethodPut, "/api/v1/settings", contracts.DefaultSystemSettings()},
		{http.MethodPost, "/api/v1/users", map[string]string{"username": "u2", "password": "StrongPassword!123", "role": "viewer"}},
		{http.MethodPost, "/api/v1/configuration/rollback/1", nil},
		{http.MethodGet, "/api/v1/audit", nil},
	} {
		resp, _ = doJSONReq(t, opCli, tc.method, ts.URL+tc.path, opCSRF, "", tc.body)
		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("operator %s %s expected 403, got %d", tc.method, tc.path, resp.StatusCode)
		}
	}

	// 6. Administrator creates profile with HTML payload -> XSS escaped when rendering /folders.
	resp, raw := doJSONReq(t, adminCli, http.MethodPost, ts.URL+"/api/v1/monitoring/profiles", adminCSRF, "", profPayload)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("admin create profile expected 201, got %d: %s", resp.StatusCode, string(raw))
	}
	resp, htmlBody := doJSONReq(t, adminCli, http.MethodGet, ts.URL+"/folders", "", "", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /folders expected 200, got %d", resp.StatusCode)
	}
	if strings.Contains(string(htmlBody), "<script>alert('xss')</script>") {
		t.Fatalf("unescaped XSS script tag rendered in /folders HTML")
	}
	if !strings.Contains(string(htmlBody), "&lt;script&gt;") {
		t.Fatalf("expected HTML-escaped script tag in /folders output")
	}

	// 7. Administrator /audit and /api/v1/audit record login + profile creation.
	resp, raw = doJSONReq(t, adminCli, http.MethodGet, ts.URL+"/api/v1/audit", "", "", nil)
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(raw), "SAVE_PROFILE") {
		t.Fatalf("expected SAVE_PROFILE in /api/v1/audit, got %d %s", resp.StatusCode, string(raw))
	}
	_ = repo

	// 8. Session expiration enforced via SQLite expires_at check.
	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	past := time.Now().UTC().Add(-2 * time.Hour).Format(time.RFC3339Nano)
	if _, err := db.Exec(`UPDATE control_sessions SET expires_at = ? WHERE username = 'secviewer'`, past); err != nil {
		t.Fatalf("expire viewer session: %v", err)
	}
	resp, _ = doJSONReq(t, viewCli, http.MethodGet, ts.URL+"/api/v1/dashboard", "", "", nil)
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expired session expected 401, got %d", resp.StatusCode)
	}
}

func TestControlPlaneDirectoryBrowserProfilesCheckboxesRollbackAndActivity(t *testing.T) {
	srv, eng, col, repo, browseRoot, _ := setupControlPlaneHarness(t)
	ts := httptest.NewServer(srv.Router())
	defer ts.Close()

	adminCli, csrf := apiLogin(t, ts, "secadmin", "SuperStrongAdminPass!123")

	// 1. DirectoryBrowser lists directories only (never secret.txt) and blocks traversal.
	resp, raw := doJSONReq(t, adminCli, http.MethodGet, ts.URL+"/api/v1/filesystem/directories?path="+browseRoot, "", "", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("BrowseDirectories expected 200, got %d: %s", resp.StatusCode, string(raw))
	}
	if strings.Contains(string(raw), "secret.txt") || !strings.Contains(string(raw), "sensitive") {
		t.Fatalf("unexpected DirectoryBrowser listing (file leaked or subdir missing): %s", string(raw))
	}
	resp, _ = doJSONReq(t, adminCli, http.MethodGet, ts.URL+"/api/v1/filesystem/directories?path="+browseRoot+"/../etc", "", "", nil)
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("path traversal expected 400, got %d", resp.StatusCode)
	}
	resp, _ = doJSONReq(t, adminCli, http.MethodPost, ts.URL+"/api/v1/configuration/validate", csrf, "", contracts.MonitoringProfile{
		Name: "FileTarget", Path: filepath.Join(browseRoot, "secret.txt"), SymlinkPolicy: contracts.SymlinkNoFollow,
		MountBoundaryPolicy: contracts.MountBoundaryStayOnDevice,
	})
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("validating regular file as root expected 400, got %d", resp.StatusCode)
	}

	// 2. Create profile with granular checkbox policy (OpenAttempt=true, ExecuteAttempt=false, ACLChange=false).
	pol := contracts.DefaultOperationPolicy()
	pol.ExecuteAttempt = false
	pol.ACLChange = false
	prof := contracts.MonitoringProfile{
		Name:                "PayrollRoot",
		Path:                filepath.Join(browseRoot, "sensitive"),
		Enabled:             true,
		Recursive:           true,
		SymlinkPolicy:       contracts.SymlinkNoFollow,
		MountBoundaryPolicy: contracts.MountBoundaryStayOnDevice,
		OperationPolicies:   pol,
		AlertPolicies:       contracts.AlertPolicy{Enabled: true, AlertDenied: true, AlertFailed: true, Severity: contracts.SeverityHigh},
	}
	resp, raw = doJSONReq(t, adminCli, http.MethodPost, ts.URL+"/api/v1/monitoring/profiles", csrf, "", prof)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create PayrollRoot failed %d: %s", resp.StatusCode, string(raw))
	}
	var created struct {
		Profile  contracts.MonitoringProfile     `json:"profile"`
		Revision contracts.ConfigurationRevision `json:"revision"`
	}
	if err := json.Unmarshal(raw, &created); err != nil {
		t.Fatal(err)
	}
	if created.Revision.Status != "ACTIVE" || !created.Revision.ActivationSucceeded {
		t.Fatalf("expected ACTIVE revision, got %+v", created.Revision)
	}

	// Verify collector received live ReloadRoots over IPC with exact checkbox mask!
	col.mu.Lock()
	reloadsAfterCreate := col.reloads
	var gotRoot contracts.ProtectedRootConfig
	if len(col.roots) == 1 {
		gotRoot = col.roots[0]
	}
	col.mu.Unlock()
	if reloadsAfterCreate == 0 || gotRoot.Monitor == nil {
		t.Fatalf("expected collector ReloadRoots activation, reloads=%d", reloadsAfterCreate)
	}
	if !gotRoot.Monitor.OpenAttempt || gotRoot.Monitor.ExecuteAttempt || gotRoot.Monitor.ACLAttempt {
		t.Fatalf("checkbox mask not propagated accurately to collector: %+v", gotRoot.Monitor)
	}

	// 3. Toggle ExecuteAttempt checkbox on via PUT /api/v1/monitoring/profiles/:id -> verify collector updated!
	prof.OperationPolicies.ExecuteAttempt = true
	resp, raw = doJSONReq(t, adminCli, http.MethodPut, ts.URL+"/api/v1/monitoring/profiles/"+created.Profile.ID, csrf, "", prof)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("update profile failed %d: %s", resp.StatusCode, string(raw))
	}
	col.mu.Lock()
	execNow := col.roots[0].Monitor.ExecuteAttempt
	col.mu.Unlock()
	if !execNow {
		t.Fatalf("expected ExecuteAttempt checkbox update to propagate to live collector")
	}

	// 4. Disable then enable profile -> verify active roots update over IPC.
	resp, _ = doJSONReq(t, adminCli, http.MethodPost, ts.URL+"/api/v1/monitoring/profiles/"+created.Profile.ID+"/disable", csrf, "", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("disable failed: %d", resp.StatusCode)
	}
	col.mu.Lock()
	disabledRoots := len(col.roots)
	col.mu.Unlock()
	if disabledRoots != 0 {
		t.Fatalf("expected 0 active collector roots after disable, got %d", disabledRoots)
	}
	resp, _ = doJSONReq(t, adminCli, http.MethodPost, ts.URL+"/api/v1/monitoring/profiles/"+created.Profile.ID+"/enable", csrf, "", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("enable failed: %d", resp.StatusCode)
	}

	// 5. Simulate IPC activation failure -> automatic rollback MUST preserve previous active profile!
	srv.mgr = configuration.NewManager(repo, &failingCaller{inner: srv.ipcClient, failApply: true}, srv.ipcToken)
	resp, raw = doJSONReq(t, adminCli, http.MethodPost, ts.URL+"/api/v1/monitoring/profiles", csrf, "", contracts.MonitoringProfile{
		Name:                "NestedSecond",
		Path:                filepath.Join(browseRoot, "sensitive", "nested"),
		Enabled:             true,
		Recursive:           true,
		SymlinkPolicy:       contracts.SymlinkNoFollow,
		MountBoundaryPolicy: contracts.MountBoundaryStayOnDevice,
		OperationPolicies:   contracts.DefaultOperationPolicy(),
	})
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("failed activation expected 400, got %d: %s", resp.StatusCode, string(raw))
	}
	var failOut struct {
		Revision contracts.ConfigurationRevision `json:"revision"`
	}
	_ = json.Unmarshal(raw, &failOut)
	if !failOut.Revision.RollbackRequired || failOut.Revision.Status != "ROLLED_BACK" {
		t.Fatalf("expected RollbackRequired=true & Status=ROLLED_BACK, got %+v", failOut.Revision)
	}
	profilesAfterRollback, err := repo.ListProfiles(context.Background())
	if err != nil || len(profilesAfterRollback) != 1 || profilesAfterRollback[0].Name != "PayrollRoot" {
		t.Fatalf("rollback failed to preserve prior active profile: err=%v profiles=%+v", err, profilesAfterRollback)
	}

	// 6. Seed attempt + denied + remote events in SQLite WAL via Engine Store & verify Activity filters & pagination.
	now := time.Now().UTC()
	targetFile := filepath.Join(browseRoot, "sensitive", "payroll.csv")
	err = eng.Store().InsertEventBatch(context.Background(), []contracts.Event{
		{
			EventID: "ev-attempt-1", CorrelationID: "corr-1", EventPhase: contracts.PhaseAttempt,
			AgentID: "agent-test", HostID: "host-test", OS: "linux", BootID: "boot-test", SourceBackend: "test-collector",
			Operation: contracts.OpFileRead, ObjectType: contracts.ObjectFile, CurrentPath: targetFile,
			Outcome: contracts.OutcomeDenied, NativeStatus: contracts.NativeStatusInfo{System: "errno", Code: 13, Name: "EACCES"},
			DenialReason: "permission denied", Attempted: true, AttributionConfidence: contracts.ConfidenceHigh,
			AttemptTimestamp: now, CollectionTimestamp: now, IngestionTimestamp: now,
			Actor:   contracts.Actor{Type: contracts.ActorRemoteUser, Username: "alice", AuthType: contracts.AuthSSH},
			Process: contracts.ProcessIdentity{PID: 4242, Executable: "/usr/bin/cat"},
			Session: contracts.SessionContext{Protocol: contracts.AuthSSH, RemoteIP: "203.0.113.55", Correlated: true},
		},
		{
			EventID: "ev-allowed-2", CorrelationID: "corr-2", EventPhase: contracts.PhaseResult,
			AgentID: "agent-test", HostID: "host-test", OS: "linux", BootID: "boot-test", SourceBackend: "test-collector",
			Operation: contracts.OpFileOpen, ObjectType: contracts.ObjectFile, CurrentPath: targetFile,
			Outcome: contracts.OutcomeAllowed, NativeStatus: contracts.NativeStatusInfo{System: "errno", Code: 0, Name: "OK"},
			Attempted: true, AttributionConfidence: contracts.ConfidenceHigh,
			AttemptTimestamp: now.Add(-time.Minute), CollectionTimestamp: now, IngestionTimestamp: now,
			Actor:   contracts.Actor{Type: contracts.ActorLocalUser, Username: "bob", AuthType: contracts.AuthInteractive},
			Process: contracts.ProcessIdentity{PID: 5151, Executable: "/usr/bin/vi"},
			Session: contracts.SessionContext{Protocol: contracts.AuthInteractive},
		},
	})
	if err != nil {
		t.Fatalf("InsertBatch: %v", err)
	}

	resp, raw = doJSONReq(t, adminCli, http.MethodGet, ts.URL+"/api/v1/events?outcome=DENIED&origin=remote&user=alice&process=cat", "", "", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /api/v1/events expected 200, got %d", resp.StatusCode)
	}
	var filtered []contracts.Event
	if err := json.Unmarshal(raw, &filtered); err != nil {
		t.Fatal(err)
	}
	if len(filtered) != 1 || filtered[0].EventID != "ev-attempt-1" {
		t.Fatalf("expected only denied remote alice cat attempt, got %+v", filtered)
	}
	resp, raw = doJSONReq(t, adminCli, http.MethodGet, ts.URL+"/api/v1/events/ev-attempt-1", "", "", nil)
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(raw), "203.0.113.55") {
		t.Fatalf("GET single event failed: %d %s", resp.StatusCode, string(raw))
	}
}

func TestControlPlaneSSEAndSlowClientDisconnectAndNetworkSecurity(t *testing.T) {
	// 1. SSEHub disconnects slow clients without blocking Publish or other consumers.
	hub := NewSSEHub()
	slowCh := hub.Subscribe("events")
	fastCh := hub.Subscribe("events")
	for i := 0; i < maxSSEClientBuffer+8; i++ {
		hub.Publish("events", "fs_event", map[string]int{"seq": i})
	}
	select {
	case _, ok := <-slowCh:
		// drain up to buffer; once buffer drained it must be closed
		for ok {
			_, ok = <-slowCh
		}
	case <-time.After(time.Second):
		t.Fatalf("slow SSE client was not closed cleanly on overflow")
	}
	if len(fastCh) == 0 {
		t.Fatalf("fast SSE client expected buffered events")
	}

	// 2. End-to-end HTTP SSE /api/v1/stream/status + graceful disconnect.
	srv, _, _, repo, _, _ := setupControlPlaneHarness(t)
	ts := httptest.NewServer(srv.Router())
	defer ts.Close()
	adminCli, _ := apiLogin(t, ts, "secadmin", "SuperStrongAdminPass!123")

	sseCtx, cancelSSE := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancelSSE()
	req, _ := http.NewRequestWithContext(sseCtx, http.MethodGet, ts.URL+"/api/v1/stream/status", nil)
	resp, err := adminCli.Do(req)
	if err != nil {
		t.Fatalf("SSE /stream/status: %v", err)
	}
	rd := bufio.NewReader(resp.Body)
	var lines []string
	for i := 0; i < 2; i++ {
		line, err := rd.ReadString('\n')
		if err != nil {
			t.Fatalf("read SSE status line %d: %v", i, err)
		}
		lines = append(lines, line)
	}
	resp.Body.Close()
	joined := strings.Join(lines, "")
	if !strings.Contains(joined, "event: status") {
		t.Fatalf("expected SSE status event on connect, got %q", joined)
	}

	// 3. Network security: ListenAndServe must refuse non-loopback bind while remote_admin_enabled=false,
	// and refuse non-loopback bind without TLS when remote_admin_require_tls=true.
	srv.opts.BindAddr = "0.0.0.0:8787"
	if err := srv.ListenAndServe(context.Background()); err == nil || !strings.Contains(err.Error(), "remote_admin_enabled=false") {
		t.Fatalf("expected refusal when remote_admin_enabled=false, got: %v", err)
	}
	st, _ := repo.GetSystemSettings(context.Background())
	st.RemoteAdminEnabled = true
	st.RemoteAdminRequireTLS = true
	_, _ = repo.SaveSystemSettingsTx(context.Background(), st, "secadmin")
	if err := srv.ListenAndServe(context.Background()); err == nil || !strings.Contains(err.Error(), "requires TLS") {
		t.Fatalf("expected TLS requirement error for non-loopback remote admin, got: %v", err)
	}
}

func computeTestTOTP(secretBase32 string, now time.Time) string {
	key, _ := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(secretBase32)
	var msg [8]byte
	binary.BigEndian.PutUint64(msg[:], uint64(now.UTC().Unix()/30))
	mac := hmac.New(sha1.New, key)
	_, _ = mac.Write(msg[:])
	sum := mac.Sum(nil)
	off := sum[len(sum)-1] & 0x0f
	bin := (int(sum[off]&0x7f) << 24) | (int(sum[off+1]&0xff) << 16) | (int(sum[off+2]&0xff) << 8) | int(sum[off+3]&0xff)
	return fmt.Sprintf("%06d", bin%1000000)
}

func TestControlPlaneFirstRunSetupWizardMFAAttemptControlsAndPersistence(t *testing.T) {
	tmp := t.TempDir()
	stateDir := filepath.Join(tmp, "state")
	dbPath := filepath.Join(stateDir, "activity.db")
	watchRoot := filepath.Join(tmp, "protected")
	if err := os.MkdirAll(watchRoot, 0o755); err != nil {
		t.Fatal(err)
	}

	setupTok, err := configuration.EnsureSetupToken(stateDir)
	if err != nil {
		t.Fatalf("EnsureSetupToken: %v", err)
	}
	ipcTok, err := configuration.EnsureIPCToken(stateDir)
	if err != nil {
		t.Fatalf("EnsureIPCToken: %v", err)
	}

	srv, err := NewServer(Options{
		DBPath:   dbPath,
		StateDir: stateDir,
		BindAddr: "127.0.0.1:0",
		IPCToken: ipcTok,
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	ts := httptest.NewServer(srv.Router())
	defer func() {
		ts.Close()
		_ = srv.Close()
	}()

	// 1. Fresh install: /login redirects to /setup and /setup renders "Welcome to fswatch-agent" 7 steps without leaking secret token.
	anon := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, _ := doJSONReq(t, anon, http.MethodGet, ts.URL+"/login", "", "", nil)
	if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != "/setup" {
		t.Fatalf("fresh /login expected 303 -> /setup, got %d %q", resp.StatusCode, resp.Header.Get("Location"))
	}
	resp, setupHTML := doJSONReq(t, anon, http.MethodGet, ts.URL+"/setup", "", "", nil)
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(setupHTML), "Welcome to fswatch-agent") {
		t.Fatalf("GET /setup failed or missing welcome heading: %d", resp.StatusCode)
	}
	if strings.Contains(string(setupHTML), setupTok) {
		t.Fatal("setup.token secret value must NEVER be embedded in HTML response")
	}

	// 2. Reject invalid setup token; succeed with valid token; block subsequent setup calls.
	resp, _ = doJSONReq(t, anon, http.MethodPost, ts.URL+"/api/v1/setup/bootstrap", "", "", map[string]string{
		"setup_token": "wrong-token", "username": "firstadmin", "password": "VeryStrongPass!2026",
	})
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("invalid setup token expected 403, got %d", resp.StatusCode)
	}

	jar, _ := cookiejar.New(nil)
	cli := &http.Client{Jar: jar}
	resp, raw := doJSONReq(t, cli, http.MethodPost, ts.URL+"/api/v1/setup/bootstrap", "", "", map[string]string{
		"setup_token": setupTok, "username": "firstadmin", "password": "VeryStrongPass!2026",
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("setup bootstrap expected 201, got %d: %s", resp.StatusCode, string(raw))
	}
	var bootOut struct {
		CSRFToken string `json:"csrf_token"`
	}
	_ = json.Unmarshal(raw, &bootOut)

	// Replay attempt must be forbidden
	resp, _ = doJSONReq(t, anon, http.MethodPost, ts.URL+"/api/v1/setup/bootstrap", "", "", map[string]string{
		"setup_token": setupTok, "username": "hijacker", "password": "VeryStrongPass!2026",
	})
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("replay setup bootstrap expected 403, got %d", resp.StatusCode)
	}

	// 3. Enroll optional TOTP MFA & verify enforcement on next login
	resp, raw = doJSONReq(t, cli, http.MethodPost, ts.URL+"/api/v1/auth/mfa/enroll", bootOut.CSRFToken, "", map[string]string{})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("MFA enroll step 1 expected 200, got %d: %s", resp.StatusCode, string(raw))
	}
	var mfaInit struct {
		Secret string `json:"secret"`
	}
	_ = json.Unmarshal(raw, &mfaInit)
	code := computeTestTOTP(mfaInit.Secret, time.Now().UTC())
	resp, raw = doJSONReq(t, cli, http.MethodPost, ts.URL+"/api/v1/auth/mfa/enroll", bootOut.CSRFToken, "", map[string]string{
		"secret": mfaInit.Secret, "code": code,
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("MFA verify expected 200, got %d: %s", resp.StatusCode, string(raw))
	}

	// Password without TOTP must fail now; with TOTP succeeds
	resp, _ = doJSONReq(t, anon, http.MethodPost, ts.URL+"/api/v1/auth/login", "", "", map[string]string{
		"username": "firstadmin", "password": "VeryStrongPass!2026",
	})
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("MFA login without code expected 401, got %d", resp.StatusCode)
	}
	resp, _ = doJSONReq(t, anon, http.MethodPost, ts.URL+"/api/v1/auth/login", "", "", map[string]string{
		"username": "firstadmin", "password": "VeryStrongPass!2026", "totp_code": code,
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("MFA login with valid TOTP expected 200, got %d", resp.StatusCode)
	}

	// 4. Verify persistence & Activity phase/remote_ip/severity SQL filters after restarting Server on same SQLite DB
	now := time.Now().UTC()
	_ = srv.store.InsertEventBatch(context.Background(), []contracts.Event{
		{
			EventID: "ev-phase-att", CorrelationID: "c-p1", EventPhase: contracts.PhaseAttempt,
			AgentID: "ag1", HostID: "h1", OS: "linux", BootID: "b1", SourceBackend: "test",
			Operation: contracts.OpPermissionChange, ObjectType: contracts.ObjectFile, CurrentPath: filepath.Join(watchRoot, "secret"),
			Outcome: contracts.OutcomeDenied, NativeStatus: contracts.NativeStatusInfo{System: "errno", Code: 1, Name: "EPERM"},
			Attempted: true, AttributionConfidence: contracts.ConfidenceHigh,
			AttemptTimestamp: now, CollectionTimestamp: now, IngestionTimestamp: now,
			Actor:   contracts.Actor{Type: contracts.ActorRemoteUser, Username: "eve", AuthType: contracts.AuthSSH},
			Process: contracts.ProcessIdentity{PID: 8181, Executable: "/usr/bin/chmod"},
			Session: contracts.SessionContext{Protocol: contracts.AuthSSH, RemoteIP: "198.51.100.88", Correlated: true},
		},
	})
	ts.Close()
	_ = srv.Close()

	srv2, err := NewServer(Options{DBPath: dbPath, StateDir: stateDir, BindAddr: "127.0.0.1:0", IPCToken: ipcTok})
	if err != nil {
		t.Fatalf("restart NewServer: %v", err)
	}
	defer srv2.Close()
	ts2 := httptest.NewServer(srv2.Router())
	defer ts2.Close()

	cli2, _ := apiLoginWithTOTP(t, ts2, "firstadmin", "VeryStrongPass!2026", computeTestTOTP(mfaInit.Secret, time.Now().UTC()))
	resp, raw = doJSONReq(t, cli2, http.MethodGet, ts2.URL+"/api/v1/events?phase=ATTEMPT&remote_ip=198.51.100.88&severity=HIGH", "", "", nil)
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(raw), "ev-phase-att") {
		t.Fatalf("filtered query after UI restart expected ev-phase-att, got %d %s", resp.StatusCode, string(raw))
	}
}

func apiLoginWithTOTP(t *testing.T, ts *httptest.Server, username, password, totp string) (*http.Client, string) {
	t.Helper()
	jar, _ := cookiejar.New(nil)
	cli := &http.Client{Jar: jar}
	body, _ := json.Marshal(map[string]string{"username": username, "password": password, "totp_code": totp})
	resp, err := cli.Post(ts.URL+"/api/v1/auth/login", "application/json", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		raw, _ := io.ReadAll(resp.Body)
		t.Fatalf("login with TOTP failed %d: %s", resp.StatusCode, string(raw))
	}
	var out struct {
		CSRFToken string `json:"csrf_token"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&out)
	return cli, out.CSRFToken
}

func BenchmarkControlPlaneDashboardAndSSEPublish(b *testing.B) {
	hub := NewSSEHub()
	ch := hub.Subscribe("events")
	defer hub.Unsubscribe(ch)
	go func() {
		for range ch {
		}
	}()

	payload := contracts.Event{
		EventID:     "bench-ev",
		Operation:   contracts.OpFileOpen,
		CurrentPath: "/etc/ssh/sshd_config",
		Outcome:     contracts.OutcomeDenied,
	}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		hub.Publish("events", "denied", payload)
	}
}
