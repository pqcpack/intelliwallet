package controlplane

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/fswatch-agent/configuration"
	"github.com/fswatch-agent/contracts"
	"github.com/fswatch-agent/core"
	"github.com/gin-gonic/gin"
)

// Options configures the independent web control plane HTTP/HTTPS server.
type Options struct {
	DBPath          string
	StateDir        string
	IPCAddr         string
	BindAddr        string
	TLSCertFile     string
	TLSKeyFile      string
	TLSClientCAFile string
	IPCToken        string
	ControlCaller   configuration.ControlCaller
}

// Server serves the Gin HTML UI, versioned /api/v1 REST endpoints, and bounded SSE streams.
type Server struct {
	opts      Options
	repo      *configuration.Repository
	store     *core.Store
	mgr       *configuration.Manager
	ipcClient configuration.ControlCaller
	ipcToken  string
	hub       *SSEHub
	watcher   *seqWatcher
	sseSlots  *sseLimiter
	router    *gin.Engine
	loginRL   *rateLimiter
	apiRL     *rateLimiter
	useTLS    bool
}

// NewServer initializes the web control plane connected to SQLite WAL and local service IPC.
func NewServer(opts Options) (*Server, error) {
	if strings.TrimSpace(opts.StateDir) == "" {
		opts.StateDir = "./data"
	}
	if strings.TrimSpace(opts.DBPath) == "" {
		opts.DBPath = opts.StateDir + "/activity.db"
	}
	if strings.TrimSpace(opts.IPCAddr) == "" {
		opts.IPCAddr = configuration.DefaultIPCAddress(opts.StateDir)
	}
	if strings.TrimSpace(opts.BindAddr) == "" {
		opts.BindAddr = "127.0.0.1:8787"
	}

	repo, err := configuration.OpenRepository(opts.DBPath)
	if err != nil {
		return nil, err
	}
	store, err := core.OpenStore(contracts.StorageConfig{
		Driver:             "sqlite",
		Path:               opts.DBPath,
		WALMode:            true,
		MaxOpenConnections: 4,
	})
	if err != nil {
		_ = repo.Close()
		return nil, err
	}

	tok := opts.IPCToken
	if tok == "" {
		tok, err = configuration.EnsureIPCToken(opts.StateDir)
		if err != nil {
			_ = store.Close()
			_ = repo.Close()
			return nil, err
		}
	}
	caller := opts.ControlCaller
	if caller == nil {
		caller = configuration.NewIPCClient(opts.IPCAddr)
	}

	tmpl, err := parseTemplates()
	if err != nil {
		_ = store.Close()
		_ = repo.Close()
		return nil, err
	}

	gin.SetMode(gin.ReleaseMode)
	r := gin.New()
	r.Use(gin.Recovery())
	r.Use(securityHeadersMiddleware())
	r.SetHTMLTemplate(tmpl)

	s := &Server{
		opts:      opts,
		repo:      repo,
		store:     store,
		mgr:       configuration.NewManager(repo, caller, tok),
		ipcClient: caller,
		ipcToken:  tok,
		hub:       NewSSEHub(),
		watcher:   newSeqWatcher(store),
		sseSlots:  newSSELimiter(),
		router:    r,
		loginRL:   newRateLimiter(20, time.Minute),
		apiRL:     newRateLimiter(600, time.Minute),
		useTLS:    opts.TLSCertFile != "" && opts.TLSKeyFile != "",
	}
	s.registerRoutes()
	return s, nil
}

// Router returns the Gin engine (useful for httptest testing).
func (s *Server) Router() http.Handler {
	return s.router
}

// Close closes SQLite connections cleanly.
func (s *Server) Close() error {
	s.watcher.close()
	_ = s.store.Close()
	return s.repo.Close()
}

// ListenAndServe enforces loopback/TLS security rules, launches SSE polling, and serves HTTP/HTTPS.
func (s *Server) ListenAndServe(ctx context.Context) error {
	settings, _ := s.repo.GetSystemSettings(ctx)
	bindAddr := s.opts.BindAddr
	if bindAddr == "" {
		bindAddr = settings.RemoteAdminBindAddr
	}
	if bindAddr == "" {
		bindAddr = "127.0.0.1:8787"
	}

	host, _, err := net.SplitHostPort(bindAddr)
	if err != nil {
		return fmt.Errorf("invalid bind address %q: %w", bindAddr, err)
	}
	if !isLoopbackBind(host) {
		if !settings.RemoteAdminEnabled {
			return fmt.Errorf("refusing non-loopback bind %q while remote_admin_enabled=false", bindAddr)
		}
		if settings.RemoteAdminRequireTLS && (s.opts.TLSCertFile == "" || s.opts.TLSKeyFile == "") {
			return fmt.Errorf("remote administration on %q requires TLS certificate and key", bindAddr)
		}
	}

	var tlsCfg *tls.Config
	if s.opts.TLSCertFile != "" && s.opts.TLSKeyFile != "" {
		cert, err := tls.LoadX509KeyPair(s.opts.TLSCertFile, s.opts.TLSKeyFile)
		if err != nil {
			return fmt.Errorf("load UI TLS keypair: %w", err)
		}
		tlsCfg = &tls.Config{
			MinVersion:   tls.VersionTLS12,
			Certificates: []tls.Certificate{cert},
		}
		if settings.RemoteAdminMTLS || s.opts.TLSClientCAFile != "" {
			if s.opts.TLSClientCAFile == "" {
				return errors.New("mTLS enabled requires tls-client-ca file")
			}
			caPEM, err := os.ReadFile(s.opts.TLSClientCAFile)
			if err != nil {
				return fmt.Errorf("read mTLS client CA: %w", err)
			}
			pool := x509.NewCertPool()
			if !pool.AppendCertsFromPEM(caPEM) {
				return errors.New("invalid PEM in tls-client-ca")
			}
			tlsCfg.ClientCAs = pool
			tlsCfg.ClientAuth = tls.RequireAndVerifyClientCert
		}
	}

	srv := &http.Server{
		Addr:              bindAddr,
		Handler:           s.router,
		TLSConfig:         tlsCfg,
		ReadHeaderTimeout: 10 * time.Second,
	}

	go s.RunSSEPoller(ctx)

	go func() {
		<-ctx.Done()
		shCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(shCtx)
	}()

	if tlsCfg != nil {
		err = srv.ListenAndServeTLS("", "")
	} else {
		err = srv.ListenAndServe()
	}
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

func (s *Server) registerRoutes() {
	s.router.StaticFS("/static", staticHTTPFS())

	s.router.GET("/setup", s.handleSetupPage)
	s.router.POST("/setup/bootstrap", rateLimitMiddleware(s.loginRL), s.handleSetupBootstrapSubmit)
	s.router.POST("/api/v1/setup/bootstrap", rateLimitMiddleware(s.loginRL), s.handleAPISetupBootstrap)

	s.router.GET("/login", s.handleLoginPage)
	s.router.POST("/login", rateLimitMiddleware(s.loginRL), s.handleLoginSubmit)
	s.router.POST("/api/v1/auth/login", rateLimitMiddleware(s.loginRL), s.handleAPILogin)

	// Authenticated UI HTML routes
	ui := s.router.Group("/")
	ui.Use(s.authRequired(false))
	{
		ui.GET("/", s.handleDashboardPage)
		ui.GET("/folders", s.handleFoldersPage)
		// Security Center (read views: every authenticated role)
		ui.GET("/alerts", s.handleSecurityAlertsPage)
		ui.GET("/alerts/:id", s.handleAlertDetailPage)
		ui.GET("/activity", s.handleActivityPage)
		ui.GET("/attempts", s.handleAttemptsPage)
		ui.GET("/system-changes", s.handleSystemChangesPage)
		ui.GET("/alert-history", s.handleAlertHistoryPage)
		// Security Center (investigation views: user activity and remote-session information)
		ui.GET("/sessions", requireRole(contracts.RoleAdministrator, contracts.RoleOperator), s.handleSessionsPage)
		ui.GET("/principals", requireRole(contracts.RoleAdministrator, contracts.RoleOperator), s.handlePrincipalsPage)
		ui.GET("/alert-rules", requireRole(contracts.RoleAdministrator, contracts.RoleOperator), s.handleAlertRulesPage)
		ui.GET("/settings", requireRole(contracts.RoleAdministrator), s.handleSettingsPage)
		ui.GET("/audit", requireRole(contracts.RoleAdministrator, contracts.RoleOperator), s.handleAuditPage)
		ui.POST("/logout", s.csrfAndOriginMiddleware(), s.handleLogout)
	}

	// Authenticated REST API v1 routes with strict CSRF, Origin, rate limiting, and RBAC
	api := s.router.Group("/api/v1")
	api.Use(rateLimitMiddleware(s.apiRL), s.authRequired(true), s.csrfAndOriginMiddleware())
	{
		api.POST("/auth/logout", s.handleAPILogout)
		api.POST("/auth/mfa/enroll", s.handleAPIMFAEnroll)
		api.POST("/auth/mfa/disable", s.handleAPIMFADisable)

		// Viewer + Operator + Administrator (read-only telemetry & configuration visibility)
		api.GET("/dashboard", s.handleAPIDashboard)
		api.GET("/system/status", s.handleAPISystemStatus)
		api.GET("/platform/capabilities", s.handleAPICapabilities)
		api.GET("/monitoring/profiles", s.handleAPIListProfiles)
		api.GET("/monitoring/profiles/:id", s.handleAPIGetProfile)
		api.GET("/configuration/revisions", s.handleAPIRevisions)
		api.GET("/events", s.handleAPIEvents)
		api.GET("/events/:id", s.handleAPIEventByID)
		api.GET("/stream/events", s.handleStreamEvents)
		api.GET("/stream/alerts", s.handleStreamAlerts)
		api.GET("/stream/status", s.handleSSEStatus)

		// Security Center read APIs (viewer+). Command lines are redacted and investigation
		// notes withheld for viewers.
		api.GET("/alerts", s.handleAPIAlerts)
		api.GET("/alerts/summary", s.handleAPIAlertsSummary)
		api.GET("/alerts/history", s.handleAPIAlertHistory)
		api.GET("/alerts/:id", s.handleAPIAlertDetail)
		api.GET("/access-attempts", s.handleAPIAccessAttempts)
		api.GET("/system-changes", s.handleAPISystemChanges)
		// Saved filters: every role manages its own private filters; sharing is administrator-only
		// and enforced in the handler and the store.
		api.GET("/filters", s.handleAPIListFilters)
		api.GET("/filters/:id", s.handleAPIGetFilter)
		api.POST("/filters", s.handleAPICreateFilter)
		api.PUT("/filters/:id", s.handleAPIUpdateFilter)
		api.DELETE("/filters/:id", s.handleAPIDeleteFilter)

		// Security Center investigation & workflow (operator+)
		inv := api.Group("/")
		inv.Use(requireRole(contracts.RoleAdministrator, contracts.RoleOperator))
		{
			inv.POST("/alerts/:id/acknowledge", s.handleAlertTransition(contracts.AlertStatusAcknowledged))
			inv.POST("/alerts/:id/investigate", s.handleAlertTransition(contracts.AlertStatusInvestigating))
			inv.POST("/alerts/:id/resolve", s.handleAlertTransition(contracts.AlertStatusResolved))
			inv.POST("/alerts/:id/reopen", s.handleAlertTransition(contracts.AlertStatusReopened))
			inv.POST("/alerts/:id/suppress", s.handleAlertTransition(contracts.AlertStatusSuppressed))
			inv.POST("/alerts/:id/assign", s.handleAPIAlertAssign)
			inv.POST("/alerts/:id/notes", s.handleAPIAlertNote)
			inv.GET("/remote-sessions", s.handleAPIRemoteSessions)
			inv.GET("/users/activity", s.handleAPIPrincipalActivity)
			inv.GET("/applications/activity", s.handleAPIPrincipalActivity)
			inv.POST("/export", s.handleAPIExport)
			inv.GET("/alert-rules", s.handleAPIListRules)
			inv.GET("/alert-rules/:id", s.handleAPIGetRule)
		}

		// Operator + Administrator (filesystem browser & monitoring profile management)
		op := api.Group("/")
		op.Use(requireRole(contracts.RoleAdministrator, contracts.RoleOperator))
		{
			op.GET("/filesystem/roots", s.handleAPIBrowseRoots)
			op.GET("/filesystem/directories", s.handleAPIBrowseDirectories)
			op.POST("/monitoring/profiles", s.handleAPICreateProfile)
			op.PUT("/monitoring/profiles/:id", s.handleAPIUpdateProfile)
			op.DELETE("/monitoring/profiles/:id", s.handleAPIDeleteProfile)
			op.POST("/monitoring/profiles/:id/enable", s.handleAPIEnableProfile)
			op.POST("/monitoring/profiles/:id/disable", s.handleAPIDisableProfile)
			op.POST("/configuration/validate", s.handleAPIValidateConfig)
			op.POST("/configuration/apply", s.handleAPIApplyConfig)
		}

		// Administrator only (audit history, rollback, system settings, alert settings, RBAC users)
		admin := api.Group("/")
		admin.Use(requireRole(contracts.RoleAdministrator))
		{
			admin.GET("/audit", s.handleAPIAudit)
			admin.POST("/configuration/rollback/:revision", s.handleAPIRollback)
			admin.PUT("/alerts/settings", s.handleAPISaveSettings)
			admin.PUT("/settings", s.handleAPISaveSettings)
			admin.GET("/users", s.handleAPIListUsers)
			admin.POST("/users", s.handleAPICreateUser)
			admin.PUT("/users/:id", s.handleAPIUpdateUser)
			admin.POST("/alert-rules", s.handleAPICreateRule)
			admin.PUT("/alert-rules/:id", s.handleAPIUpdateRule)
			admin.DELETE("/alert-rules/:id", s.handleAPIDeleteRule)
		}
	}
}

func isLoopbackBind(host string) bool {
	if host == "localhost" || host == "127.0.0.1" || host == "::1" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}
