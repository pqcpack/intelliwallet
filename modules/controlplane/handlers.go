package controlplane

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"path/filepath"
	"runtime"
	"strconv"
	"time"

	"github.com/fswatch-agent/configuration"
	"github.com/fswatch-agent/contracts"
	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
)

func (s *Server) baseData(c *gin.Context, title, activeNav string) gin.H {
	sess := getSession(c)
	return gin.H{
		"Title":      title,
		"ActiveNav":  activeNav,
		"Username":   sess.Username,
		"Role":       sess.Role,
		"CSRF":       sess.CSRFToken,
		"CanOperate": canOperate(sess.Role),
		"IsAdmin":    sess.Role == contracts.RoleAdministrator,
	}
}

func (s *Server) setSessionCookie(c *gin.Context, rawToken string, ttl time.Duration) {
	c.SetSameSite(http.SameSiteStrictMode)
	c.SetCookie(sessionCookieName, rawToken, int(ttl.Seconds()), "/", "", s.useTLS, true)
}

func (s *Server) handleSetupPage(c *gin.Context) {
	ctx := c.Request.Context()
	hasAdmin, _ := s.repo.HasAnyAdmin(ctx)
	if !hasAdmin {
		_, _ = configuration.EnsureSetupToken(s.opts.StateDir)
	}
	dash := s.fetchDashboard(ctx)
	_, cfgSt, _ := s.repo.GetActiveSnapshot(ctx)
	c.HTML(http.StatusOK, "setup.html", gin.H{
		"HasAdmin":       hasAdmin,
		"ServiceState":   dash.AgentStatus,
		"ConfigStatus":   cfgSt,
		"SetupTokenPath": filepath.Join(s.opts.StateDir, "setup.token"),
	})
}

func (s *Server) handleSetupBootstrapSubmit(c *gin.Context) {
	ctx := c.Request.Context()
	if has, _ := s.repo.HasAnyAdmin(ctx); has {
		c.Redirect(http.StatusSeeOther, "/login")
		return
	}
	tok := c.PostForm("setup_token")
	user := c.PostForm("username")
	pass := c.PostForm("password")
	if _, err := s.repo.BootstrapAdminWithSetupToken(ctx, s.opts.StateDir, tok, user, pass); err != nil {
		c.HTML(http.StatusForbidden, "login.html", gin.H{"HasAdmin": false, "Error": err.Error()})
		return
	}
	rawTok, sess, err := s.repo.Authenticate(ctx, user, pass, c.ClientIP())
	if err == nil {
		s.setSessionCookie(c, rawTok, time.Until(sess.ExpiresAt))
	}
	c.Redirect(http.StatusSeeOther, "/setup")
}

func (s *Server) handleAPISetupBootstrap(c *gin.Context) {
	ctx := c.Request.Context()
	if has, _ := s.repo.HasAnyAdmin(ctx); has {
		c.JSON(http.StatusForbidden, gin.H{"error": "initial administrator setup already completed"})
		return
	}
	var req struct {
		SetupToken string `json:"setup_token"`
		Username   string `json:"username"`
		Password   string `json:"password"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid setup JSON"})
		return
	}
	acc, err := s.repo.BootstrapAdminWithSetupToken(ctx, s.opts.StateDir, req.SetupToken, req.Username, req.Password)
	if err != nil {
		c.JSON(http.StatusForbidden, gin.H{"error": err.Error()})
		return
	}
	rawTok, sess, err := s.repo.Authenticate(ctx, req.Username, req.Password, c.ClientIP())
	if err != nil {
		c.JSON(http.StatusCreated, gin.H{"user": acc})
		return
	}
	s.setSessionCookie(c, rawTok, time.Until(sess.ExpiresAt))
	c.JSON(http.StatusCreated, gin.H{
		"user":       acc,
		"csrf_token": sess.CSRFToken,
		"expires_at": sess.ExpiresAt,
	})
}

func (s *Server) handleLoginPage(c *gin.Context) {
	hasAdmin, _ := s.repo.HasAnyAdmin(c.Request.Context())
	if !hasAdmin {
		c.Redirect(http.StatusSeeOther, "/setup")
		return
	}
	c.HTML(http.StatusOK, "login.html", gin.H{
		"HasAdmin": hasAdmin,
		"Error":    "",
	})
}

func (s *Server) handleLoginSubmit(c *gin.Context) {
	user := c.PostForm("username")
	pass := c.PostForm("password")
	totp := c.PostForm("totp_code")
	rawTok, sess, err := s.repo.AuthenticateWithMFA(c.Request.Context(), user, pass, totp, c.ClientIP())
	if err != nil {
		hasAdmin, _ := s.repo.HasAnyAdmin(c.Request.Context())
		c.HTML(http.StatusUnauthorized, "login.html", gin.H{
			"HasAdmin": hasAdmin,
			"Error":    err.Error(),
		})
		return
	}
	s.setSessionCookie(c, rawTok, time.Until(sess.ExpiresAt))
	c.Redirect(http.StatusSeeOther, "/")
}

func (s *Server) handleAPILogin(c *gin.Context) {
	var req struct {
		Username string `json:"username"`
		Password string `json:"password"`
		TOTPCode string `json:"totp_code"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid login JSON"})
		return
	}
	rawTok, sess, err := s.repo.AuthenticateWithMFA(c.Request.Context(), req.Username, req.Password, req.TOTPCode, c.ClientIP())
	if err != nil {
		c.JSON(http.StatusUnauthorized, gin.H{"error": err.Error()})
		return
	}
	s.setSessionCookie(c, rawTok, time.Until(sess.ExpiresAt))
	c.JSON(http.StatusOK, gin.H{
		"username":   sess.Username,
		"role":       sess.Role,
		"csrf_token": sess.CSRFToken,
		"expires_at": sess.ExpiresAt,
	})
}

func (s *Server) handleAPIMFAEnroll(c *gin.Context) {
	sess := getSession(c)
	var req struct {
		Secret string `json:"secret"`
		Code   string `json:"code"`
	}
	_ = c.ShouldBindJSON(&req)
	if req.Secret == "" {
		sec, err := configuration.GenerateTOTPSecret()
		if err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
			return
		}
		c.JSON(http.StatusOK, gin.H{
			"secret":      sec,
			"otpauth_uri": fmt.Sprintf("otpauth://totp/fswatch-agent:%s?secret=%s&issuer=fswatch-agent", sess.Username, sec),
		})
		return
	}
	if !configuration.VerifyTOTPCode(req.Secret, req.Code, time.Now().UTC()) {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid 6-digit TOTP verification code"})
		return
	}
	if err := s.repo.SetUserMFA(c.Request.Context(), sess.UserID, true, req.Secret); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	_ = s.repo.InsertAuditRecord(c.Request.Context(), contracts.AuditRecord{
		Username: sess.Username, Role: sess.Role, Action: "ENABLE_MFA", Target: sess.Username, SourceIP: c.ClientIP(), Result: "SUCCESS",
	})
	c.JSON(http.StatusOK, gin.H{"mfa_enabled": true})
}

func (s *Server) handleAPIMFADisable(c *gin.Context) {
	sess := getSession(c)
	if err := s.repo.SetUserMFA(c.Request.Context(), sess.UserID, false, ""); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	_ = s.repo.InsertAuditRecord(c.Request.Context(), contracts.AuditRecord{
		Username: sess.Username, Role: sess.Role, Action: "DISABLE_MFA", Target: sess.Username, SourceIP: c.ClientIP(), Result: "SUCCESS",
	})
	c.JSON(http.StatusOK, gin.H{"mfa_enabled": false})
}

func (s *Server) handleLogout(c *gin.Context) {
	tok, _ := c.Cookie(sessionCookieName)
	_ = s.repo.RevokeSession(c.Request.Context(), tok)
	s.setSessionCookie(c, "", -time.Second)
	c.Redirect(http.StatusSeeOther, "/login")
}

func (s *Server) handleAPILogout(c *gin.Context) {
	tok, _ := c.Cookie(sessionCookieName)
	_ = s.repo.RevokeSession(c.Request.Context(), tok)
	s.setSessionCookie(c, "", -time.Second)
	c.JSON(http.StatusOK, gin.H{"logged_out": true})
}

func (s *Server) handleDashboardPage(c *gin.Context) {
	data := s.baseData(c, "Dashboard", "dashboard")
	data["Dash"] = s.fetchDashboard(c.Request.Context())
	c.HTML(http.StatusOK, "dashboard.html", data)
}

func (s *Server) handleFoldersPage(c *gin.Context) {
	ctx := c.Request.Context()
	profiles, _ := s.repo.ListProfiles(ctx)
	caps := s.fetchCapabilities(ctx)
	data := s.baseData(c, "Protected Folders", "folders")
	data["Profiles"] = profiles
	data["Caps"] = caps
	c.HTML(http.StatusOK, "folders.html", data)
}

func (s *Server) handleSettingsPage(c *gin.Context) {
	ctx := c.Request.Context()
	settings, _ := s.repo.GetSystemSettings(ctx)
	settings.SMTPPassword = ""
	settings.WebhookSecret = ""
	users, _ := s.repo.ListUsers(ctx)
	data := s.baseData(c, "System Settings", "settings")
	data["Settings"] = settings
	data["Users"] = users
	c.HTML(http.StatusOK, "settings.html", data)
}

func (s *Server) handleAuditPage(c *gin.Context) {
	ctx := c.Request.Context()
	revs, _ := s.repo.ListRevisions(ctx, 50)
	audits, _ := s.repo.ListAuditRecords(ctx, 100)
	data := s.baseData(c, "Audit History", "audit")
	data["Revisions"] = revs
	data["Audits"] = audits
	c.HTML(http.StatusOK, "audit.html", data)
}

func (s *Server) handleAPIDashboard(c *gin.Context) {
	c.JSON(http.StatusOK, s.fetchDashboard(c.Request.Context()))
}

func (s *Server) handleAPISystemStatus(c *gin.Context) {
	ctx := c.Request.Context()
	_, cfgSt, _ := s.repo.GetActiveSnapshot(ctx)
	resp, err := s.callIPC(ctx, contracts.ControlRequest{Action: "GetDiagnostics"})
	if err != nil || !resp.OK {
		c.JSON(http.StatusOK, gin.H{
			"service_connected": false,
			"config_status":     cfgSt,
			"error":             errString(err, resp.Error),
		})
		return
	}
	var diag map[string]any
	_ = json.Unmarshal(resp.Payload, &diag)
	diag["service_connected"] = true
	diag["config_status"] = cfgSt
	c.JSON(http.StatusOK, diag)
}

func (s *Server) handleAPICapabilities(c *gin.Context) {
	c.JSON(http.StatusOK, s.fetchCapabilities(c.Request.Context()))
}

func (s *Server) handleAPIBrowseRoots(c *gin.Context) {
	resp, err := s.callIPC(c.Request.Context(), contracts.ControlRequest{Action: "BrowseRoots"})
	if err != nil || !resp.OK {
		c.JSON(http.StatusBadGateway, gin.H{"error": errString(err, resp.Error)})
		return
	}
	c.Data(http.StatusOK, "application/json; charset=utf-8", resp.Payload)
}

func (s *Server) handleAPIBrowseDirectories(c *gin.Context) {
	p := c.Query("path")
	search := c.Query("search")
	offset, _ := strconv.Atoi(c.DefaultQuery("offset", "0"))
	limit, _ := strconv.Atoi(c.DefaultQuery("limit", "100"))
	resp, err := s.callIPC(c.Request.Context(), contracts.ControlRequest{
		Action: "BrowseDirectories",
		Path:   p,
		Search: search,
		Offset: offset,
		Limit:  limit,
	})
	if err != nil || !resp.OK {
		c.JSON(http.StatusBadRequest, gin.H{"error": errString(err, resp.Error)})
		return
	}
	c.Data(http.StatusOK, "application/json; charset=utf-8", resp.Payload)
}

func (s *Server) handleAPIListProfiles(c *gin.Context) {
	profiles, err := s.repo.ListProfiles(c.Request.Context())
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, profiles)
}

func (s *Server) handleAPIGetProfile(c *gin.Context) {
	p, err := s.repo.GetProfile(c.Request.Context(), c.Param("id"))
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "profile not found"})
		return
	}
	c.JSON(http.StatusOK, p)
}

func (s *Server) handleAPICreateProfile(c *gin.Context) {
	var p contracts.MonitoringProfile
	if err := c.ShouldBindJSON(&p); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	sess := getSession(c)
	saved, rev, err := s.mgr.SaveProfileAndActivate(c.Request.Context(), p, sess.Username, c.ClientIP(), true)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error(), "revision": rev})
		return
	}
	c.JSON(http.StatusCreated, gin.H{"profile": saved, "revision": rev})
}

func (s *Server) handleAPIUpdateProfile(c *gin.Context) {
	var p contracts.MonitoringProfile
	if err := c.ShouldBindJSON(&p); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	p.ID = c.Param("id")
	sess := getSession(c)
	saved, rev, err := s.mgr.SaveProfileAndActivate(c.Request.Context(), p, sess.Username, c.ClientIP(), false)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error(), "revision": rev})
		return
	}
	c.JSON(http.StatusOK, gin.H{"profile": saved, "revision": rev})
}

func (s *Server) handleAPIDeleteProfile(c *gin.Context) {
	sess := getSession(c)
	rev, err := s.mgr.DeleteProfileAndActivate(c.Request.Context(), c.Param("id"), sess.Username, c.ClientIP())
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error(), "revision": rev})
		return
	}
	c.JSON(http.StatusOK, gin.H{"deleted": true, "revision": rev})
}

func (s *Server) handleAPIEnableProfile(c *gin.Context) {
	sess := getSession(c)
	rev, err := s.mgr.ToggleProfileAndActivate(c.Request.Context(), c.Param("id"), true, sess.Username, c.ClientIP())
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error(), "revision": rev})
		return
	}
	c.JSON(http.StatusOK, gin.H{"enabled": true, "revision": rev})
}

func (s *Server) handleAPIDisableProfile(c *gin.Context) {
	sess := getSession(c)
	rev, err := s.mgr.ToggleProfileAndActivate(c.Request.Context(), c.Param("id"), false, sess.Username, c.ClientIP())
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error(), "revision": rev})
		return
	}
	c.JSON(http.StatusOK, gin.H{"enabled": false, "revision": rev})
}

func (s *Server) handleAPIValidateConfig(c *gin.Context) {
	var p contracts.MonitoringProfile
	if err := c.ShouldBindJSON(&p); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	if err := configuration.ValidateProfile(p); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	resp, err := s.callIPC(c.Request.Context(), contracts.ControlRequest{Action: "ValidatePath", Path: p.Path})
	if err != nil || !resp.OK {
		c.JSON(http.StatusBadRequest, gin.H{"error": errString(err, resp.Error)})
		return
	}
	c.Data(http.StatusOK, "application/json; charset=utf-8", resp.Payload)
}

func (s *Server) handleAPIApplyConfig(c *gin.Context) {
	sess := getSession(c)
	rev, err := s.mgr.ApplyCurrentAndActivate(c.Request.Context(), sess.Username, c.ClientIP())
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error(), "revision": rev})
		return
	}
	c.JSON(http.StatusOK, rev)
}

func (s *Server) handleAPIRevisions(c *gin.Context) {
	revs, err := s.repo.ListRevisions(c.Request.Context(), 100)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, revs)
}

func (s *Server) handleAPIRollback(c *gin.Context) {
	targetRev, err := strconv.ParseInt(c.Param("revision"), 10, 64)
	if err != nil || targetRev <= 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid revision number"})
		return
	}
	sess := getSession(c)
	rev, err := s.mgr.RollbackAndActivate(c.Request.Context(), targetRev, sess.Username, c.ClientIP())
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error(), "revision": rev})
		return
	}
	c.JSON(http.StatusOK, rev)
}

func (s *Server) handleAPISaveSettings(c *gin.Context) {
	var next contracts.SystemSettings
	if err := c.ShouldBindJSON(&next); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	cur, _ := s.repo.GetSystemSettings(c.Request.Context())
	if next.SMTPPassword == "" {
		next.SMTPPassword = cur.SMTPPassword
	}
	if next.WebhookSecret == "" {
		next.WebhookSecret = cur.WebhookSecret
	}
	sess := getSession(c)
	rev, err := s.mgr.SaveSettingsAndActivate(c.Request.Context(), next, sess.Username, c.ClientIP())
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error(), "revision": rev})
		return
	}
	c.JSON(http.StatusOK, gin.H{"saved": true, "revision": rev})
}

func (s *Server) handleAPIAudit(c *gin.Context) {
	audits, err := s.repo.ListAuditRecords(c.Request.Context(), 200)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, audits)
}

func (s *Server) handleAPIListUsers(c *gin.Context) {
	users, err := s.repo.ListUsers(c.Request.Context())
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, users)
}

func (s *Server) handleAPICreateUser(c *gin.Context) {
	var req struct {
		Username string             `json:"username"`
		Password string             `json:"password"`
		Role     contracts.UserRole `json:"role"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	acc, err := s.repo.CreateUser(c.Request.Context(), req.Username, req.Password, req.Role)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	sess := getSession(c)
	_ = s.repo.InsertAuditRecord(c.Request.Context(), contracts.AuditRecord{
		Username: sess.Username, Role: sess.Role, Action: "CREATE_USER",
		Target: acc.Username, After: string(acc.Role), SourceIP: c.ClientIP(), Result: "SUCCESS",
	})
	c.JSON(http.StatusCreated, acc)
}

func (s *Server) handleAPIUpdateUser(c *gin.Context) {
	var req struct {
		Role     contracts.UserRole `json:"role"`
		Disabled bool               `json:"disabled"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	if err := s.repo.UpdateUserRoleOrDisabled(c.Request.Context(), c.Param("id"), req.Role, req.Disabled); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	sess := getSession(c)
	_ = s.repo.InsertAuditRecord(c.Request.Context(), contracts.AuditRecord{
		Username: sess.Username, Role: sess.Role, Action: "UPDATE_USER",
		Target: c.Param("id"), After: fmt.Sprintf("role=%s,disabled=%t", req.Role, req.Disabled), SourceIP: c.ClientIP(), Result: "SUCCESS",
	})
	c.JSON(http.StatusOK, gin.H{"updated": true})
}

func (s *Server) handleSSEStatus(c *gin.Context) {
	s.streamTopic(c, "status")
}

func (s *Server) streamTopic(c *gin.Context, topic string) {
	c.Header("Content-Type", "text/event-stream")
	c.Header("Cache-Control", "no-cache")
	c.Header("Connection", "keep-alive")
	c.Header("X-Accel-Buffering", "no")

	ch := s.hub.Subscribe(topic)
	defer s.hub.Unsubscribe(ch)

	// Send initial status snapshot immediately on connect for /stream/status.
	if topic == "status" {
		raw, _ := json.Marshal(s.fetchDashboard(c.Request.Context()))
		_, _ = fmt.Fprintf(c.Writer, "event: status\ndata: %s\n\n", string(raw))
		c.Writer.Flush()
	}

	c.Stream(func(w io.Writer) bool {
		select {
		case <-c.Request.Context().Done():
			return false
		case msg, ok := <-ch:
			if !ok {
				return false
			}
			c.SSEvent(msg.Event, msg.Data)
			return true
		}
	})
}

func (s *Server) fetchDashboard(ctx context.Context) contracts.DashboardSnapshot {
	resp, err := s.callIPC(ctx, contracts.ControlRequest{Action: "GetStatus"})
	if err == nil && resp.OK {
		var d contracts.DashboardSnapshot
		if json.Unmarshal(resp.Payload, &d) == nil {
			return d
		}
	}
	// Service disconnected fallback: show honest SQLite metrics + DISCONNECTED health.
	stats, _ := s.store.QueryDashboardStats(ctx)
	_, cfgSt, _ := s.repo.GetActiveSnapshot(ctx)
	profiles, _ := s.repo.ListProfiles(ctx)
	activeCount := 0
	for _, p := range profiles {
		if p.Enabled {
			activeCount++
		}
	}
	return contracts.DashboardSnapshot{
		AgentStatus:        "DISCONNECTED",
		OS:                 runtime.GOOS,
		AgentVersion:       "1.0.0",
		CollectorHealth:    contracts.HealthStatus{State: contracts.HealthDisconnected, Connected: false, Message: "monitoring service IPC unavailable"},
		ConfigStatus:       cfgSt,
		ProtectedRootCount: activeCount,
		EventCount:         stats.EventCount,
		AccessAttemptCount: stats.AccessAttemptCount,
		AllowedCount:       stats.AllowedCount,
		DeniedCount:        stats.DeniedCount,
		FailedCount:        stats.FailedCount,
		UnknownCount:       stats.UnknownCount,
		ActiveAlertCount:   stats.AlertCount,
		MonitoringGapCount: stats.GapCount,
		LastEventTimestamp: stats.LastEventAt,
	}
}

func (s *Server) fetchCapabilities(ctx context.Context) contracts.PlatformCapabilities {
	resp, err := s.callIPC(ctx, contracts.ControlRequest{Action: "GetCapabilities"})
	if err == nil && resp.OK {
		var caps contracts.PlatformCapabilities
		if json.Unmarshal(resp.Payload, &caps) == nil {
			return caps
		}
	}
	return contracts.PlatformCapabilities{
		OS:               runtime.GOOS,
		BackendName:      "service-disconnected",
		PrivilegeSummary: "Connect monitoring service to probe live OS capabilities",
	}
}

func (s *Server) callIPC(ctx context.Context, req contracts.ControlRequest) (contracts.ControlResponse, error) {
	req.RequestID = uuid.NewString()
	req.AuthToken = s.ipcToken
	return s.ipcClient.Call(ctx, req)
}

func errString(err error, msg string) string {
	if err != nil {
		return err.Error()
	}
	return msg
}
