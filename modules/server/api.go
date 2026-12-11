package server

import (
	"errors"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/fswatch-agent/contracts"
	"github.com/gin-gonic/gin"
	"golang.org/x/time/rate"
)

const principalKey = "fswatch.principal"

type apiLimiter struct {
	mu sync.Mutex
	m  map[string]*rate.Limiter
}

func (l *apiLimiter) allow(key string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if len(l.m) > 20000 {
		l.m = map[string]*rate.Limiter{}
	}
	lim := l.m[key]
	if lim == nil {
		lim = rate.NewLimiter(20, 60)
		l.m[key] = lim
	}
	return lim.Allow()
}

// Router builds the HTTPS administration API. Every route is organization-scoped through the
// authenticated principal; there is no endpoint that executes commands on agents.
func (s *Server) Router() http.Handler {
	gin.SetMode(gin.ReleaseMode)
	r := gin.New()
	r.Use(gin.Recovery(), func(c *gin.Context) {
		c.Header("X-Content-Type-Options", "nosniff")
		c.Header("X-Frame-Options", "DENY")
		c.Header("Cache-Control", "no-store")
		c.Header("Content-Security-Policy", "default-src 'none'")
		c.Next()
	})
	lim := &apiLimiter{m: map[string]*rate.Limiter{}}

	// Unauthenticated liveness: state only, no details.
	r.GET("/healthz", func(c *gin.Context) {
		h := s.Health(c.Request.Context())
		code := http.StatusOK
		if h.State == contracts.HealthFailed {
			code = http.StatusServiceUnavailable
		}
		c.JSON(code, gin.H{"state": h.State})
	})

	api := r.Group("/api/v1")
	api.Use(func(c *gin.Context) {
		if !lim.allow(c.ClientIP()) {
			c.AbortWithStatusJSON(http.StatusTooManyRequests, gin.H{"error": "rate limit exceeded"})
			return
		}
		raw := strings.TrimPrefix(c.GetHeader("Authorization"), "Bearer ")
		if raw == "" || raw == c.GetHeader("Authorization") {
			c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"error": "bearer token required"})
			return
		}
		p, err := s.store.AuthenticateAPIToken(c.Request.Context(), raw)
		if err != nil {
			c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"error": "invalid token"})
			return
		}
		c.Set(principalKey, p)
		c.Next()
	})
	require := func(roles ...Role) gin.HandlerFunc {
		return func(c *gin.Context) {
			p := c.MustGet(principalKey).(Principal)
			for _, r := range roles {
				if p.Role == r {
					c.Next()
					return
				}
			}
			c.AbortWithStatusJSON(http.StatusForbidden, gin.H{"error": "insufficient role"})
		}
	}
	anyRole := require(RoleAdmin, RoleAnalyst, RoleViewer)
	analyst := require(RoleAdmin, RoleAnalyst)
	admin := require(RoleAdmin)

	api.GET("/health", anyRole, func(c *gin.Context) { c.JSON(http.StatusOK, s.Health(c.Request.Context())) })
	api.GET("/agents", anyRole, s.apiListAgents)
	api.POST("/agents/:id/revoke", admin, s.apiRevokeAgent)
	api.POST("/enrollment-tokens", admin, s.apiCreateEnrollmentToken)
	api.POST("/policies", admin, s.apiCreatePolicy)
	api.GET("/policy-states", anyRole, s.apiPolicyStates)
	api.GET("/alert-rules", anyRole, s.apiListRules)
	api.PUT("/alert-rules/:id", admin, s.apiPutRule)
	api.GET("/events", analyst, s.apiListEvents)
	api.GET("/alerts", anyRole, s.apiListAlerts)
	api.GET("/alerts/:id", anyRole, s.apiGetAlert)
	api.POST("/alerts/:id/status", analyst, s.apiAlertStatus)
	api.GET("/stream/alerts", anyRole, func(c *gin.Context) {
		s.sse.Serve(c.Writer, c.Request, principal(c).OrgID)
	})
	return r
}

func principal(c *gin.Context) Principal { return c.MustGet(principalKey).(Principal) }

func apiError(c *gin.Context, err error) {
	switch {
	case errors.Is(err, ErrNotFound):
		c.JSON(http.StatusNotFound, gin.H{"error": "not found"})
	case errors.Is(err, ErrInvalidStatus):
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
	case errors.Is(err, ErrInvalidTransition):
		c.JSON(http.StatusConflict, gin.H{"error": err.Error()})
	default:
		s := err.Error()
		if strings.Contains(s, "required") || strings.Contains(s, "invalid") || strings.Contains(s, "must") {
			c.JSON(http.StatusBadRequest, gin.H{"error": s})
			return
		}
		c.JSON(http.StatusInternalServerError, gin.H{"error": "internal error"})
	}
}

func (s *Server) apiListAgents(c *gin.Context) {
	out, err := s.store.ListAgents(c.Request.Context(), principal(c).OrgID)
	if err != nil {
		apiError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"agents": out})
}

func (s *Server) apiRevokeAgent(c *gin.Context) {
	p := principal(c)
	var body struct {
		Reason string `json:"reason"`
	}
	_ = c.ShouldBindJSON(&body)
	if err := s.store.RevokeAgent(c.Request.Context(), p.OrgID, c.Param("id"), "api:"+p.Name, body.Reason); err != nil {
		apiError(c, err)
		return
	}
	s.agents.Kick(c.Param("id"), ErrAgentRevoked)
	c.JSON(http.StatusOK, gin.H{"revoked": true})
}

func (s *Server) apiCreateEnrollmentToken(c *gin.Context) {
	p := principal(c)
	var body struct {
		TTLMinutes int      `json:"ttl_minutes"`
		GroupIDs   []string `json:"group_ids"`
	}
	_ = c.ShouldBindJSON(&body)
	tok, exp, err := s.store.CreateEnrollmentToken(c.Request.Context(), p.OrgID, "api:"+p.Name, time.Duration(body.TTLMinutes)*time.Minute, body.GroupIDs)
	if err != nil {
		apiError(c, err)
		return
	}
	c.JSON(http.StatusCreated, gin.H{"enrollment_token": tok, "expires_at": exp})
}

func (s *Server) apiCreatePolicy(c *gin.Context) {
	p := principal(c)
	var pol contracts.MonitoringPolicy
	if err := c.ShouldBindJSON(&pol); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid policy JSON"})
		return
	}
	if pol.OrgID != "" && pol.OrgID != p.OrgID {
		c.JSON(http.StatusForbidden, gin.H{"error": "policy organization does not match caller"})
		return
	}
	saved, targets, err := s.store.CreatePolicyVersion(c.Request.Context(), p.OrgID, "api:"+p.Name, pol)
	if err != nil {
		apiError(c, err)
		return
	}
	s.agents.PushPolicyTo(c.Request.Context(), p.OrgID, targets)
	c.JSON(http.StatusCreated, gin.H{"policy": saved.Ref(), "targets": targets})
}

func (s *Server) apiPolicyStates(c *gin.Context) {
	out, err := s.store.ListPolicyStates(c.Request.Context(), principal(c).OrgID)
	if err != nil {
		apiError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"policy_states": out})
}

func (s *Server) apiListRules(c *gin.Context) {
	out, err := s.store.ListAlertRules(c.Request.Context(), principal(c).OrgID)
	if err != nil {
		apiError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"rules": out})
}

func (s *Server) apiPutRule(c *gin.Context) {
	p := principal(c)
	var r contracts.AlertRuleConfig
	if err := c.ShouldBindJSON(&r); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid rule JSON"})
		return
	}
	if err := s.store.UpsertAlertRule(c.Request.Context(), p.OrgID, "api:"+p.Name, c.Param("id"), r); err != nil {
		apiError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"saved": true})
}

func (s *Server) apiListEvents(c *gin.Context) {
	limit, _ := strconv.Atoi(c.DefaultQuery("limit", "100"))
	out, err := s.store.ListEvents(c.Request.Context(), principal(c).OrgID, c.Query("agent_id"), limit)
	if err != nil {
		apiError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"events": out})
}

func (s *Server) apiListAlerts(c *gin.Context) {
	limit, _ := strconv.Atoi(c.DefaultQuery("limit", "100"))
	out, err := s.store.ListAlerts(c.Request.Context(), principal(c).OrgID, strings.ToUpper(c.Query("status")), limit)
	if err != nil {
		apiError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"alerts": out})
}

func (s *Server) apiGetAlert(c *gin.Context) {
	a, err := s.store.GetAlert(c.Request.Context(), principal(c).OrgID, c.Param("id"))
	if err != nil {
		apiError(c, err)
		return
	}
	c.JSON(http.StatusOK, a)
}

func (s *Server) apiAlertStatus(c *gin.Context) {
	p := principal(c)
	var body struct {
		Status string `json:"status"`
		Reason string `json:"reason"`
	}
	if err := c.ShouldBindJSON(&body); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "status is required"})
		return
	}
	a, uiID, err := s.store.TransitionAlert(c.Request.Context(), p.OrgID, c.Param("id"), body.Status, "api:"+p.Name, body.Reason)
	if err != nil {
		apiError(c, err)
		return
	}
	s.notifyUI(p.OrgID, uiID) // after commit
	c.JSON(http.StatusOK, a)
}
