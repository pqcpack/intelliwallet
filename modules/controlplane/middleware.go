package controlplane

import (
	"crypto/subtle"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/fswatch-agent/configuration"
	"github.com/fswatch-agent/contracts"
	"github.com/gin-gonic/gin"
)

const (
	sessionCookieName = "fswatch_session"
	ctxSessionKey     = "fswatch_web_session"
)

type rateLimiter struct {
	mu      sync.Mutex
	buckets map[string][]time.Time
	limit   int
	window  time.Duration
}

func newRateLimiter(limit int, window time.Duration) *rateLimiter {
	return &rateLimiter{
		buckets: make(map[string][]time.Time),
		limit:   limit,
		window:  window,
	}
}

func (rl *rateLimiter) allow(key string) bool {
	now := time.Now()
	cutoff := now.Add(-rl.window)
	rl.mu.Lock()
	defer rl.mu.Unlock()
	if len(rl.buckets) > 4096 {
		rl.buckets = make(map[string][]time.Time)
	}
	list := rl.buckets[key]
	kept := list[:0]
	for _, t := range list {
		if t.After(cutoff) {
			kept = append(kept, t)
		}
	}
	if len(kept) >= rl.limit {
		rl.buckets[key] = kept
		return false
	}
	rl.buckets[key] = append(kept, now)
	return true
}

func securityHeadersMiddleware() gin.HandlerFunc {
	return func(c *gin.Context) {
		c.Header("Content-Security-Policy", "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; object-src 'none'; base-uri 'self'; frame-ancestors 'none'")
		c.Header("X-Frame-Options", "DENY")
		c.Header("X-Content-Type-Options", "nosniff")
		c.Header("Referrer-Policy", "no-referrer")
		c.Header("Cache-Control", "no-store")
		// Strict CORS: never echo or allow arbitrary external origins.
		if origin := c.GetHeader("Origin"); origin != "" {
			if !sameHostOrigin(origin, c.Request.Host) {
				c.AbortWithStatusJSON(http.StatusForbidden, gin.H{"error": "cross-origin request blocked"})
				return
			}
			c.Header("Access-Control-Allow-Origin", origin)
			c.Header("Access-Control-Allow-Credentials", "true")
		}
		if c.Request.Method == http.MethodOptions {
			c.AbortWithStatus(http.StatusNoContent)
			return
		}
		c.Next()
	}
}

func rateLimitMiddleware(rl *rateLimiter) gin.HandlerFunc {
	return func(c *gin.Context) {
		if !rl.allow(c.ClientIP()) {
			c.AbortWithStatusJSON(http.StatusTooManyRequests, gin.H{"error": "rate limit exceeded"})
			return
		}
		c.Next()
	}
}

func (s *Server) authRequired(apiMode bool) gin.HandlerFunc {
	return func(c *gin.Context) {
		tok, _ := c.Cookie(sessionCookieName)
		if tok == "" {
			if authz := c.GetHeader("Authorization"); strings.HasPrefix(authz, "Bearer ") {
				tok = strings.TrimSpace(strings.TrimPrefix(authz, "Bearer "))
			}
		}
		sess, err := s.repo.ValidateSession(c.Request.Context(), tok)
		if err != nil {
			if apiMode {
				c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"error": "authentication required"})
			} else {
				c.Redirect(http.StatusSeeOther, "/login")
				c.Abort()
			}
			return
		}
		c.Set(ctxSessionKey, sess)
		c.Next()
	}
}

func (s *Server) csrfAndOriginMiddleware() gin.HandlerFunc {
	return func(c *gin.Context) {
		switch c.Request.Method {
		case http.MethodGet, http.MethodHead, http.MethodOptions:
			c.Next()
			return
		}
		// Strict Origin / Referer host check when sent by browsers.
		if origin := c.GetHeader("Origin"); origin != "" && !sameHostOrigin(origin, c.Request.Host) {
			c.AbortWithStatusJSON(http.StatusForbidden, gin.H{"error": "invalid origin header"})
			return
		}
		sess := getSession(c)
		if sess.UserID == "" {
			c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"error": "missing session"})
			return
		}
		provided := c.GetHeader("X-CSRF-Token")
		if provided == "" {
			provided = c.PostForm("_csrf")
		}
		if provided == "" || subtle.ConstantTimeCompare([]byte(provided), []byte(sess.CSRFToken)) != 1 {
			c.AbortWithStatusJSON(http.StatusForbidden, gin.H{"error": "CSRF token validation failed"})
			return
		}
		c.Next()
	}
}

func requireRole(allowed ...contracts.UserRole) gin.HandlerFunc {
	allowedSet := make(map[contracts.UserRole]bool, len(allowed))
	for _, r := range allowed {
		allowedSet[r] = true
	}
	return func(c *gin.Context) {
		sess := getSession(c)
		if !allowedSet[sess.Role] {
			c.AbortWithStatusJSON(http.StatusForbidden, gin.H{"error": "insufficient RBAC permissions for role " + string(sess.Role)})
			return
		}
		c.Next()
	}
}

func getSession(c *gin.Context) configuration.WebSession {
	if v, ok := c.Get(ctxSessionKey); ok {
		if s, ok2 := v.(configuration.WebSession); ok2 {
			return s
		}
	}
	return configuration.WebSession{}
}

func sameHostOrigin(origin, reqHost string) bool {
	u, err := url.Parse(origin)
	if err != nil || u.Host == "" {
		return false
	}
	return strings.EqualFold(u.Host, reqHost)
}
