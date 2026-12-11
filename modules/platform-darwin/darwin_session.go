package platformdarwin

import (
	"net"
	"strings"
	"sync"
	"time"

	"github.com/fswatch-agent/contracts"
)

// RemoteSession captures verified macOS SSH, Terminal, ARD, or VPN session evidence.
type RemoteSession struct {
	SessionID uint32
	AuditUID  uint32
	Username  string
	Protocol  contracts.AuthType
	RemoteIP  string
	AuthTime  time.Time
}

// SessionTracker tracks authenticated remote sessions observed via Endpoint Security
// (ES_EVENT_TYPE_NOTIFY_OPENSSH_LOGIN, ES_EVENT_TYPE_NOTIFY_AUTHENTICATION) and VPN/ARD metadata.
// It strictly omits RemoteIP whenever corroborating evidence is absent.
type SessionTracker struct {
	mu     sync.RWMutex
	byASID map[uint32]RemoteSession
	byAUID map[uint32]RemoteSession
}

// NewSessionTracker creates a session correlator.
func NewSessionTracker() *SessionTracker {
	return &SessionTracker{
		byASID: make(map[uint32]RemoteSession),
		byAUID: make(map[uint32]RemoteSession),
	}
}

// RecordSession binds an explicit authenticated remote session (SSH, ARD, or VPN).
func (s *SessionTracker) RecordSession(sess RemoteSession) {
	ip := net.ParseIP(sess.RemoteIP)
	if ip == nil {
		return
	}
	sess.RemoteIP = ip.String()
	s.mu.Lock()
	defer s.mu.Unlock()
	if sess.SessionID != 0 {
		s.byASID[sess.SessionID] = sess
	}
	if sess.AuditUID != 0 && sess.AuditUID != 0xFFFFFFFF {
		s.byAUID[sess.AuditUID] = sess
	}
}

// RecordWireSession extracts SSH/auth session bindings from ES wire events.
func (s *SessionTracker) RecordWireSession(w ESWireEvent) {
	if w.EventCode == esOpNotifySSHLogout {
		s.mu.Lock()
		delete(s.byASID, w.SessionID)
		s.mu.Unlock()
		return
	}
	if w.EventCode != esOpNotifySSHLogin && w.EventCode != esOpNotifyAuth {
		return
	}
	ipStr := cStr(w.RemoteIP[:])
	ip := net.ParseIP(ipStr)
	if ip == nil {
		return
	}
	proto := contracts.AuthSSH
	exe := strings.ToLower(cStr(w.Executable[:]))
	if strings.Contains(exe, "screensharing") || strings.Contains(exe, "ardagent") {
		proto = contracts.AuthRemoteMgmt
	}
	s.RecordSession(RemoteSession{
		SessionID: w.SessionID,
		AuditUID:  w.AuditUID,
		Username:  cStr(w.Username[:]),
		Protocol:  proto,
		RemoteIP:  ip.String(),
		AuthTime:  time.Unix(w.TimestampSec, w.TimestampNsec).UTC(),
	})
}

// EnrichEvent attaches remote session info only when reliable ASID/AUID correlation exists.
func (s *SessionTracker) EnrichEvent(ev *contracts.Event, w ESWireEvent) {
	if s == nil || ev == nil {
		return
	}
	s.mu.RLock()
	sess, ok := s.byASID[w.SessionID]
	if !ok && w.AuditUID != 0 && w.AuditUID != 0xFFFFFFFF {
		sess, ok = s.byAUID[w.AuditUID]
	}
	s.mu.RUnlock()

	if !ok || sess.RemoteIP == "" {
		// Distinguish Terminal/GUI local apps cleanly without fabricating remote IP.
		exe := strings.ToLower(ev.Process.Executable)
		if strings.Contains(exe, "terminal") || strings.Contains(exe, "iterm") || strings.Contains(exe, "/bin/zsh") || strings.Contains(exe, "/bin/bash") {
			ev.Session.Terminal = "tty"
		}
		ev.Session.Correlated = false
		return
	}
	ev.Session.Correlated = true
	ev.Session.Protocol = sess.Protocol
	ev.Session.RemoteIP = sess.RemoteIP
	ev.Session.LoginUsername = sess.Username
	ev.Session.AuthTime = sess.AuthTime
	ev.Actor.AuthType = sess.Protocol
	ev.Actor.Type = contracts.ActorRemoteUser
	if ev.Actor.Username == "" {
		ev.Actor.Username = sess.Username
	}
}
