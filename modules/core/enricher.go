package core

import (
	"container/list"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"os"
	"runtime"
	"sync"
	"time"

	"github.com/fswatch-agent/contracts"
)

// Enricher normalizes event metadata and computes bounded, cached executable SHA256 hashes
// without performing per-event process table scans.
type Enricher struct {
	agentID  string
	hostID   string
	bootID   string
	hashExec bool
	maxBytes int64
	ttl      time.Duration

	mu       sync.Mutex
	cap      int
	hashMap  map[string]*list.Element
	hashList *list.List
}

type hashCacheEntry struct {
	key       string
	sha256Hex string
	expiresAt time.Time
}

// NewEnricher constructs a bounded metadata & hash enricher.
func NewEnricher(cfg contracts.AgentConfig, bootID string) *Enricher {
	host, _ := os.Hostname()
	if host == "" {
		host = "unknown-host"
	}
	cap := cfg.Performance.ProcessCacheCapacity
	if cap <= 0 {
		cap = 4096
	}
	ttl := cfg.Performance.ProcessCacheTTL.Duration
	if ttl <= 0 {
		ttl = 2 * time.Minute
	}
	return &Enricher{
		agentID:  cfg.Agent.EffectiveID(),
		hostID:   host,
		bootID:   bootID,
		hashExec: cfg.Performance.HashExecutables,
		maxBytes: cfg.Performance.MaxExecutableHashSize,
		ttl:      ttl,
		cap:      cap,
		hashMap:  make(map[string]*list.Element, cap),
		hashList: list.New(),
	}
}

// Enrich stamps agent/host/ingestion invariants, normalizes paths, validates strict session
// attribution, and computes cached executable SHA256 hashes where safe.
func (e *Enricher) Enrich(ev contracts.Event, now time.Time) contracts.Event {
	if ev.AgentID == "" {
		ev.AgentID = e.agentID
	}
	if ev.HostID == "" {
		ev.HostID = e.hostID
	}
	if ev.OS == "" {
		ev.OS = runtime.GOOS
	}
	if ev.BootID == "" {
		ev.BootID = e.bootID
	}
	if ev.CollectionTimestamp.IsZero() {
		ev.CollectionTimestamp = now
	}
	ev.IngestionTimestamp = now
	if ev.CurrentPath != "" {
		ev.CurrentPath = NormalizePath(ev.CurrentPath)
	}
	if ev.OldPath != "" {
		ev.OldPath = NormalizePath(ev.OldPath)
	}
	if ev.NewPath != "" {
		ev.NewPath = NormalizePath(ev.NewPath)
	}

	// Enforce strict remote IP integrity: never retain an uncorroborated RemoteIP.
	if !ev.Session.Correlated {
		ev.Session.RemoteIP = ""
		ev.Session.RemotePort = 0
	}
	if ev.Actor.Type == "" {
		ev.Actor.Type = classifyActor(ev.Actor, ev.Session)
	}
	if ev.AttributionConfidence == "" {
		ev.AttributionConfidence = scoreAttribution(ev)
	}

	if e.hashExec && ev.Process.Executable != "" && ev.Process.ExecutableSHA256 == "" {
		if digest := e.lookupOrHash(ev.Process.Executable, now); digest != "" {
			ev.Process.ExecutableSHA256 = digest
		}
	}
	return ev
}

func (e *Enricher) lookupOrHash(exePath string, now time.Time) string {
	e.mu.Lock()
	if elem, ok := e.hashMap[exePath]; ok {
		entry := elem.Value.(*hashCacheEntry)
		if entry.expiresAt.After(now) {
			e.hashList.MoveToBack(elem)
			digest := entry.sha256Hex
			e.mu.Unlock()
			return digest
		}
		e.hashList.Remove(elem)
		delete(e.hashMap, exePath)
	}
	e.mu.Unlock()

	digest := computeBoundedFileSHA256(exePath, e.maxBytes)

	e.mu.Lock()
	defer e.mu.Unlock()
	if elem, ok := e.hashMap[exePath]; ok {
		elem.Value = &hashCacheEntry{key: exePath, sha256Hex: digest, expiresAt: now.Add(e.ttl)}
		e.hashList.MoveToBack(elem)
		return digest
	}
	if e.hashList.Len() >= e.cap {
		if front := e.hashList.Front(); front != nil {
			old := front.Value.(*hashCacheEntry)
			e.hashList.Remove(front)
			delete(e.hashMap, old.key)
		}
	}
	elem := e.hashList.PushBack(&hashCacheEntry{key: exePath, sha256Hex: digest, expiresAt: now.Add(e.ttl)})
	e.hashMap[exePath] = elem
	return digest
}

func computeBoundedFileSHA256(path string, maxBytes int64) string {
	info, err := os.Stat(path)
	if err != nil || !info.Mode().IsRegular() {
		return ""
	}
	if maxBytes > 0 && info.Size() > maxBytes {
		return ""
	}
	f, err := os.Open(path)
	if err != nil {
		return ""
	}
	defer f.Close()

	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return ""
	}
	return hex.EncodeToString(h.Sum(nil))
}

func classifyActor(actor contracts.Actor, sess contracts.SessionContext) contracts.ActorType {
	if actor.ServiceIdentity != "" || actor.AuthType == contracts.AuthService || actor.AuthType == contracts.AuthScheduledTask {
		return contracts.ActorServiceAccount
	}
	if sess.Correlated && sess.RemoteIP != "" {
		return contracts.ActorRemoteUser
	}
	if actor.Username != "" {
		if actor.Username == "root" || actor.Username == "SYSTEM" || actor.Username == "NT AUTHORITY\\SYSTEM" {
			return contracts.ActorSystemProcess
		}
		return contracts.ActorLocalUser
	}
	return contracts.ActorUnknown
}

func scoreAttribution(ev contracts.Event) contracts.AttributionConfidence {
	hasActor := ev.Actor.Username != "" || ev.Actor.WindowsSID != "" || ev.Actor.UID != nil
	hasProc := ev.Process.PID != 0 && ev.Process.Executable != ""
	switch {
	case hasActor && hasProc && (!ev.Session.Correlated || ev.Session.RemoteIP != "" || ev.Session.SessionID != ""):
		return contracts.ConfidenceHigh
	case hasActor || hasProc:
		return contracts.ConfidenceMedium
	default:
		return contracts.ConfidenceLow
	}
}
