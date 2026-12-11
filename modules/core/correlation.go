package core

import (
	"container/list"
	"sync"
	"time"

	"github.com/fswatch-agent/contracts"
	"github.com/google/uuid"
)

// CorrelationEngine tracks in-flight ATTEMPT events in a bounded LRU map so that
// corresponding RESULT events link cleanly and unmatched attempts expire as UNKNOWN
// without ever dropping or converting failed attempts into successful changes.
type CorrelationEngine struct {
	mu      sync.Mutex
	cap     int
	ttl     time.Duration
	retain  bool
	items   map[string]*list.Element
	evictLL *list.List
}

type pendingAttempt struct {
	key       string
	attempt   contracts.Event
	expiresAt time.Time
}

// NewCorrelationEngine constructs a bounded correlation tracker.
func NewCorrelationEngine(capacity int, ttl time.Duration, retainUnknown bool) *CorrelationEngine {
	if capacity <= 0 {
		capacity = 4096
	}
	if ttl <= 0 {
		ttl = 15 * time.Second
	}
	return &CorrelationEngine{
		cap:     capacity,
		ttl:     ttl,
		retain:  retainUnknown,
		items:   make(map[string]*list.Element, capacity),
		evictLL: list.New(),
	}
}

// Process applies correlation semantics to an incoming normalized event and returns
// the canonical event ready for persistence and alerting (plus any expired unknown outcomes
// if caller sweeps periodically via DrainExpired).
func (c *CorrelationEngine) Process(ev contracts.Event, now time.Time) contracts.Event {
	if ev.CorrelationID == "" {
		ev.CorrelationID = uuid.NewString()
	}
	if ev.EventID == "" {
		ev.EventID = uuid.NewString()
	}

	c.mu.Lock()
	defer c.mu.Unlock()

	switch ev.EventPhase {
	case contracts.PhaseAttempt:
		ev.Attempted = true
		if ev.Outcome == "" {
			ev.Outcome = contracts.OutcomePending
		}
		if ev.AttemptTimestamp.IsZero() {
			ev.AttemptTimestamp = now
		}
		c.putLocked(ev.CorrelationID, ev, now.Add(c.ttl))
		return ev

	case contracts.PhaseResult:
		if elem, ok := c.items[ev.CorrelationID]; ok {
			pa := elem.Value.(*pendingAttempt)
			c.evictLL.Remove(elem)
			delete(c.items, ev.CorrelationID)

			// Merge attempt context onto result if result lacked metadata/actor/path details,
			// while strictly preserving the native result status and never overwriting failures.
			ev.Attempted = true
			if ev.AttemptTimestamp.IsZero() {
				ev.AttemptTimestamp = pa.attempt.AttemptTimestamp
			}
			if ev.CurrentPath == "" {
				ev.CurrentPath = pa.attempt.CurrentPath
			}
			if ev.OldPath == "" {
				ev.OldPath = pa.attempt.OldPath
			}
			if ev.NewPath == "" {
				ev.NewPath = pa.attempt.NewPath
			}
			if len(ev.RequestedAccess) == 0 {
				ev.RequestedAccess = pa.attempt.RequestedAccess
			}
			if ev.Actor.Username == "" && pa.attempt.Actor.Username != "" {
				ev.Actor = pa.attempt.Actor
			}
			if ev.Process.PID == 0 && pa.attempt.Process.PID != 0 {
				ev.Process = pa.attempt.Process
			}
			if !ev.Session.Correlated && pa.attempt.Session.Correlated {
				ev.Session = pa.attempt.Session
			}
			if ev.BeforeMetadata == nil {
				ev.BeforeMetadata = pa.attempt.BeforeMetadata
			}
		}
		if ev.Outcome == "" || ev.Outcome == contracts.OutcomePending {
			ev.Outcome = contracts.OutcomeUnknown
		}
		if ev.ResultTimestamp == nil {
			ts := now
			ev.ResultTimestamp = &ts
		}
		return ev

	default:
		// PhaseReconciliation or anything else is returned directly.
		if ev.Outcome == "" {
			ev.Outcome = contracts.OutcomeUnknown
		}
		return ev
	}
}

// DrainExpired returns synthetic RESULT events with Outcome=UNKNOWN for any ATTEMPT
// whose correlation window elapsed without a native RESULT event.
func (c *CorrelationEngine) DrainExpired(now time.Time) []contracts.Event {
	c.mu.Lock()
	defer c.mu.Unlock()

	if !c.retain {
		for c.evictLL.Len() > 0 {
			front := c.evictLL.Front()
			pa := front.Value.(*pendingAttempt)
			if pa.expiresAt.After(now) {
				break
			}
			c.evictLL.Remove(front)
			delete(c.items, pa.key)
		}
		return nil
	}

	var expired []contracts.Event
	for c.evictLL.Len() > 0 {
		front := c.evictLL.Front()
		pa := front.Value.(*pendingAttempt)
		if pa.expiresAt.After(now) {
			break
		}
		c.evictLL.Remove(front)
		delete(c.items, pa.key)

		resTS := now
		out := pa.attempt
		out.EventID = uuid.NewString()
		out.EventPhase = contracts.PhaseResult
		out.Outcome = contracts.OutcomeUnknown
		out.ResultTimestamp = &resTS
		out.CollectionTimestamp = now
		out.IngestionTimestamp = now
		if out.Notes == "" {
			out.Notes = "correlation window expired without native post-operation result"
		}
		expired = append(expired, out)
	}
	return expired
}

// PendingCount returns the number of attempts currently awaiting correlation.
func (c *CorrelationEngine) PendingCount() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.items)
}

func (c *CorrelationEngine) putLocked(key string, ev contracts.Event, exp time.Time) {
	if elem, exists := c.items[key]; exists {
		elem.Value = &pendingAttempt{key: key, attempt: ev, expiresAt: exp}
		c.evictLL.MoveToBack(elem)
		return
	}
	if c.evictLL.Len() >= c.cap {
		front := c.evictLL.Front()
		if front != nil {
			pa := front.Value.(*pendingAttempt)
			c.evictLL.Remove(front)
			delete(c.items, pa.key)
		}
	}
	elem := c.evictLL.PushBack(&pendingAttempt{key: key, attempt: ev, expiresAt: exp})
	c.items[key] = elem
}

// Deduplicator suppresses duplicate identical events inside a bounded window while
// never collapsing distinct EventPhases (e.g. ATTEMPT vs RESULT) or distinct Outcomes.
type Deduplicator struct {
	mu      sync.Mutex
	cap     int
	window  time.Duration
	entries map[string]*list.Element
	order   *list.List
}

type dedupEntry struct {
	key       string
	expiresAt time.Time
}

// NewDeduplicator creates a bounded LRU deduplication cache.
func NewDeduplicator(capacity int, window time.Duration) *Deduplicator {
	if capacity <= 0 {
		capacity = 4096
	}
	return &Deduplicator{
		cap:     capacity,
		window:  window,
		entries: make(map[string]*list.Element, capacity),
		order:   list.New(),
	}
}

// SeenRecently reports whether an equivalent event occurred within the deduplication window.
func (d *Deduplicator) SeenRecently(ev contracts.Event, now time.Time) bool {
	if d == nil || d.window <= 0 {
		return false
	}
	key := dedupKey(ev)

	d.mu.Lock()
	defer d.mu.Unlock()

	if elem, ok := d.entries[key]; ok {
		entry := elem.Value.(*dedupEntry)
		if entry.expiresAt.After(now) {
			d.order.MoveToBack(elem)
			return true
		}
		entry.expiresAt = now.Add(d.window)
		d.order.MoveToBack(elem)
		return false
	}

	if d.order.Len() >= d.cap {
		if front := d.order.Front(); front != nil {
			old := front.Value.(*dedupEntry)
			d.order.Remove(front)
			delete(d.entries, old.key)
		}
	}
	elem := d.order.PushBack(&dedupEntry{key: key, expiresAt: now.Add(d.window)})
	d.entries[key] = elem
	return false
}

func dedupKey(ev contracts.Event) string {
	// Include CorrelationID when non-empty and SourceEventID if distinct so attempt/result never collide.
	return string(ev.EventPhase) + "|" +
		string(ev.Operation) + "|" +
		string(ev.Outcome) + "|" +
		ev.SourceBackend + "|" +
		ev.CurrentPath + "|" +
		ev.CorrelationID + "|" +
		ev.SourceEventID
}
