package controlplane

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/fswatch-agent/contracts"
	"github.com/fswatch-agent/core"
	"github.com/gin-gonic/gin"
)

// Live Security Center streams follow the persisted SQLite history instead of an in-memory event
// store: the database row id is the SSE event id, so a reconnecting browser (Last-Event-ID)
// resumes from persisted history. One shared watcher polls two cheap MAX() queries and wakes
// subscribers; each subscriber then reads at most streamBatch rows matching its own filter. No
// per-client queue exists, so a slow client only delays its own goroutine and is disconnected
// when a write exceeds streamWriteTimeout.
const (
	streamBatch          = 200
	streamMaxReplay      = 1000
	streamPollInterval   = 500 * time.Millisecond
	streamHeartbeat      = 15 * time.Second
	streamMaxClients     = 64
	streamMaxPerUser     = 8
	streamRetryMillis    = 3000
	streamMaxBatchesWake = 5
)

// streamWriteTimeout bounds each write to a stream client; a client that cannot accept data within
// it is disconnected (variable so tests can shorten it).
var streamWriteTimeout = 10 * time.Second

// seqWatcher broadcasts "something new was persisted" to stream subscribers. It runs only while
// at least one subscriber exists.
type seqWatcher struct {
	store *core.Store

	mu      sync.Mutex
	changed chan struct{}
	subs    int
	running bool
	evSeq   int64
	alSeq   int64
	closed  bool
}

func newSeqWatcher(store *core.Store) *seqWatcher {
	return &seqWatcher{store: store, changed: make(chan struct{})}
}

// subscribe registers a subscriber, starting the poller if needed.
func (w *seqWatcher) subscribe() {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.subs++
	if !w.running && !w.closed {
		w.running = true
		go w.run()
	}
}

func (w *seqWatcher) unsubscribe() {
	w.mu.Lock()
	w.subs--
	w.mu.Unlock()
}

// signal returns a channel closed at the next observed change.
func (w *seqWatcher) signal() <-chan struct{} {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.changed
}

func (w *seqWatcher) close() {
	w.mu.Lock()
	w.closed = true
	w.mu.Unlock()
}

func (w *seqWatcher) run() {
	t := time.NewTicker(streamPollInterval)
	defer t.Stop()
	for range t.C {
		w.mu.Lock()
		if w.subs <= 0 || w.closed {
			w.running = false
			w.mu.Unlock()
			return
		}
		w.mu.Unlock()
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		ev := w.store.MaxEventSeq(ctx)
		al := w.store.MaxAlertStreamSeq(ctx)
		cancel()
		w.mu.Lock()
		if ev != w.evSeq || al != w.alSeq {
			w.evSeq, w.alSeq = ev, al
			close(w.changed)
			w.changed = make(chan struct{})
		}
		w.mu.Unlock()
	}
}

// sseLimiter caps concurrent stream connections globally and per user.
type sseLimiter struct {
	mu      sync.Mutex
	total   int
	perUser map[string]int
}

func newSSELimiter() *sseLimiter { return &sseLimiter{perUser: make(map[string]int)} }

func (l *sseLimiter) acquire(user string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.total >= streamMaxClients || l.perUser[user] >= streamMaxPerUser {
		return false
	}
	l.total++
	l.perUser[user]++
	return true
}

func (l *sseLimiter) release(user string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.total--
	if l.perUser[user]--; l.perUser[user] <= 0 {
		delete(l.perUser, user)
	}
}

// streamItem is one SSE message tied to a persisted sequence number.
type streamItem struct {
	seq   int64
	event string
	data  any
}

type streamSource struct {
	fetch  func(ctx context.Context, after int64, f contracts.QueryFilter, limit int) ([]streamItem, error)
	maxSeq func(ctx context.Context) int64
}

func (s *Server) eventStreamSource(role contracts.UserRole) streamSource {
	return streamSource{
		maxSeq: s.store.MaxEventSeq,
		fetch: func(ctx context.Context, after int64, f contracts.QueryFilter, limit int) ([]streamItem, error) {
			f.AfterID, f.Desc, f.Limit, f.Offset = after, false, limit, 0
			f.TimePreset, f.Since, f.Until = "", nil, nil
			rows, err := s.store.QueryEventsByFilter(ctx, f)
			if err != nil {
				return nil, err
			}
			out := make([]streamItem, 0, len(rows))
			for _, r := range rows {
				redactEventForRole(&r.Event, role)
				out = append(out, streamItem{seq: r.SeqID, event: "fs_event", data: r})
			}
			return out, nil
		},
	}
}

func (s *Server) alertStreamSource() streamSource {
	return streamSource{
		maxSeq: s.store.MaxAlertStreamSeq,
		fetch: func(ctx context.Context, after int64, f contracts.QueryFilter, limit int) ([]streamItem, error) {
			rows, err := s.store.QueryAlertStreamAfter(ctx, after, f, limit)
			if err != nil {
				return nil, err
			}
			out := make([]streamItem, 0, len(rows))
			for _, r := range rows {
				out = append(out, streamItem{seq: r.SeqID, event: "alert", data: r})
			}
			return out, nil
		},
	}
}

func (s *Server) handleStreamEvents(c *gin.Context) {
	s.serveStream(c, s.eventStreamSource(getSession(c).Role))
}

func (s *Server) handleStreamAlerts(c *gin.Context) {
	s.serveStream(c, s.alertStreamSource())
}

// resumeCursor returns the sequence to resume after: Last-Event-ID (browser reconnect), else the
// after_id parameter (page handoff from server-rendered history), else -1 for "live only".
func resumeCursor(c *gin.Context, f contracts.QueryFilter) (int64, error) {
	if h := strings.TrimSpace(c.GetHeader("Last-Event-ID")); h != "" {
		n, err := strconv.ParseInt(h, 10, 64)
		if err != nil || n < 0 {
			return 0, errors.New("invalid Last-Event-ID")
		}
		return n, nil
	}
	if f.AfterID > 0 {
		return f.AfterID, nil
	}
	return -1, nil
}

func (s *Server) serveStream(c *gin.Context, src streamSource) {
	f, ok := s.filterOr400(c)
	if !ok {
		return
	}
	cursor, err := resumeCursor(c, f)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	user := getSession(c).Username
	if !s.sseSlots.acquire(user) {
		c.Header("Retry-After", "10")
		c.JSON(http.StatusTooManyRequests, gin.H{"error": "too many concurrent live streams"})
		return
	}
	defer s.sseSlots.release(user)
	s.watcher.subscribe()
	defer s.watcher.unsubscribe()

	ctx := c.Request.Context()
	if cursor < 0 {
		cursor = src.maxSeq(ctx)
	}

	w := c.Writer
	rc := http.NewResponseController(w)
	c.Header("Content-Type", "text/event-stream")
	c.Header("Cache-Control", "no-cache")
	c.Header("Connection", "keep-alive")
	c.Header("X-Accel-Buffering", "no")
	c.Status(http.StatusOK)

	write := func(chunk string) bool {
		_ = rc.SetWriteDeadline(time.Now().Add(streamWriteTimeout))
		if _, err := w.WriteString(chunk); err != nil {
			return false
		}
		if err := rc.Flush(); err != nil {
			return false
		}
		return true
	}
	writeItem := func(it streamItem) bool {
		raw, err := json.Marshal(it.data)
		if err != nil {
			return true
		}
		return write(fmt.Sprintf("id: %d\nevent: %s\ndata: %s\n\n", it.seq, it.event, raw))
	}
	control := func(event string, payload any) bool {
		raw, _ := json.Marshal(payload)
		return write(fmt.Sprintf("event: %s\ndata: %s\n\n", event, raw))
	}

	if !write(fmt.Sprintf("retry: %d\n\n", streamRetryMillis)) {
		return
	}

	// drain sends rows after cursor in bounded batches. It reports whether rows may remain.
	drain := func(maxBatches int) (more bool, ok bool) {
		for i := 0; i < maxBatches; i++ {
			qctx, cancel := context.WithTimeout(ctx, queryTimeout)
			items, err := src.fetch(qctx, cursor, f, streamBatch)
			cancel()
			if err != nil {
				return false, ctx.Err() == nil && control("stream_error", gin.H{"error": "query failed; retrying"})
			}
			for _, it := range items {
				if !writeItem(it) {
					return false, false
				}
				cursor = it.seq
			}
			if len(items) < streamBatch {
				return false, true
			}
		}
		return true, true
	}

	// Replay persisted history after the resume cursor, bounded. When more remains than the replay
	// budget, the client is told to reload history via the REST API instead of streaming it all.
	more, ok := drain(streamMaxReplay / streamBatch)
	if !ok {
		return
	}
	if more {
		latest := src.maxSeq(ctx)
		if !control("replay_truncated", gin.H{"resumed_after": cursor, "latest_seq": latest,
			"message": "more history exists than the live replay limit; reload the page to view it"}) {
			return
		}
		cursor = latest
	}
	if !control("ready", gin.H{"cursor": cursor}) {
		return
	}

	hb := time.NewTicker(streamHeartbeat)
	defer hb.Stop()
	behind := false
	for {
		if !behind {
			select {
			case <-ctx.Done():
				return
			case <-hb.C:
				if !write(": heartbeat\n\n") {
					return
				}
				continue
			case <-s.watcher.signal():
			}
		}
		more, ok := drain(streamMaxBatchesWake)
		if !ok {
			return
		}
		behind = more
	}
}
