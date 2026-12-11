package server

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// SSEGateway streams durable ui_events to authorized browsers. PostgreSQL is authoritative:
// a reconnecting client sends Last-Event-ID and replays everything it missed from the database.
// Live fan-out uses one bounded queue per client; a client that cannot keep up is disconnected
// (it reconnects and replays) instead of growing memory.
type SSEGateway struct {
	store      *Store
	log        *slog.Logger
	maxClients int
	queueSize  int
	heartbeat  time.Duration
	writeWait  time.Duration

	mu      sync.Mutex
	orgs    map[string]*orgHub
	wake    chan string
	clients atomic.Int64
	slowDis atomic.Uint64
}

type orgHub struct {
	lastID int64
	subs   map[*sseClient]struct{}
}

type sseClient struct {
	ch     chan UIEvent
	kicked chan struct{}
	once   sync.Once
}

func (c *sseClient) kick() { c.once.Do(func() { close(c.kicked) }) }

// NewSSEGateway creates the gateway.
func NewSSEGateway(store *Store, log *slog.Logger) *SSEGateway {
	return &SSEGateway{store: store, log: log, maxClients: 2000, queueSize: 256, heartbeat: 15 * time.Second, writeWait: 10 * time.Second,
		orgs: map[string]*orgHub{}, wake: make(chan string, 1024)}
}

// Clients returns the number of connected SSE clients.
func (g *SSEGateway) Clients() int64 { return g.clients.Load() }

// SlowDisconnects returns how many slow clients were disconnected.
func (g *SSEGateway) SlowDisconnects() uint64 { return g.slowDis.Load() }

// Notify wakes the fan-out for an organization (non-blocking).
func (g *SSEGateway) Notify(orgID string) {
	select {
	case g.wake <- orgID:
	default:
	}
}

// Run performs fan-out until ctx is cancelled. It polls PostgreSQL every 2s as a safety net in
// case a transient NATS wake-up is lost.
func (g *SSEGateway) Run(ctx context.Context) {
	tick := time.NewTicker(2 * time.Second)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case org := <-g.wake:
			g.pump(ctx, org)
		case <-tick.C:
			g.mu.Lock()
			orgs := make([]string, 0, len(g.orgs))
			for o := range g.orgs {
				orgs = append(orgs, o)
			}
			g.mu.Unlock()
			for _, o := range orgs {
				g.pump(ctx, o)
			}
		}
	}
}

func (g *SSEGateway) pump(ctx context.Context, orgID string) {
	g.mu.Lock()
	h := g.orgs[orgID]
	if h == nil {
		g.mu.Unlock()
		return
	}
	after := h.lastID
	g.mu.Unlock()
	for {
		evs, err := g.store.ListUIEventsAfter(ctx, orgID, after, 500)
		if err != nil || len(evs) == 0 {
			return
		}
		g.mu.Lock()
		h = g.orgs[orgID]
		if h == nil {
			g.mu.Unlock()
			return
		}
		for _, ev := range evs {
			if ev.ID <= h.lastID {
				continue
			}
			for c := range h.subs {
				select {
				case c.ch <- ev:
				default:
					delete(h.subs, c)
					c.kick()
					g.slowDis.Add(1)
				}
			}
			h.lastID = ev.ID
		}
		after = h.lastID
		g.mu.Unlock()
		if len(evs) < 500 {
			return
		}
	}
}

func (g *SSEGateway) subscribe(ctx context.Context, orgID string) (*sseClient, error) {
	c := &sseClient{ch: make(chan UIEvent, g.queueSize), kicked: make(chan struct{})}
	g.mu.Lock()
	h := g.orgs[orgID]
	if h == nil {
		g.mu.Unlock()
		maxID, err := g.store.MaxUIEventID(ctx, orgID)
		if err != nil {
			return nil, err
		}
		g.mu.Lock()
		if h = g.orgs[orgID]; h == nil {
			h = &orgHub{lastID: maxID, subs: map[*sseClient]struct{}{}}
			g.orgs[orgID] = h
		}
	}
	h.subs[c] = struct{}{}
	g.mu.Unlock()
	return c, nil
}

func (g *SSEGateway) unsubscribe(orgID string, c *sseClient) {
	g.mu.Lock()
	if h := g.orgs[orgID]; h != nil {
		delete(h.subs, c)
		if len(h.subs) == 0 {
			delete(g.orgs, orgID)
		}
	}
	g.mu.Unlock()
}

// Serve streams alert UI events for orgID. lastEventID comes from the Last-Event-ID header (or
// the last_event_id query parameter for the first connection).
func (g *SSEGateway) Serve(w http.ResponseWriter, r *http.Request, orgID string) {
	if g.clients.Add(1) > int64(g.maxClients) {
		g.clients.Add(-1)
		http.Error(w, "too many live connections", http.StatusServiceUnavailable)
		return
	}
	defer g.clients.Add(-1)

	var last int64
	if v := strings.TrimSpace(r.Header.Get("Last-Event-ID")); v != "" {
		last, _ = strconv.ParseInt(v, 10, 64)
	} else if v := r.URL.Query().Get("last_event_id"); v != "" {
		last, _ = strconv.ParseInt(v, 10, 64)
	}
	if last < 0 {
		last = 0
	}
	ctx := r.Context()
	// Subscribe before replay so nothing committed during replay can be missed; duplicates
	// (ids already replayed) are suppressed below.
	c, err := g.subscribe(ctx, orgID)
	if err != nil {
		http.Error(w, "stream unavailable", http.StatusServiceUnavailable)
		return
	}
	defer g.unsubscribe(orgID, c)

	rc := http.NewResponseController(w)
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Connection", "keep-alive")
	w.Header().Set("X-Accel-Buffering", "no")
	w.WriteHeader(http.StatusOK)

	write := func(s string) error {
		_ = rc.SetWriteDeadline(time.Now().Add(g.writeWait))
		if _, err := fmt.Fprint(w, s); err != nil {
			return err
		}
		return rc.Flush()
	}
	send := func(ev UIEvent) error {
		if ev.ID <= last {
			return nil // duplicate suppression
		}
		if err := write(fmt.Sprintf("id: %d\nevent: %s\ndata: %s\n\n", ev.ID, ev.Kind, ev.Payload)); err != nil {
			return err
		}
		last = ev.ID
		return nil
	}
	if err := write("retry: 3000\n: connected\n\n"); err != nil {
		return
	}
	// Historical replay from PostgreSQL.
	for {
		evs, err := g.store.ListUIEventsAfter(ctx, orgID, last, 500)
		if err != nil {
			return
		}
		for _, ev := range evs {
			if err := send(ev); err != nil {
				return
			}
		}
		if len(evs) < 500 {
			break
		}
	}
	hb := time.NewTicker(g.heartbeat)
	defer hb.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-c.kicked:
			return // slow client: it will reconnect with Last-Event-ID and replay
		case ev := <-c.ch:
			if err := send(ev); err != nil {
				return
			}
		case <-hb.C:
			if err := write(": heartbeat\n\n"); err != nil {
				if !errors.Is(err, context.Canceled) {
					g.log.Debug("sse heartbeat write failed", "err", err)
				}
				return
			}
		}
	}
}
