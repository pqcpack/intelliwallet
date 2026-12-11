package controlplane

import (
	"context"
	"encoding/json"
	"sync"
	"time"
)

const maxSSEClientBuffer = 64

type sseMessage struct {
	Event string
	Data  string
}

// SSEHub manages bounded Server-Sent Event streams for events and agent health without
// affecting native filesystem collection or accumulating unbounded histories.
type SSEHub struct {
	mu      sync.Mutex
	clients map[chan sseMessage]string // chan -> topic ("events" | "status")
}

func NewSSEHub() *SSEHub {
	return &SSEHub{
		clients: make(map[chan sseMessage]string),
	}
}

func (h *SSEHub) Subscribe(topic string) chan sseMessage {
	ch := make(chan sseMessage, maxSSEClientBuffer)
	h.mu.Lock()
	h.clients[ch] = topic
	h.mu.Unlock()
	return ch
}

func (h *SSEHub) Unsubscribe(ch chan sseMessage) {
	h.mu.Lock()
	if _, ok := h.clients[ch]; ok {
		delete(h.clients, ch)
		close(ch)
	}
	h.mu.Unlock()
}

// Publish delivers a message non-blockingly; slow clients whose bounded buffer overflows
// are disconnected safely so live collection & UI workers never stall.
func (h *SSEHub) Publish(topic, eventName string, payload any) {
	raw, err := json.Marshal(payload)
	if err != nil {
		return
	}
	msg := sseMessage{Event: eventName, Data: string(raw)}

	var slow []chan sseMessage
	h.mu.Lock()
	for ch, t := range h.clients {
		if t != topic {
			continue
		}
		select {
		case ch <- msg:
		default:
			slow = append(slow, ch)
		}
	}
	for _, ch := range slow {
		delete(h.clients, ch)
		close(ch)
	}
	h.mu.Unlock()
}

// RunSSEPoller pushes periodic agent status snapshots to /stream/status subscribers. Event and
// alert streams do not use the hub: they follow persisted SQLite history (see sc_stream.go).
func (s *Server) RunSSEPoller(ctx context.Context) {
	stTicker := time.NewTicker(2 * time.Second)
	defer stTicker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-stTicker.C:
			s.hub.mu.Lock()
			n := len(s.hub.clients)
			s.hub.mu.Unlock()
			if n == 0 {
				continue
			}
			s.hub.Publish("status", "status", s.fetchDashboard(ctx))
		}
	}
}
