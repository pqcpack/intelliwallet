package server

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strconv"
	"sync"
	"time"

	"github.com/nats-io/nats.go"
	"github.com/nats-io/nats.go/jetstream"
)

// JetStream / NATS names. Agents and browsers never connect to NATS; only fswatch-server does.
const (
	StreamEvents    = "FSWATCH_EVENTS"
	SubjectEvents   = "fswatch.events.>"
	StreamDLQ       = "FSWATCH_DLQ"
	SubjectDLQ      = "fswatch.dlq.>"
	ConsumerAlerts  = "alert-engine"
	subjectUIPrefix = "fswatch.ui." // core NATS, transient wake-ups only
)

// BusConfig configures NATS.
type BusConfig struct {
	URL            string
	StreamMaxBytes int64         // capacity; publishes are refused (DiscardNew) and stay in the outbox when full
	StreamMaxAge   time.Duration // JetStream is a distribution buffer, not the compliance archive
	Replicas       int
	MaxDeliver     int
	AckWait        time.Duration
	Options        []nats.Option
}

func (c *BusConfig) defaults() {
	if c.StreamMaxBytes <= 0 {
		c.StreamMaxBytes = 4 << 30
	}
	if c.StreamMaxAge <= 0 {
		c.StreamMaxAge = 72 * time.Hour
	}
	if c.Replicas <= 0 {
		c.Replicas = 1
	}
	if c.MaxDeliver <= 0 {
		c.MaxDeliver = 5
	}
	if c.AckWait <= 0 {
		c.AckWait = 30 * time.Second
	}
}

// Bus wraps the NATS connection and JetStream context.
type Bus struct {
	cfg BusConfig
	nc  *nats.Conn
	js  jetstream.JetStream
	log *slog.Logger

	mu         sync.Mutex
	streamsOK  bool
	uiHandlers []func(orgID string)
	uiSub      *nats.Subscription
}

// ConnectBus connects to NATS, retrying in the background forever (the server keeps ingesting into
// PostgreSQL + outbox while NATS is unavailable).
func ConnectBus(cfg BusConfig, log *slog.Logger) (*Bus, error) {
	cfg.defaults()
	b := &Bus{cfg: cfg, log: log}
	opts := append([]nats.Option{
		nats.Name("fswatch-server"),
		nats.RetryOnFailedConnect(true),
		nats.MaxReconnects(-1),
		nats.ReconnectWait(500 * time.Millisecond),
		nats.ReconnectBufSize(-1), // never buffer publishes client-side; the outbox is the buffer
		nats.DisconnectErrHandler(func(_ *nats.Conn, err error) { log.Warn("NATS disconnected", "err", err) }),
		nats.ReconnectHandler(func(*nats.Conn) {
			log.Info("NATS reconnected")
			b.mu.Lock()
			b.streamsOK = false
			b.mu.Unlock()
		}),
	}, cfg.Options...)
	nc, err := nats.Connect(cfg.URL, opts...)
	if err != nil {
		return nil, err
	}
	js, err := jetstream.New(nc)
	if err != nil {
		nc.Close()
		return nil, err
	}
	b.nc, b.js = nc, js
	sub, err := nc.Subscribe(subjectUIPrefix+"*", func(m *nats.Msg) {
		org := m.Subject[len(subjectUIPrefix):]
		b.mu.Lock()
		hs := append([]func(string){}, b.uiHandlers...)
		b.mu.Unlock()
		for _, h := range hs {
			h(org)
		}
	})
	if err != nil {
		nc.Close()
		return nil, err
	}
	b.uiSub = sub
	return b, nil
}

// Close drains the connection.
func (b *Bus) Close() {
	if b != nil && b.nc != nil {
		b.nc.Close()
	}
}

// Connected reports NATS connectivity.
func (b *Bus) Connected() bool { return b != nil && b.nc != nil && b.nc.IsConnected() }

// JetStream returns the JetStream context.
func (b *Bus) JetStream() jetstream.JetStream { return b.js }

// EnsureStreams creates/updates the durable streams (idempotent; re-run after reconnects).
func (b *Bus) EnsureStreams(ctx context.Context) error {
	b.mu.Lock()
	ok := b.streamsOK
	b.mu.Unlock()
	if ok {
		return nil
	}
	if !b.Connected() {
		return errors.New("NATS not connected")
	}
	if _, err := b.js.CreateOrUpdateStream(ctx, jetstream.StreamConfig{
		Name: StreamEvents, Subjects: []string{SubjectEvents}, Storage: jetstream.FileStorage,
		Retention: jetstream.LimitsPolicy, Discard: jetstream.DiscardNew,
		MaxBytes: b.cfg.StreamMaxBytes, MaxAge: b.cfg.StreamMaxAge, Replicas: b.cfg.Replicas,
		Duplicates: 10 * time.Minute,
	}); err != nil {
		return fmt.Errorf("ensure stream %s: %w", StreamEvents, err)
	}
	if _, err := b.js.CreateOrUpdateStream(ctx, jetstream.StreamConfig{
		Name: StreamDLQ, Subjects: []string{SubjectDLQ}, Storage: jetstream.FileStorage,
		Retention: jetstream.LimitsPolicy, MaxAge: 30 * 24 * time.Hour, Replicas: b.cfg.Replicas,
	}); err != nil {
		return fmt.Errorf("ensure stream %s: %w", StreamDLQ, err)
	}
	b.mu.Lock()
	b.streamsOK = true
	b.mu.Unlock()
	return nil
}

// Publish publishes durably with a message ID (JetStream de-duplicates within its window).
func (b *Bus) Publish(ctx context.Context, subject, msgID string, data []byte) error {
	if !b.Connected() {
		return errors.New("NATS not connected")
	}
	if err := b.EnsureStreams(ctx); err != nil {
		return err
	}
	_, err := b.js.Publish(ctx, subject, data, jetstream.WithMsgID(msgID))
	return err
}

// NotifyUI broadcasts a transient wake-up for an organization's SSE clients. Loss is harmless:
// the SSE gateway also polls PostgreSQL, which remains authoritative.
func (b *Bus) NotifyUI(orgID string, uiEventID int64) {
	if b == nil || !b.Connected() {
		return
	}
	_ = b.nc.Publish(subjectUIPrefix+orgID, []byte(strconv.FormatInt(uiEventID, 10)))
}

// OnUINotify registers a handler for UI wake-ups.
func (b *Bus) OnUINotify(h func(orgID string)) {
	b.mu.Lock()
	b.uiHandlers = append(b.uiHandlers, h)
	b.mu.Unlock()
}

// StreamStatus reports capacity and consumer lag for health.
type StreamStatus struct {
	Connected       bool    `json:"connected"`
	Messages        uint64  `json:"messages"`
	Bytes           uint64  `json:"bytes"`
	MaxBytes        int64   `json:"max_bytes"`
	UtilizationPct  float64 `json:"utilization_pct"`
	ConsumerPending uint64  `json:"consumer_pending"`
	AckPending      int     `json:"ack_pending"`
	Redelivered     int     `json:"redelivered"`
	DLQMessages     uint64  `json:"dlq_messages"`
	Error           string  `json:"error,omitempty"`
}

// Status inspects the event stream, the alert consumer and the DLQ.
func (b *Bus) Status(ctx context.Context) StreamStatus {
	st := StreamStatus{Connected: b.Connected(), MaxBytes: b.cfg.StreamMaxBytes}
	if !st.Connected {
		st.Error = "NATS not connected"
		return st
	}
	s, err := b.js.Stream(ctx, StreamEvents)
	if err != nil {
		st.Error = err.Error()
		return st
	}
	info, err := s.Info(ctx)
	if err != nil {
		st.Error = err.Error()
		return st
	}
	st.Messages, st.Bytes = info.State.Msgs, info.State.Bytes
	if b.cfg.StreamMaxBytes > 0 {
		st.UtilizationPct = float64(info.State.Bytes) * 100 / float64(b.cfg.StreamMaxBytes)
	}
	if c, err := s.Consumer(ctx, ConsumerAlerts); err == nil {
		if ci, err := c.Info(ctx); err == nil {
			st.ConsumerPending, st.AckPending, st.Redelivered = ci.NumPending, ci.NumAckPending, ci.NumRedelivered
		}
	}
	if d, err := b.js.Stream(ctx, StreamDLQ); err == nil {
		if di, err := d.Info(ctx); err == nil {
			st.DLQMessages = di.State.Msgs
		}
	}
	return st
}
