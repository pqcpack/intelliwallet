package server

import (
	"context"
	"runtime"
	"time"

	"github.com/fswatch-agent/contracts"
)

// ComponentHealth is the state of one server component.
type ComponentHealth struct {
	Name     string                `json:"name"`
	State    contracts.HealthState `json:"state"`
	Critical bool                  `json:"critical"`
	Message  string                `json:"message,omitempty"`
}

// ServerHealth is the unified server health report.
type ServerHealth struct {
	State      contracts.HealthState `json:"state"`
	Components []ComponentHealth     `json:"components"`
	PostgreSQL struct {
		Reachable     bool   `json:"reachable"`
		RLSEnforced   bool   `json:"rls_enforced"`
		SchemaVersion int    `json:"schema_version"`
		DatabaseBytes int64  `json:"database_bytes"`
		Error         string `json:"error,omitempty"`
	} `json:"postgresql"`
	NATS   StreamStatus `json:"nats"`
	Outbox struct {
		Backlog          int64   `json:"backlog"`
		OldestAgeSeconds float64 `json:"oldest_age_seconds"`
	} `json:"outbox"`
	Alerting struct {
		Processed   uint64 `json:"processed"`
		Alerts      uint64 `json:"alerts"`
		Failures    uint64 `json:"failures"`
		DeadLetters int64  `json:"dead_letters"`
		LastError   string `json:"last_error,omitempty"`
	} `json:"alerting"`
	Notifications struct {
		Pending int64 `json:"pending"`
		Failed  int64 `json:"failed"`
	} `json:"notifications"`
	SSE struct {
		Clients         int64  `json:"clients"`
		SlowDisconnects uint64 `json:"slow_disconnects"`
	} `json:"sse"`
	AgentSessions int `json:"agent_sessions"`
	Process       struct {
		Goroutines  int    `json:"goroutines"`
		MemoryBytes uint64 `json:"memory_bytes"`
	} `json:"process"`
	ReportedAt time.Time `json:"reported_at"`
}

// Thresholds that degrade health.
const (
	outboxStaleAfter     = 60 * time.Second
	streamUtilizationMax = 90.0
	consumerLagMax       = 100000
)

// Health computes server health. PostgreSQL is critical (its loss FAILs the server); NATS loss
// FAILs alert processing while ingestion continues into the outbox, so overall is DEGRADED.
// HEALTHY is reported only when every component is healthy.
func (s *Server) Health(ctx context.Context) ServerHealth {
	var h ServerHealth
	h.ReportedAt = time.Now().UTC()
	hctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()

	pg := ComponentHealth{Name: "postgresql", State: contracts.HealthHealthy, Critical: true}
	if err := s.db.Pool.Ping(hctx); err != nil {
		pg.State, pg.Message = contracts.HealthFailed, err.Error()
		h.PostgreSQL.Error = err.Error()
	} else {
		h.PostgreSQL.Reachable = true
		h.PostgreSQL.SchemaVersion = SchemaVersion()
		_ = s.db.Pool.QueryRow(hctx, `SELECT pg_database_size(current_database())`).Scan(&h.PostgreSQL.DatabaseBytes)
		ok, msg, err := s.db.RLSEffective(hctx)
		h.PostgreSQL.RLSEnforced = ok && err == nil
		if !h.PostgreSQL.RLSEnforced {
			pg.State, pg.Message = contracts.HealthDegraded, msg
		}
	}
	h.Components = append(h.Components, pg)

	h.NATS = s.bus.Status(hctx)
	nc := ComponentHealth{Name: "nats_jetstream", State: contracts.HealthHealthy}
	switch {
	case !h.NATS.Connected:
		nc.State, nc.Message = contracts.HealthFailed, "NATS unavailable: alert processing paused, events buffered in the PostgreSQL outbox"
	case h.NATS.Error != "":
		nc.State, nc.Message = contracts.HealthDegraded, h.NATS.Error
	case h.NATS.UtilizationPct > streamUtilizationMax:
		nc.State, nc.Message = contracts.HealthDegraded, "event stream near capacity"
	case h.NATS.ConsumerPending > consumerLagMax:
		nc.State, nc.Message = contracts.HealthDegraded, "alert consumer lag is high"
	}
	h.Components = append(h.Components, nc)

	ob := ComponentHealth{Name: "outbox", State: contracts.HealthHealthy}
	if h.PostgreSQL.Reachable {
		n, age, err := s.relay.OutboxBacklog(hctx)
		h.Outbox.Backlog, h.Outbox.OldestAgeSeconds = n, age.Seconds()
		if err != nil {
			ob.State, ob.Message = contracts.HealthDegraded, err.Error()
		} else if age > outboxStaleAfter {
			ob.State, ob.Message = contracts.HealthDegraded, "outbox backlog is not draining"
		}
	} else {
		ob.State, ob.Message = contracts.HealthFailed, "PostgreSQL unavailable"
	}
	h.Components = append(h.Components, ob)

	al := ComponentHealth{Name: "alert_processing", State: contracts.HealthHealthy}
	h.Alerting.Processed = s.alerts.Processed.Load()
	h.Alerting.Alerts = s.alerts.Alerts.Load()
	h.Alerting.Failures = s.alerts.Failures.Load()
	if v, ok := s.alerts.LastError.Load().(string); ok {
		h.Alerting.LastError = v
	}
	if h.PostgreSQL.Reachable {
		_ = s.db.Pool.QueryRow(hctx, `SELECT COUNT(1) FROM dead_letters`).Scan(&h.Alerting.DeadLetters)
		_ = s.db.Pool.QueryRow(hctx, `SELECT COUNT(1) FILTER (WHERE status='PENDING'), COUNT(1) FILTER (WHERE status='FAILED') FROM notification_outbox`).
			Scan(&h.Notifications.Pending, &h.Notifications.Failed)
	}
	if !h.NATS.Connected {
		al.State, al.Message = contracts.HealthFailed, "paused until NATS recovers"
	} else if h.Alerting.DeadLetters > 0 {
		al.State, al.Message = contracts.HealthDegraded, "dead-lettered messages require attention"
	}
	h.Components = append(h.Components, al)

	nt := ComponentHealth{Name: "notifications", State: contracts.HealthHealthy}
	if h.Notifications.Failed > 0 {
		nt.State, nt.Message = contracts.HealthDegraded, "notification deliveries failed"
	}
	h.Components = append(h.Components, nt)

	h.SSE.Clients = s.sse.Clients()
	h.SSE.SlowDisconnects = s.sse.SlowDisconnects()
	h.AgentSessions = s.agents.ConnectedAgents()
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	h.Process.Goroutines, h.Process.MemoryBytes = runtime.NumGoroutine(), ms.Sys

	h.State = contracts.HealthHealthy
	for _, c := range h.Components {
		switch {
		case c.State == contracts.HealthFailed && c.Critical:
			h.State = contracts.HealthFailed
		case c.State != contracts.HealthHealthy && h.State == contracts.HealthHealthy:
			h.State = contracts.HealthDegraded
		}
	}
	return h
}
