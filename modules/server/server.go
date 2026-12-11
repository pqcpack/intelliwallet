// Package server implements fswatch-server: agent enrollment (mTLS), event ingestion into
// PostgreSQL with a transactional outbox, NATS JetStream distribution, the central alert engine,
// durable SSE alert streaming and the organization-scoped administration API.
package server

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"sync"
	"time"

	"github.com/fswatch-agent/agentsync/wire"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/keepalive"
)

// Config configures a server instance.
type Config struct {
	PostgresDSN      string
	PKIDir           string
	GRPCAddr         string // agent mTLS listener
	HTTPAddr         string // HTTPS administration API listener
	Bus              BusConfig
	AlertGroupWindow time.Duration
	Logger           *slog.Logger
}

// Server is one fswatch-server instance.
type Server struct {
	cfg    Config
	log    *slog.Logger
	db     *DB
	store  *Store
	pki    *PKI
	bus    *Bus
	relay  *OutboxRelay
	alerts *AlertEngine
	sse    *SSEGateway
	agents *AgentService
	grpc   *grpc.Server
}

// New connects dependencies (PostgreSQL is required; NATS may be unavailable at start).
func New(ctx context.Context, cfg Config) (*Server, error) {
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}
	pki, err := LoadPKI(cfg.PKIDir)
	if err != nil {
		return nil, err
	}
	db, err := OpenDB(ctx, cfg.PostgresDSN)
	if err != nil {
		return nil, err
	}
	if ok, msg, err := db.RLSEffective(ctx); err == nil && !ok {
		cfg.Logger.Warn("PostgreSQL row-level security is bypassed by the connected role", "detail", msg)
	}
	bus, err := ConnectBus(cfg.Bus, cfg.Logger)
	if err != nil {
		db.Close()
		return nil, err
	}
	s := &Server{cfg: cfg, log: cfg.Logger, db: db, store: NewStore(db), pki: pki, bus: bus}
	s.relay = NewOutboxRelay(db, bus, cfg.Logger)
	s.sse = NewSSEGateway(s.store, cfg.Logger)
	bus.OnUINotify(s.sse.Notify)
	s.alerts = NewAlertEngine(db, s.store, bus, cfg.Bus, cfg.AlertGroupWindow, s.notifyUI, cfg.Logger)
	s.agents = NewAgentService(s.store, pki, s.relay.Wake, cfg.Logger)
	opts := append(wire.ServerOptions(),
		grpc.Creds(credentials.NewTLS(pki.ServerTLSConfig())),
		grpc.KeepaliveEnforcementPolicy(keepalive.EnforcementPolicy{MinTime: 10 * time.Second, PermitWithoutStream: false}),
		grpc.MaxConcurrentStreams(4),
	)
	s.grpc = grpc.NewServer(opts...)
	wire.RegisterAgentService(s.grpc, s.agents)
	return s, nil
}

// notifyUI wakes local SSE clients immediately and other server instances via core NATS.
func (s *Server) notifyUI(orgID string, uiEventID int64) {
	if uiEventID <= 0 {
		return
	}
	s.sse.Notify(orgID)
	s.bus.NotifyUI(orgID, uiEventID)
}

// Store exposes the data layer (admin CLI, tests).
func (s *Server) Store() *Store { return s.store }

// Bus exposes NATS (tests).
func (s *Server) Bus() *Bus { return s.bus }

// Relay exposes the outbox relay (tests, health).
func (s *Server) Relay() *OutboxRelay { return s.relay }

// AgentService exposes the gRPC service (tests).
func (s *Server) AgentService() *AgentService { return s.agents }

// ServeGRPC serves agents on lis until ctx ends.
func (s *Server) ServeGRPC(ctx context.Context, lis net.Listener) error {
	go func() {
		<-ctx.Done()
		stopped := make(chan struct{})
		go func() { s.grpc.GracefulStop(); close(stopped) }()
		select {
		case <-stopped:
		case <-time.After(5 * time.Second):
			s.grpc.Stop()
		}
	}()
	return s.grpc.Serve(lis)
}

// RunBackground starts the outbox relay, alert engine and SSE fan-out.
func (s *Server) RunBackground(ctx context.Context) *sync.WaitGroup {
	var wg sync.WaitGroup
	for _, f := range []func(context.Context){s.relay.Run, s.alerts.Run, s.sse.Run} {
		wg.Add(1)
		go func(fn func(context.Context)) { defer wg.Done(); fn(ctx) }(f)
	}
	return &wg
}

// Run serves gRPC (agents) and HTTPS (administration) until ctx ends.
func (s *Server) Run(ctx context.Context) error {
	glis, err := net.Listen("tcp", s.cfg.GRPCAddr)
	if err != nil {
		return err
	}
	hsrv := &http.Server{Addr: s.cfg.HTTPAddr, Handler: s.Router(), TLSConfig: s.pki.HTTPSConfig(), ReadHeaderTimeout: 10 * time.Second}
	wg := s.RunBackground(ctx)
	errc := make(chan error, 2)
	go func() { errc <- s.ServeGRPC(ctx, glis) }()
	go func() {
		err := hsrv.ListenAndServeTLS("", "")
		if errors.Is(err, http.ErrServerClosed) {
			err = nil
		}
		errc <- err
	}()
	s.log.Info("fswatch-server started", "grpc", s.cfg.GRPCAddr, "https", s.cfg.HTTPAddr, "schema_version", SchemaVersion())
	var first error
	select {
	case <-ctx.Done():
	case first = <-errc:
	}
	shctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = hsrv.Shutdown(shctx)
	wg.Wait()
	return first
}

// Close releases resources.
func (s *Server) Close() {
	s.grpc.Stop()
	s.bus.Close()
	s.db.Close()
}
