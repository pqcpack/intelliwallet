package server

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"sync"
	"time"

	"github.com/fswatch-agent/agentsync/wire"
	"github.com/fswatch-agent/contracts"
	"github.com/google/uuid"
	"golang.org/x/time/rate"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"
)

// Limits enforced on agent sessions.
const (
	MaxBatchEvents       = 2000
	HeartbeatSeconds     = 15
	revocationRecheck    = 15 * time.Second
	sessionOutboundQueue = 64
)

// AgentService implements wire.AgentServiceServer.
type AgentService struct {
	store    *Store
	pki      *PKI
	log      *slog.Logger
	onIngest func()

	mu       sync.Mutex
	sessions map[string]*agentSession // agentID -> active session
	enrollRL map[string]*rate.Limiter
}

// NewAgentService creates the gRPC service.
func NewAgentService(store *Store, pki *PKI, onIngest func(), log *slog.Logger) *AgentService {
	return &AgentService{store: store, pki: pki, log: log, onIngest: onIngest, sessions: map[string]*agentSession{}, enrollRL: map[string]*rate.Limiter{}}
}

type agentSession struct {
	orgID, agentID, serial string
	out                    chan *contracts.MessageEnvelope
	cancel                 context.CancelCauseFunc
	mu                     sync.Mutex
	deliveredThisSession   contracts.PolicyRef
}

func (s *agentSession) send(m *contracts.MessageEnvelope) bool {
	select {
	case s.out <- m:
		return true
	default:
		s.cancel(errors.New("outbound queue full"))
		return false
	}
}

func envelope(t contracts.MessageType) *contracts.MessageEnvelope {
	return &contracts.MessageEnvelope{ProtocolVersion: contracts.ProtocolVersion, MessageID: uuid.NewString(), Type: t, SentAt: time.Now().UTC()}
}

func (a *AgentService) allowEnroll(ctx context.Context) bool {
	key := "unknown"
	if p, ok := peer.FromContext(ctx); ok && p.Addr != nil {
		if host, _, err := net.SplitHostPort(p.Addr.String()); err == nil {
			key = host
		}
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	l := a.enrollRL[key]
	if l == nil {
		if len(a.enrollRL) > 10000 {
			a.enrollRL = map[string]*rate.Limiter{}
		}
		l = rate.NewLimiter(rate.Every(6*time.Second), 10)
		a.enrollRL[key] = l
	}
	return l.Allow()
}

// Enroll exchanges a one-time token + CSR for an agent certificate.
func (a *AgentService) Enroll(ctx context.Context, req *contracts.EnrollRequest) (*contracts.EnrollResponse, error) {
	if !a.allowEnroll(ctx) {
		return nil, status.Error(codes.ResourceExhausted, "enrollment rate limit exceeded")
	}
	if req.EnrollmentToken == "" || req.CSRPEM == "" {
		return nil, status.Error(codes.InvalidArgument, "enrollment token and CSR are required")
	}
	if !validAgentID.MatchString(req.AgentID) {
		return nil, status.Error(codes.InvalidArgument, "agent_id must match ^[A-Za-z0-9][A-Za-z0-9_-]{7,63}$")
	}
	orgID, cert, err := a.store.EnrollAgent(ctx, req, func(orgID string) (IssuedCert, error) {
		return a.pki.IssueAgentCert(req.CSRPEM, orgID, req.AgentID)
	})
	switch {
	case errors.Is(err, ErrTokenInvalid), errors.Is(err, ErrOrgDisabled):
		return nil, status.Error(codes.PermissionDenied, err.Error())
	case errors.Is(err, ErrAgentRevoked):
		return nil, status.Error(codes.PermissionDenied, "revoked agent identities cannot re-enroll")
	case errors.Is(err, ErrAgentExists):
		return nil, status.Error(codes.AlreadyExists, "agent identity already registered; use certificate renewal")
	case err != nil:
		a.log.Error("enrollment failed", "err", err)
		return nil, status.Error(codes.InvalidArgument, "enrollment failed: "+err.Error())
	}
	a.log.Info("agent enrolled", "org_id", orgID, "agent_id", req.AgentID, "serial", cert.Serial)
	return &contracts.EnrollResponse{
		AgentID: req.AgentID, OrgID: orgID, CertificatePEM: cert.PEM, CAPEM: string(a.pki.CAPEM),
		PolicyPublicKey: a.pki.PolicyPub, PolicyKeyID: contracts.PolicyKeyID(a.pki.PolicyPub), CertificateNotAfter: cert.NotAfter,
	}, nil
}

func (a *AgentService) authenticate(ctx context.Context) (wire.PeerIdentity, error) {
	id, err := wire.PeerIdentityFromContext(ctx)
	if err != nil {
		return id, status.Error(codes.Unauthenticated, "a valid agent client certificate is required: "+err.Error())
	}
	if err := a.store.AuthorizeAgentCert(ctx, id.OrgID, id.AgentID, id.CertSerial); err != nil {
		if errors.Is(err, ErrAgentRevoked) {
			return id, status.Error(codes.PermissionDenied, "agent certificate or identity is revoked")
		}
		if errors.Is(err, ErrUnauthorized) || errors.Is(err, ErrOrgDisabled) {
			return id, status.Error(codes.PermissionDenied, err.Error())
		}
		return id, status.Error(codes.Unavailable, "authorization check failed")
	}
	return id, nil
}

// Renew rotates the agent's certificate (same identity, new key) over mTLS.
func (a *AgentService) Renew(ctx context.Context, req *contracts.RenewRequest) (*contracts.EnrollResponse, error) {
	id, err := a.authenticate(ctx)
	if err != nil {
		return nil, err
	}
	cert, err := a.pki.IssueAgentCert(req.CSRPEM, id.OrgID, id.AgentID)
	if err != nil {
		return nil, status.Error(codes.InvalidArgument, err.Error())
	}
	if err := a.store.RecordRenewedCert(ctx, id.OrgID, id.AgentID, cert); err != nil {
		return nil, status.Error(codes.Unavailable, "record renewed certificate")
	}
	return &contracts.EnrollResponse{
		AgentID: id.AgentID, OrgID: id.OrgID, CertificatePEM: cert.PEM, CAPEM: string(a.pki.CAPEM),
		PolicyPublicKey: a.pki.PolicyPub, PolicyKeyID: contracts.PolicyKeyID(a.pki.PolicyPub), CertificateNotAfter: cert.NotAfter,
	}, nil
}

// Kick terminates an agent's live session (used on revocation).
func (a *AgentService) Kick(agentID string, cause error) {
	a.mu.Lock()
	s := a.sessions[agentID]
	a.mu.Unlock()
	if s != nil {
		s.cancel(cause)
	}
}

// ConnectedAgents returns the number of live sessions on this instance.
func (a *AgentService) ConnectedAgents() int {
	a.mu.Lock()
	defer a.mu.Unlock()
	return len(a.sessions)
}

func protoErr(code, msg string, retryable bool) *contracts.MessageEnvelope {
	e := envelope(contracts.MsgError)
	e.Error = &contracts.ProtocolError{Code: code, Message: msg, Retryable: retryable}
	return e
}

// Connect runs one authenticated bidirectional agent session.
func (a *AgentService) Connect(stream wire.ConnectStream) error {
	id, err := a.authenticate(stream.Context())
	if err != nil {
		return err
	}
	ctx, cancel := context.WithCancelCause(stream.Context())
	defer cancel(nil)
	sess := &agentSession{orgID: id.OrgID, agentID: id.AgentID, serial: id.CertSerial, out: make(chan *contracts.MessageEnvelope, sessionOutboundQueue), cancel: cancel}

	a.mu.Lock()
	if old := a.sessions[id.AgentID]; old != nil {
		old.cancel(errors.New("superseded by a newer session"))
	}
	a.sessions[id.AgentID] = sess
	a.mu.Unlock()
	defer func() {
		a.mu.Lock()
		if a.sessions[id.AgentID] == sess {
			delete(a.sessions, id.AgentID)
		}
		a.mu.Unlock()
	}()

	// Single writer goroutine: grpc streams do not allow concurrent Send.
	sendErr := make(chan error, 1)
	go func() {
		for {
			select {
			case <-ctx.Done():
				sendErr <- nil
				return
			case m := <-sess.out:
				if err := stream.Send(m); err != nil {
					cancel(err)
					sendErr <- err
					return
				}
			}
		}
	}()

	inbox := make(chan *contracts.MessageEnvelope)
	recvErr := make(chan error, 1)
	go func() {
		for {
			m, err := stream.Recv()
			if err != nil {
				recvErr <- err
				return
			}
			select {
			case inbox <- m:
			case <-ctx.Done():
				return
			}
		}
	}()

	err = a.runSession(ctx, sess, inbox, recvErr)
	// Give the writer a moment to flush a final error frame.
	if err != nil {
		time.Sleep(50 * time.Millisecond)
	}
	cancel(err)
	<-sendErr
	if cause := context.Cause(ctx); err == nil && cause != nil && !errors.Is(cause, context.Canceled) {
		err = cause
	}
	if err != nil {
		if _, ok := status.FromError(err); ok {
			return err
		}
		return status.Error(codes.Aborted, err.Error())
	}
	return nil
}

func (a *AgentService) runSession(ctx context.Context, sess *agentSession, inbox <-chan *contracts.MessageEnvelope, recvErr <-chan error) error {
	// 1. HELLO must come first and match the certificate identity.
	var hello *contracts.AgentHello
	select {
	case <-ctx.Done():
		return context.Cause(ctx)
	case err := <-recvErr:
		return err
	case m := <-inbox:
		if err := contracts.ValidateEnvelope(*m); err != nil || m.Type != contracts.MsgHello {
			sess.send(protoErr("PROTOCOL", "first message must be a valid HELLO", false))
			return status.Error(codes.InvalidArgument, "first message must be HELLO")
		}
		hello = m.Hello
	case <-time.After(30 * time.Second):
		return status.Error(codes.DeadlineExceeded, "HELLO timeout")
	}
	if hello.AgentID != sess.agentID || hello.OrgID != sess.orgID {
		sess.send(protoErr("IDENTITY_MISMATCH", "HELLO identity does not match client certificate", false))
		return status.Error(codes.PermissionDenied, "HELLO identity does not match client certificate")
	}
	durable, _, err := a.store.RecordHello(ctx, sess.orgID, hello)
	if err != nil {
		return status.Error(codes.Unavailable, "record hello")
	}
	ack := envelope(contracts.MsgHelloAck)
	ack.HelloAck = &contracts.HelloAck{ServerTime: time.Now().UTC(), DurableThroughSeq: durable, HeartbeatSeconds: HeartbeatSeconds, MaxBatchEvents: MaxBatchEvents}
	sess.send(ack)
	a.log.Info("agent session started", "org_id", sess.orgID, "agent_id", sess.agentID, "boot_id", hello.BootID, "durable_seq", durable)
	a.DeliverPolicy(ctx, sess)

	recheck := time.NewTicker(revocationRecheck)
	defer recheck.Stop()
	for {
		select {
		case <-ctx.Done():
			return context.Cause(ctx)
		case err := <-recvErr:
			return err
		case <-recheck.C:
			if err := a.store.AuthorizeAgentCert(ctx, sess.orgID, sess.agentID, sess.serial); err != nil {
				sess.send(protoErr("REVOKED", "agent credentials are no longer authorized", false))
				return status.Error(codes.PermissionDenied, "agent credentials revoked")
			}
		case m := <-inbox:
			if err := contracts.ValidateEnvelope(*m); err != nil {
				sess.send(protoErr("PROTOCOL", err.Error(), false))
				return status.Error(codes.InvalidArgument, err.Error())
			}
			if err := a.handleMessage(ctx, sess, m); err != nil {
				return err
			}
		}
	}
}

func (a *AgentService) handleMessage(ctx context.Context, sess *agentSession, m *contracts.MessageEnvelope) error {
	switch m.Type {
	case contracts.MsgEventBatch:
		b := m.EventBatch
		if len(b.Events) > MaxBatchEvents {
			sess.send(protoErr("BATCH_TOO_LARGE", fmt.Sprintf("at most %d events per batch", MaxBatchEvents), false))
			return status.Error(codes.InvalidArgument, "batch too large")
		}
		res, err := a.store.IngestBatch(ctx, sess.orgID, sess.agentID, b)
		if err != nil {
			a.log.Error("ingest failed; batch not acknowledged", "agent_id", sess.agentID, "err", err)
			sess.send(protoErr("INGEST_UNAVAILABLE", "batch not persisted; resend after reconnect", true))
			return status.Error(codes.Unavailable, "ingest failed")
		}
		// Acknowledge only after COMMIT.
		out := envelope(contracts.MsgEventAck)
		out.EventAck = &contracts.EventAck{BatchID: b.BatchID, AckedThroughSeq: b.LastSeq, Inserted: res.Inserted, Duplicates: res.Duplicates, Quarantined: res.Quarantined}
		sess.send(out)
		if res.Inserted > 0 && a.onIngest != nil {
			a.onIngest()
		}
	case contracts.MsgHeartbeat:
		hb := m.Heartbeat
		if hb.AgentID != sess.agentID || hb.OrgID != sess.orgID {
			sess.send(protoErr("IDENTITY_MISMATCH", "heartbeat identity mismatch", false))
			return status.Error(codes.PermissionDenied, "heartbeat identity mismatch")
		}
		if err := a.store.RecordHeartbeat(ctx, sess.orgID, sess.agentID, hb); err != nil {
			a.log.Warn("record heartbeat", "err", err)
		}
	case contracts.MsgPolicyAck:
		pa := m.PolicyAck
		if pa.State != contracts.PolicyApplied && pa.State != contracts.PolicyFailed {
			sess.send(protoErr("PROTOCOL", "policy ack state must be APPLIED or FAILED", false))
			return status.Error(codes.InvalidArgument, "invalid policy ack")
		}
		st, err := a.store.PolicyState(ctx, sess.orgID, sess.agentID)
		if err != nil {
			return status.Error(codes.Unavailable, "policy state")
		}
		if pa.PolicyID != st.Delivered.PolicyID || pa.Version != st.Delivered.Version {
			a.log.Warn("ignoring policy ack for an undelivered policy", "agent_id", sess.agentID, "ack", pa.PolicyID, "version", pa.Version)
			return nil
		}
		if err := a.store.RecordPolicyAck(ctx, sess.orgID, sess.agentID, pa); err != nil {
			return status.Error(codes.Unavailable, "record policy ack")
		}
		a.log.Info("policy ack", "agent_id", sess.agentID, "policy", pa.PolicyID, "version", pa.Version, "state", pa.State, "error", pa.Error)
	default:
		sess.send(protoErr("PROTOCOL", "unexpected message type "+string(m.Type), false))
		return status.Error(codes.InvalidArgument, "unexpected message type")
	}
	return nil
}

// DeliverPolicy signs and sends the desired policy if the agent has not applied it yet.
func (a *AgentService) DeliverPolicy(ctx context.Context, sess *agentSession) {
	st, err := a.store.PolicyState(ctx, sess.orgID, sess.agentID)
	if err != nil || st.Desired.IsZero() || st.Desired == st.Applied {
		return
	}
	sess.mu.Lock()
	if sess.deliveredThisSession == st.Desired {
		sess.mu.Unlock()
		return
	}
	sess.deliveredThisSession = st.Desired
	sess.mu.Unlock()
	p, err := a.store.GetPolicy(ctx, sess.orgID, st.Desired)
	if err != nil {
		a.log.Error("load desired policy", "err", err)
		return
	}
	d := contracts.PolicyDelivery{Policy: p, TargetAgentID: sess.agentID, TargetOrgID: sess.orgID, IssuedAt: time.Now().UTC(), DeliveryID: uuid.NewString()}
	sp, err := contracts.SignPolicyDelivery(d, a.pki.PolicyKey)
	if err != nil {
		a.log.Error("sign policy", "err", err)
		return
	}
	if err := a.store.MarkPolicyDelivered(ctx, sess.orgID, sess.agentID, st.Desired, d.DeliveryID); err != nil {
		a.log.Error("mark delivered", "err", err)
		return
	}
	env := envelope(contracts.MsgPolicy)
	env.Policy = &sp
	sess.send(env)
}

// PushPolicyTo delivers desired policies to connected target agents.
func (a *AgentService) PushPolicyTo(ctx context.Context, orgID string, agentIDs []string) {
	for _, id := range agentIDs {
		a.mu.Lock()
		s := a.sessions[id]
		a.mu.Unlock()
		if s != nil && s.orgID == orgID {
			a.DeliverPolicy(ctx, s)
		}
	}
}
