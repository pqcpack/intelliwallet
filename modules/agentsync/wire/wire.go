// Package wire defines the fswatch agent <-> server gRPC protocol. It uses a hand-written
// grpc.ServiceDesc and a JSON codec carrying the authoritative contracts types, so there is no
// second (protobuf) definition of Event, MonitoringPolicy, etc. See docs/adr/0001.
package wire

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/fswatch-agent/contracts"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/encoding"
	"google.golang.org/grpc/peer"
)

// ServiceName is the versioned gRPC service name.
const ServiceName = "fswatch.agent.v1.AgentService"

// Fully qualified method names.
const (
	MethodEnroll  = "/" + ServiceName + "/Enroll"
	MethodRenew   = "/" + ServiceName + "/Renew"
	MethodConnect = "/" + ServiceName + "/Connect"
)

// MaxMessageBytes bounds a single protocol message (an event batch) on both sides.
const MaxMessageBytes = 16 << 20

// Codec is the JSON gRPC codec. Its content-subtype is "fswatch-json".
type Codec struct{}

// Name returns the codec content-subtype.
func (Codec) Name() string { return "fswatch-json" }

// Marshal encodes v as JSON.
func (Codec) Marshal(v any) ([]byte, error) { return json.Marshal(v) }

// Unmarshal decodes JSON into v.
func (Codec) Unmarshal(data []byte, v any) error { return json.Unmarshal(data, v) }

func init() { encoding.RegisterCodec(Codec{}) }

// ConnectStream is the server side of the bidirectional agent stream.
type ConnectStream interface {
	Context() context.Context
	Send(*contracts.MessageEnvelope) error
	Recv() (*contracts.MessageEnvelope, error)
}

// AgentServiceServer is implemented by fswatch-server.
type AgentServiceServer interface {
	Enroll(ctx context.Context, req *contracts.EnrollRequest) (*contracts.EnrollResponse, error)
	Renew(ctx context.Context, req *contracts.RenewRequest) (*contracts.EnrollResponse, error)
	Connect(stream ConnectStream) error
}

type serverStream struct{ grpc.ServerStream }

func (s serverStream) Send(m *contracts.MessageEnvelope) error { return s.ServerStream.SendMsg(m) }
func (s serverStream) Recv() (*contracts.MessageEnvelope, error) {
	m := new(contracts.MessageEnvelope)
	if err := s.ServerStream.RecvMsg(m); err != nil {
		return nil, err
	}
	return m, nil
}

func enrollHandler(srv any, ctx context.Context, dec func(any) error, interceptor grpc.UnaryServerInterceptor) (any, error) {
	in := new(contracts.EnrollRequest)
	if err := dec(in); err != nil {
		return nil, err
	}
	call := func(ctx context.Context, req any) (any, error) {
		return srv.(AgentServiceServer).Enroll(ctx, req.(*contracts.EnrollRequest))
	}
	if interceptor == nil {
		return call(ctx, in)
	}
	return interceptor(ctx, in, &grpc.UnaryServerInfo{Server: srv, FullMethod: MethodEnroll}, call)
}

func renewHandler(srv any, ctx context.Context, dec func(any) error, interceptor grpc.UnaryServerInterceptor) (any, error) {
	in := new(contracts.RenewRequest)
	if err := dec(in); err != nil {
		return nil, err
	}
	call := func(ctx context.Context, req any) (any, error) {
		return srv.(AgentServiceServer).Renew(ctx, req.(*contracts.RenewRequest))
	}
	if interceptor == nil {
		return call(ctx, in)
	}
	return interceptor(ctx, in, &grpc.UnaryServerInfo{Server: srv, FullMethod: MethodRenew}, call)
}

func connectHandler(srv any, stream grpc.ServerStream) error {
	return srv.(AgentServiceServer).Connect(serverStream{stream})
}

// ServiceDesc is the hand-written gRPC service descriptor.
var ServiceDesc = grpc.ServiceDesc{
	ServiceName: ServiceName,
	HandlerType: (*AgentServiceServer)(nil),
	Methods: []grpc.MethodDesc{
		{MethodName: "Enroll", Handler: enrollHandler},
		{MethodName: "Renew", Handler: renewHandler},
	},
	Streams: []grpc.StreamDesc{
		{StreamName: "Connect", Handler: connectHandler, ServerStreams: true, ClientStreams: true},
	},
	Metadata: "fswatch/agent/v1 (JSON codec, see docs/adr/0001)",
}

// RegisterAgentService registers impl on s.
func RegisterAgentService(s *grpc.Server, impl AgentServiceServer) {
	s.RegisterService(&ServiceDesc, impl)
}

// ServerOptions returns the codec and size options every fswatch gRPC server must use.
func ServerOptions() []grpc.ServerOption {
	return []grpc.ServerOption{
		grpc.ForceServerCodec(Codec{}),
		grpc.MaxRecvMsgSize(MaxMessageBytes),
		grpc.MaxSendMsgSize(MaxMessageBytes),
	}
}

// Client is the agent-side protocol client.
type Client struct{ cc grpc.ClientConnInterface }

// NewClient wraps a connection.
func NewClient(cc grpc.ClientConnInterface) *Client { return &Client{cc: cc} }

func callOpts() []grpc.CallOption {
	return []grpc.CallOption{
		grpc.ForceCodec(Codec{}),
		grpc.MaxCallRecvMsgSize(MaxMessageBytes),
		grpc.MaxCallSendMsgSize(MaxMessageBytes),
	}
}

// Enroll performs one-time enrollment (server-authenticated TLS, no client certificate yet).
func (c *Client) Enroll(ctx context.Context, req *contracts.EnrollRequest) (*contracts.EnrollResponse, error) {
	out := new(contracts.EnrollResponse)
	if err := c.cc.Invoke(ctx, MethodEnroll, req, out, callOpts()...); err != nil {
		return nil, err
	}
	return out, nil
}

// Renew rotates the client certificate over an authenticated mTLS connection.
func (c *Client) Renew(ctx context.Context, req *contracts.RenewRequest) (*contracts.EnrollResponse, error) {
	out := new(contracts.EnrollResponse)
	if err := c.cc.Invoke(ctx, MethodRenew, req, out, callOpts()...); err != nil {
		return nil, err
	}
	return out, nil
}

// ClientStream is the agent side of the bidirectional stream.
type ClientStream struct{ grpc.ClientStream }

// Send sends one envelope (not safe for concurrent use).
func (s ClientStream) Send(m *contracts.MessageEnvelope) error { return s.ClientStream.SendMsg(m) }

// Recv receives one envelope.
func (s ClientStream) Recv() (*contracts.MessageEnvelope, error) {
	m := new(contracts.MessageEnvelope)
	if err := s.ClientStream.RecvMsg(m); err != nil {
		return nil, err
	}
	return m, nil
}

// Connect opens the bidirectional sync stream.
func (c *Client) Connect(ctx context.Context) (ClientStream, error) {
	st, err := c.cc.NewStream(ctx, &ServiceDesc.Streams[0], MethodConnect, callOpts()...)
	if err != nil {
		return ClientStream{}, err
	}
	return ClientStream{st}, nil
}

// PeerIdentity is the authenticated agent identity taken from a verified client certificate.
type PeerIdentity struct {
	OrgID      string
	AgentID    string
	CertSerial string
	Cert       *x509.Certificate
}

// ErrNoClientCertificate is returned when the peer presented no verified client certificate.
var ErrNoClientCertificate = errors.New("no verified client certificate")

// PeerIdentityFromContext extracts the org/agent identity from the verified mTLS chain.
// Only certificates that chained to the server CA during the TLS handshake are considered.
func PeerIdentityFromContext(ctx context.Context) (PeerIdentity, error) {
	p, ok := peer.FromContext(ctx)
	if !ok || p.AuthInfo == nil {
		return PeerIdentity{}, ErrNoClientCertificate
	}
	ti, ok := p.AuthInfo.(credentials.TLSInfo)
	if !ok {
		return PeerIdentity{}, ErrNoClientCertificate
	}
	return identityFromState(ti.State)
}

func identityFromState(st tls.ConnectionState) (PeerIdentity, error) {
	if len(st.VerifiedChains) == 0 || len(st.VerifiedChains[0]) == 0 {
		return PeerIdentity{}, ErrNoClientCertificate
	}
	leaf := st.VerifiedChains[0][0]
	if len(leaf.URIs) != 1 {
		return PeerIdentity{}, fmt.Errorf("client certificate must carry exactly one fswatch identity URI, got %d", len(leaf.URIs))
	}
	org, agent, err := contracts.ParseCertificateURI(leaf.URIs[0].String())
	if err != nil {
		return PeerIdentity{}, err
	}
	if leaf.Subject.CommonName != agent {
		return PeerIdentity{}, fmt.Errorf("certificate CN %q does not match identity URI agent %q", leaf.Subject.CommonName, agent)
	}
	return PeerIdentity{OrgID: org, AgentID: agent, CertSerial: leaf.SerialNumber.Text(16), Cert: leaf}, nil
}
