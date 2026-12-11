package agentsync

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/fswatch-agent/contracts"
	"github.com/google/uuid"
)

// Identity is this agent's enrolled identity. The private key never leaves the agent; it is
// generated locally and only a CSR is sent to the server.
type Identity struct {
	AgentID         string            `json:"agent_id"`
	OrgID           string            `json:"org_id"`
	PolicyPublicKey ed25519.PublicKey `json:"policy_public_key"`
	PolicyKeyID     string            `json:"policy_key_id"`
	CertNotAfter    time.Time         `json:"cert_not_after"`
	EnrolledAt      time.Time         `json:"enrolled_at"`

	certPEM []byte
	keyPEM  []byte
	caPEM   []byte // server CA used to authenticate the server
}

const (
	identityFile = "identity.json"
	certFile     = "agent.crt"
	keyFile      = "agent.key"
	serverCAFile = "server-ca.crt"
	agentIDFile  = "agent-id"
)

var validAgentID = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]{7,63}$`)

// ValidAgentID reports whether id is an acceptable agent identifier.
func ValidAgentID(id string) bool { return validAgentID.MatchString(id) }

// ErrNotEnrolled is returned when no enrolled identity exists in the sync state directory.
var ErrNotEnrolled = errors.New("agent is not enrolled with a fswatch-server")

// LoadIdentity reads an enrolled identity from dir.
func LoadIdentity(dir string) (*Identity, error) {
	raw, err := os.ReadFile(filepath.Join(dir, identityFile))
	if errors.Is(err, os.ErrNotExist) {
		return nil, ErrNotEnrolled
	}
	if err != nil {
		return nil, err
	}
	var id Identity
	if err := json.Unmarshal(raw, &id); err != nil {
		return nil, fmt.Errorf("decode %s: %w", identityFile, err)
	}
	if id.certPEM, err = os.ReadFile(filepath.Join(dir, certFile)); err != nil {
		return nil, fmt.Errorf("read agent certificate: %w", err)
	}
	if id.keyPEM, err = os.ReadFile(filepath.Join(dir, keyFile)); err != nil {
		return nil, fmt.Errorf("read agent key: %w", err)
	}
	if id.caPEM, err = os.ReadFile(filepath.Join(dir, serverCAFile)); err != nil {
		return nil, fmt.Errorf("read pinned server CA: %w", err)
	}
	if len(id.PolicyPublicKey) != ed25519.PublicKeySize {
		return nil, errors.New("identity has no valid pinned policy signing key")
	}
	return &id, nil
}

// TLSCertificate returns the agent client certificate.
func (id *Identity) TLSCertificate() (tls.Certificate, error) {
	return tls.X509KeyPair(id.certPEM, id.keyPEM)
}

// ServerCAPool returns the pinned server CA pool.
func (id *Identity) ServerCAPool() (*x509.CertPool, error) {
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(id.caPEM) {
		return nil, errors.New("pinned server CA contains no certificates")
	}
	return pool, nil
}

// stableAgentID returns the persisted pre-enrollment agent id, creating one if needed, so that
// retries after a failed enrollment keep the same identity.
func stableAgentID(dir string) (string, error) {
	p := filepath.Join(dir, agentIDFile)
	if raw, err := os.ReadFile(p); err == nil {
		id := strings.TrimSpace(string(raw))
		if ValidAgentID(id) {
			return id, nil
		}
		return "", fmt.Errorf("invalid persisted agent id in %s", p)
	}
	id := uuid.NewString()
	if err := writeFileAtomic(p, []byte(id+"\n"), 0o600); err != nil {
		return "", err
	}
	return id, nil
}

// generateKeyAndCSR creates a fresh ECDSA P-256 key and a CSR whose CN is the agent id.
func generateKeyAndCSR(agentID string) (keyPEM, csrPEM []byte, err error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	der, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return nil, nil, err
	}
	csrDER, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject: pkix.Name{CommonName: agentID},
	}, key)
	if err != nil {
		return nil, nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der}),
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csrDER}), nil
}

// saveIdentity atomically persists the enrolled identity with owner-only permissions.
func saveIdentity(dir string, id *Identity) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	if err := writeFileAtomic(filepath.Join(dir, keyFile), id.keyPEM, 0o600); err != nil {
		return err
	}
	if err := writeFileAtomic(filepath.Join(dir, certFile), id.certPEM, 0o600); err != nil {
		return err
	}
	if err := writeFileAtomic(filepath.Join(dir, serverCAFile), id.caPEM, 0o600); err != nil {
		return err
	}
	raw, err := json.MarshalIndent(id, "", "  ")
	if err != nil {
		return err
	}
	// identity.json is written last: its presence marks a complete enrollment.
	return writeFileAtomic(filepath.Join(dir, identityFile), raw, 0o600)
}

func identityFromEnrollment(resp *contracts.EnrollResponse, keyPEM, serverCA []byte, expectAgentID string) (*Identity, error) {
	if resp.AgentID != expectAgentID {
		return nil, fmt.Errorf("server issued certificate for agent %q, expected %q", resp.AgentID, expectAgentID)
	}
	if len(resp.PolicyPublicKey) != ed25519.PublicKeySize {
		return nil, errors.New("server returned no valid policy signing key")
	}
	if contracts.PolicyKeyID(resp.PolicyPublicKey) != resp.PolicyKeyID {
		return nil, errors.New("server policy key id does not match key")
	}
	// Verify the returned certificate matches our key and identity before trusting it.
	pair, err := tls.X509KeyPair([]byte(resp.CertificatePEM), keyPEM)
	if err != nil {
		return nil, fmt.Errorf("issued certificate does not match local key: %w", err)
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		return nil, err
	}
	if len(leaf.URIs) != 1 || leaf.URIs[0].String() != contracts.CertificateURI(resp.OrgID, resp.AgentID) {
		return nil, errors.New("issued certificate does not carry the expected identity URI")
	}
	return &Identity{
		AgentID:         resp.AgentID,
		OrgID:           resp.OrgID,
		PolicyPublicKey: resp.PolicyPublicKey,
		PolicyKeyID:     resp.PolicyKeyID,
		CertNotAfter:    leaf.NotAfter,
		EnrolledAt:      time.Now().UTC(),
		certPEM:         []byte(resp.CertificatePEM),
		keyPEM:          keyPEM,
		caPEM:           serverCA,
	}, nil
}

func writeFileAtomic(path string, data []byte, perm os.FileMode) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".tmp-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer func() { _ = os.Remove(tmpName) }()
	if err := tmp.Chmod(perm); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmpName, path)
}
