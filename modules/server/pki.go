package server

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"time"

	"github.com/fswatch-agent/contracts"
)

// PKI holds the server CA, the server TLS certificate and the policy signing key. Private keys are
// stored with owner-only permissions in a directory that should be kept separate from database
// backups (see docs/SERVER-OPERATIONS.md).
type PKI struct {
	CACert            *x509.Certificate
	CAKey             crypto.Signer
	CAPEM             []byte
	ServerCert        tls.Certificate
	PolicyKey         ed25519.PrivateKey
	PolicyPub         ed25519.PublicKey
	AgentCertValidity time.Duration
}

const (
	pkiCACert     = "ca.crt"
	pkiCAKey      = "ca.key"
	pkiServerCert = "server.crt"
	pkiServerKey  = "server.key"
	pkiPolicyKey  = "policy-signing.key"
)

// DefaultAgentCertValidity is the lifetime of agent client certificates (agents rotate before expiry).
const DefaultAgentCertValidity = 90 * 24 * time.Hour

// InitPKI creates a CA, a server certificate for hosts, and a policy signing key in dir.
// It refuses to overwrite an existing CA so agent identities are never silently invalidated.
func InitPKI(dir string, hosts []string) error {
	if _, err := os.Stat(filepath.Join(dir, pkiCAKey)); err == nil {
		return fmt.Errorf("PKI already initialized in %s (refusing to overwrite the CA)", dir)
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	now := time.Now().UTC()
	caKey, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		return err
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          randomSerial(),
		Subject:               pkix.Name{CommonName: "fswatch-server CA", Organization: []string{"fswatch"}},
		NotBefore:             now.Add(-5 * time.Minute),
		NotAfter:              now.AddDate(10, 0, 0),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLenZero:        true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		return err
	}
	caCert, _ := x509.ParseCertificate(caDER)
	if err := writePEM(filepath.Join(dir, pkiCACert), "CERTIFICATE", caDER, 0o644); err != nil {
		return err
	}
	caKeyDER, _ := x509.MarshalPKCS8PrivateKey(caKey)
	if err := writePEM(filepath.Join(dir, pkiCAKey), "PRIVATE KEY", caKeyDER, 0o600); err != nil {
		return err
	}
	if err := issueServerCert(dir, caCert, caKey, hosts); err != nil {
		return err
	}
	_, polPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	polDER, _ := x509.MarshalPKCS8PrivateKey(polPriv)
	return writePEM(filepath.Join(dir, pkiPolicyKey), "PRIVATE KEY", polDER, 0o600)
}

func issueServerCert(dir string, caCert *x509.Certificate, caKey crypto.Signer, hosts []string) error {
	if len(hosts) == 0 {
		hosts = []string{"localhost", "127.0.0.1"}
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	now := time.Now().UTC()
	tmpl := &x509.Certificate{
		SerialNumber: randomSerial(),
		Subject:      pkix.Name{CommonName: hosts[0], Organization: []string{"fswatch-server"}},
		NotBefore:    now.Add(-5 * time.Minute),
		NotAfter:     now.AddDate(2, 0, 0),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	for _, h := range hosts {
		if ip := net.ParseIP(h); ip != nil {
			tmpl.IPAddresses = append(tmpl.IPAddresses, ip)
		} else {
			tmpl.DNSNames = append(tmpl.DNSNames, h)
		}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, caCert, &key.PublicKey, caKey)
	if err != nil {
		return err
	}
	if err := writePEM(filepath.Join(dir, pkiServerCert), "CERTIFICATE", der, 0o644); err != nil {
		return err
	}
	keyDER, _ := x509.MarshalPKCS8PrivateKey(key)
	return writePEM(filepath.Join(dir, pkiServerKey), "PRIVATE KEY", keyDER, 0o600)
}

// LoadPKI loads PKI material from dir, refusing private keys readable by group/others.
func LoadPKI(dir string) (*PKI, error) {
	for _, f := range []string{pkiCAKey, pkiServerKey, pkiPolicyKey} {
		st, err := os.Stat(filepath.Join(dir, f))
		if err != nil {
			return nil, fmt.Errorf("PKI file %s: %w (run 'fswatch-server init-pki')", f, err)
		}
		if st.Mode().Perm()&0o077 != 0 {
			return nil, fmt.Errorf("private key %s must not be accessible by group/others (mode %v)", f, st.Mode().Perm())
		}
	}
	caPEM, err := os.ReadFile(filepath.Join(dir, pkiCACert))
	if err != nil {
		return nil, err
	}
	caBlock, _ := pem.Decode(caPEM)
	if caBlock == nil {
		return nil, errors.New("invalid CA certificate PEM")
	}
	caCert, err := x509.ParseCertificate(caBlock.Bytes)
	if err != nil {
		return nil, err
	}
	caKeyAny, err := readPKCS8(filepath.Join(dir, pkiCAKey))
	if err != nil {
		return nil, err
	}
	caKey, ok := caKeyAny.(crypto.Signer)
	if !ok {
		return nil, errors.New("CA key is not a signer")
	}
	srv, err := tls.LoadX509KeyPair(filepath.Join(dir, pkiServerCert), filepath.Join(dir, pkiServerKey))
	if err != nil {
		return nil, err
	}
	polAny, err := readPKCS8(filepath.Join(dir, pkiPolicyKey))
	if err != nil {
		return nil, err
	}
	pol, ok := polAny.(ed25519.PrivateKey)
	if !ok {
		return nil, errors.New("policy signing key is not Ed25519")
	}
	return &PKI{
		CACert: caCert, CAKey: caKey, CAPEM: caPEM, ServerCert: srv,
		PolicyKey: pol, PolicyPub: pol.Public().(ed25519.PublicKey), AgentCertValidity: DefaultAgentCertValidity,
	}, nil
}

// ServerTLSConfig requires TLS 1.3 and verifies client certificates when presented. Enrollment
// is the only RPC allowed without one; every other RPC checks the verified identity explicitly.
func (p *PKI) ServerTLSConfig() *tls.Config {
	pool := x509.NewCertPool()
	pool.AddCert(p.CACert)
	return &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{p.ServerCert},
		ClientCAs:    pool,
		ClientAuth:   tls.VerifyClientCertIfGiven,
	}
}

// HTTPSConfig is the TLS configuration for the administration API (no client certificates).
func (p *PKI) HTTPSConfig() *tls.Config {
	return &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{p.ServerCert}}
}

// IssuedCert describes a newly issued agent certificate.
type IssuedCert struct {
	PEM       string
	Serial    string
	NotBefore time.Time
	NotAfter  time.Time
}

// IssueAgentCert signs a client certificate binding the CSR key to (org, agent).
func (p *PKI) IssueAgentCert(csrPEM, orgID, agentID string) (IssuedCert, error) {
	blk, _ := pem.Decode([]byte(csrPEM))
	if blk == nil || blk.Type != "CERTIFICATE REQUEST" {
		return IssuedCert{}, errors.New("invalid CSR PEM")
	}
	csr, err := x509.ParseCertificateRequest(blk.Bytes)
	if err != nil {
		return IssuedCert{}, fmt.Errorf("parse CSR: %w", err)
	}
	if err := csr.CheckSignature(); err != nil {
		return IssuedCert{}, fmt.Errorf("CSR signature: %w", err)
	}
	if csr.Subject.CommonName != agentID {
		return IssuedCert{}, fmt.Errorf("CSR common name %q does not match agent id %q", csr.Subject.CommonName, agentID)
	}
	switch k := csr.PublicKey.(type) {
	case *ecdsa.PublicKey:
		if k.Curve.Params().BitSize < 256 {
			return IssuedCert{}, errors.New("ECDSA key too small")
		}
	case ed25519.PublicKey:
	default:
		return IssuedCert{}, errors.New("unsupported agent key type (use ECDSA P-256+ or Ed25519)")
	}
	u, err := url.Parse(contracts.CertificateURI(orgID, agentID))
	if err != nil {
		return IssuedCert{}, err
	}
	now := time.Now().UTC()
	validity := p.AgentCertValidity
	if validity <= 0 {
		validity = DefaultAgentCertValidity
	}
	tmpl := &x509.Certificate{
		SerialNumber: randomSerial(),
		Subject:      pkix.Name{CommonName: agentID, Organization: []string{orgID}},
		URIs:         []*url.URL{u},
		NotBefore:    now.Add(-5 * time.Minute),
		NotAfter:     now.Add(validity),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, p.CACert, csr.PublicKey, p.CAKey)
	if err != nil {
		return IssuedCert{}, err
	}
	return IssuedCert{
		PEM:       string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})),
		Serial:    tmpl.SerialNumber.Text(16),
		NotBefore: tmpl.NotBefore, NotAfter: tmpl.NotAfter,
	}, nil
}

func randomSerial() *big.Int {
	n, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	if err != nil {
		panic(err)
	}
	return n.Add(n, big.NewInt(1))
}

func writePEM(path, typ string, der []byte, perm os.FileMode) error {
	return os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: typ, Bytes: der}), perm)
}

func readPKCS8(path string) (any, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	blk, _ := pem.Decode(raw)
	if blk == nil {
		return nil, fmt.Errorf("invalid PEM in %s", path)
	}
	return x509.ParsePKCS8PrivateKey(blk.Bytes)
}
