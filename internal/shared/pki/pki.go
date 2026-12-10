// Package pki is the tunnel PKI: an internal CA that issues server certificates to
// edges and short-lived client certificates to agents.
//
// Design rules (see docs/tunnel-protocol.md):
//   - A tunnel's identity is a URI SAN, spiffe://zt-edge/tunnel/<id>, decided by the
//     CA at signing time. A CSR cannot request a name or identity: only its public key
//     is used, so an agent can never claim to be a different tunnel.
//   - Agents generate their own key pair; the private key never leaves the agent.
//   - Client certificates are short-lived (default 24h, hard cap 7d).
//   - Client and server certificates carry different extended key usages, so one
//     cannot be presented as the other.
package pki

import (
	"crypto/ecdsa"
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
	"regexp"
	"strings"
	"time"
)

const (
	trustDomain      = "zt-edge"
	tunnelPathPrefix = "/tunnel/"

	// clockSkew backdates NotBefore so a host with a slightly slow clock still accepts a fresh cert.
	clockSkew = 5 * time.Minute

	// MaxClientValidity is the longest lifetime the CA will give an agent certificate.
	MaxClientValidity = 7 * 24 * time.Hour
)

var tunnelIDRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$`)

// ValidTunnelID reports whether id is acceptable as a tunnel identity. The control plane API,
// the database constraint and the CA all use this one definition.
func ValidTunnelID(id string) bool { return tunnelIDRe.MatchString(id) }

type CA struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
}

func newSerial() (*big.Int, error) {
	return rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
}

func NewCA(commonName string, validity time.Duration) (*CA, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	serial, err := newSerial()
	if err != nil {
		return nil, err
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: commonName},
		NotBefore:             now.Add(-clockSkew),
		NotAfter:              now.Add(validity),
		IsCA:                  true,
		BasicConstraintsValid: true,
		MaxPathLen:            0,
		MaxPathLenZero:        true, // may sign leaf certificates only, never sub-CAs
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, err
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	return &CA{cert: cert, key: key}, nil
}

// Pool returns a pool containing only this CA, for pinning on either side of the tunnel.
func (ca *CA) Pool() *x509.CertPool {
	p := x509.NewCertPool()
	p.AddCert(ca.cert)
	return p
}

func (ca *CA) CertPEM() []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ca.cert.Raw})
}

// IssueServer issues the edge's tunnel-listener certificate (server auth only).
func (ca *CA) IssueServer(dnsNames []string, ips []net.IP, validity time.Duration) (tls.Certificate, error) {
	if len(dnsNames) == 0 && len(ips) == 0 {
		return tls.Certificate{}, errors.New("pki: a server certificate needs at least one DNS name or IP")
	}
	if validity <= 0 {
		return tls.Certificate{}, errors.New("pki: validity must be positive")
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, err
	}
	serial, err := newSerial()
	if err != nil {
		return tls.Certificate{}, err
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: "zt-edge"},
		NotBefore:             now.Add(-clockSkew),
		NotAfter:              now.Add(validity),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		DNSNames:              dnsNames,
		IPAddresses:           ips,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.cert, &key.PublicKey, ca.key)
	if err != nil {
		return tls.Certificate{}, err
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, nil
}

// NewKeyAndCSR is what an agent runs locally. The CSR carries only the public key
// (the CA ignores any names in it); the private key stays on the agent.
func NewKeyAndCSR() (*ecdsa.PrivateKey, []byte, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	csr, err := x509.CreateCertificateRequest(rand.Reader,
		&x509.CertificateRequest{Subject: pkix.Name{CommonName: "zt-agent"}}, key)
	if err != nil {
		return nil, nil, err
	}
	return key, csr, nil
}

// SignClientCSR issues an agent certificate. Identity, key usage and lifetime are
// decided HERE; nothing but the public key is taken from the request.
func (ca *CA) SignClientCSR(csrDER []byte, tunnelID string, notBefore, notAfter time.Time) ([]byte, error) {
	if !tunnelIDRe.MatchString(tunnelID) {
		return nil, errors.New("pki: invalid tunnel id")
	}
	if !notAfter.After(notBefore) || notAfter.Sub(notBefore) > MaxClientValidity+clockSkew {
		return nil, fmt.Errorf("pki: client certificate lifetime must be positive and at most %s", MaxClientValidity)
	}
	csr, err := x509.ParseCertificateRequest(csrDER)
	if err != nil {
		return nil, fmt.Errorf("pki: bad CSR: %w", err)
	}
	if err := csr.CheckSignature(); err != nil { // proves the requester holds the private key
		return nil, fmt.Errorf("pki: CSR signature invalid: %w", err)
	}
	pub, ok := csr.PublicKey.(*ecdsa.PublicKey)
	if !ok || pub.Curve != elliptic.P256() {
		return nil, errors.New("pki: only ECDSA P-256 keys are accepted")
	}
	serial, err := newSerial()
	if err != nil {
		return nil, err
	}
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: "zt-agent"},
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		BasicConstraintsValid: true,
		URIs:                  []*url.URL{tunnelURI(tunnelID)},
	}
	return x509.CreateCertificate(rand.Reader, tmpl, ca.cert, pub, ca.key)
}

// IssueClient generates a key and certificate in one step. Convenient for tests and
// the prototype; production agents use NewKeyAndCSR + SignClientCSR so the key never travels.
func (ca *CA) IssueClient(tunnelID string, validity time.Duration) (tls.Certificate, error) {
	now := time.Now()
	return ca.IssueClientWindow(tunnelID, now.Add(-clockSkew), now.Add(validity))
}

// IssueClientWindow is IssueClient with an explicit validity window (used to test expiry).
func (ca *CA) IssueClientWindow(tunnelID string, notBefore, notAfter time.Time) (tls.Certificate, error) {
	key, csr, err := NewKeyAndCSR()
	if err != nil {
		return tls.Certificate{}, err
	}
	der, err := ca.SignClientCSR(csr, tunnelID, notBefore, notAfter)
	if err != nil {
		return tls.Certificate{}, err
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, nil
}

func tunnelURI(id string) *url.URL {
	return &url.URL{Scheme: "spiffe", Host: trustDomain, Path: tunnelPathPrefix + id}
}

// TunnelIDFromCert extracts the tunnel identity from a verified peer certificate.
// It is strict on purpose: exactly one URI SAN, our scheme and trust domain, a
// well-formed id, and nothing extra in the URI.
func TunnelIDFromCert(c *x509.Certificate) (string, error) {
	if c == nil {
		return "", errors.New("pki: no certificate")
	}
	if len(c.URIs) != 1 {
		return "", fmt.Errorf("pki: expected exactly one URI SAN, found %d", len(c.URIs))
	}
	u := c.URIs[0]
	if u.Scheme != "spiffe" || u.Host != trustDomain || u.User != nil ||
		u.RawQuery != "" || u.Fragment != "" || !strings.HasPrefix(u.Path, tunnelPathPrefix) {
		return "", errors.New("pki: URI SAN is not a zt-edge tunnel identity")
	}
	id := strings.TrimPrefix(u.Path, tunnelPathPrefix)
	if !tunnelIDRe.MatchString(id) {
		return "", errors.New("pki: malformed tunnel id")
	}
	return id, nil
}
