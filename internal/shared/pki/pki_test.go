package pki

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"net/url"
	"strings"
	"testing"
	"time"
)

func leaf(t *testing.T, c tls.Certificate) *x509.Certificate {
	t.Helper()
	cert, err := x509.ParseCertificate(c.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	return cert
}

func newTestCA(t *testing.T) *CA {
	t.Helper()
	ca, err := NewCA("test-ca", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	return ca
}

func TestIssuedClientIdentityRoundTrips(t *testing.T) {
	ca := newTestCA(t)
	c, err := ca.IssueClient("tun-1", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	got, err := TunnelIDFromCert(leaf(t, c))
	if err != nil || got != "tun-1" {
		t.Fatalf("identity = %q, %v", got, err)
	}
	if _, err := leaf(t, c).Verify(x509.VerifyOptions{
		Roots: ca.Pool(), KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}); err != nil {
		t.Fatalf("issued cert does not verify against its CA: %v", err)
	}
}

// The CA decides identity. Names or URIs requested in a CSR must be ignored.
func TestCSRIdentityIsAssignedByCA(t *testing.T) {
	ca := newTestCA(t)
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	admin, _ := url.Parse("spiffe://zt-edge/tunnel/admin")
	csr, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject:  pkix.Name{CommonName: "i-am-admin"},
		DNSNames: []string{"edge.example.com"},
		URIs:     []*url.URL{admin},
	}, key)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	der, err := ca.SignClientCSR(csr, "tun-9", now.Add(-time.Minute), now.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	if id, err := TunnelIDFromCert(cert); err != nil || id != "tun-9" {
		t.Fatalf("identity should be CA-assigned tun-9, got %q, %v", id, err)
	}
	if len(cert.DNSNames) != 0 || len(cert.URIs) != 1 || cert.Subject.CommonName != "zt-agent" {
		t.Fatalf("CSR-requested names leaked into the certificate: dns=%v uris=%v cn=%q",
			cert.DNSNames, cert.URIs, cert.Subject.CommonName)
	}
}

func TestTamperedCSRIsRejected(t *testing.T) {
	ca := newTestCA(t)
	_, csr, err := NewKeyAndCSR()
	if err != nil {
		t.Fatal(err)
	}
	csr[len(csr)-1] ^= 0xFF // corrupt the signature
	now := time.Now()
	if _, err := ca.SignClientCSR(csr, "tun-1", now, now.Add(time.Hour)); err == nil {
		t.Fatal("a CSR with an invalid signature was signed")
	}
}

func TestInvalidTunnelIDsAreRejected(t *testing.T) {
	ca := newTestCA(t)
	for _, id := range []string{"", "a/b", "..", "a b", "-leading-dash", strings.Repeat("a", 65), "tun?x=1", "tun#frag"} {
		if _, err := ca.IssueClient(id, time.Hour); err == nil {
			t.Errorf("tunnel id %q was accepted", id)
		}
	}
}

func TestMaxClientValidityIsEnforced(t *testing.T) {
	ca := newTestCA(t)
	if _, err := ca.IssueClient("tun-1", 8*24*time.Hour); err == nil {
		t.Fatal("an 8-day client certificate was issued")
	}
	if _, err := ca.IssueClient("tun-1", MaxClientValidity); err != nil {
		t.Fatalf("a certificate at the cap should be allowed: %v", err)
	}
}

func TestServerCertificateIsNotAClientCertificate(t *testing.T) {
	ca := newTestCA(t)
	srv, err := ca.IssueServer([]string{"edge.test"}, []net.IP{net.ParseIP("127.0.0.1")}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := leaf(t, srv).Verify(x509.VerifyOptions{
		Roots: ca.Pool(), KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}); err == nil {
		t.Fatal("a server certificate verified for client authentication")
	}
	if _, err := TunnelIDFromCert(leaf(t, srv)); err == nil {
		t.Fatal("a server certificate yielded a tunnel identity")
	}
	if _, err := ca.IssueServer(nil, nil, time.Hour); err == nil {
		t.Fatal("a server certificate with no names was issued")
	}
}

func TestTunnelIDFromCertIsStrict(t *testing.T) {
	mk := func(uris ...string) *x509.Certificate {
		key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		tmpl := &x509.Certificate{SerialNumber: nilSerial(), NotBefore: time.Now(), NotAfter: time.Now().Add(time.Hour)}
		for _, s := range uris {
			u, err := url.Parse(s)
			if err != nil {
				t.Fatal(err)
			}
			tmpl.URIs = append(tmpl.URIs, u)
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
		if err != nil {
			t.Fatal(err)
		}
		c, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	for name, c := range map[string]*x509.Certificate{
		"no URI":             mk(),
		"two URIs":           mk("spiffe://zt-edge/tunnel/a", "spiffe://zt-edge/tunnel/b"),
		"wrong trust domain": mk("spiffe://evil/tunnel/a"),
		"wrong scheme":       mk("https://zt-edge/tunnel/a"),
		"wrong path":         mk("spiffe://zt-edge/agent/a"),
		"nested id":          mk("spiffe://zt-edge/tunnel/a/b"),
		"query":              mk("spiffe://zt-edge/tunnel/a?x=1"),
	} {
		if id, err := TunnelIDFromCert(c); err == nil {
			t.Errorf("%s: accepted as %q", name, id)
		}
	}
	if _, err := TunnelIDFromCert(nil); err == nil {
		t.Error("nil certificate accepted")
	}
}

func nilSerial() *big.Int { return big.NewInt(1) }
