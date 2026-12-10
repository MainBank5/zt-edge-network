package mux

import (
	"crypto/tls"
	"crypto/x509"
)

// ServerTLS is the edge's tunnel-listener config: TLS 1.3 only, client certificate
// REQUIRED and verified against the pinned CA, and the tunnel ALPN.
func ServerTLS(cert tls.Certificate, clientCAs *x509.CertPool) *tls.Config {
	return &tls.Config{
		Certificates: []tls.Certificate{cert},
		ClientAuth:   tls.RequireAndVerifyClientCert,
		ClientCAs:    clientCAs,
		MinVersion:   tls.VersionTLS13,
		NextProtos:   []string{ALPN},
	}
}

// ClientTLS is the agent's config: it trusts ONLY the pinned CA (never the system
// roots), verifies the edge's name, and presents its tunnel certificate.
func ClientTLS(cert tls.Certificate, rootCAs *x509.CertPool, serverName string) *tls.Config {
	return &tls.Config{
		Certificates: []tls.Certificate{cert},
		RootCAs:      rootCAs,
		ServerName:   serverName,
		MinVersion:   tls.VersionTLS13,
		NextProtos:   []string{ALPN},
	}
}
