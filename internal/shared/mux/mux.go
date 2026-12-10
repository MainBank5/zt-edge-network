// Package mux carries many independent byte streams over one authenticated TLS
// connection. Everything above it (edge routing, agent forwarding) depends only
// on these interfaces, so the transport can be swapped (e.g. for QUIC) later.
package mux

import (
	"context"
	"crypto/x509"
	"errors"
	"net"
)

// ALPN identifies the tunnel protocol. A peer that does not negotiate it is refused.
const ALPN = "zt-tunnel/1"

var ErrSessionClosed = errors.New("mux: session closed")

// Stream is a net.Conn, so it works anywhere one is expected: an http.Transport dialer,
// io.Copy splicing, read and write deadlines. Close is a HALF-close: it tells the peer
// "no more data from me" while the peer may keep sending until it closes too.
type Stream interface {
	net.Conn
}

type Session interface {
	// OpenStream and AcceptStream honour ctx; both fail with ErrSessionClosed once the session ends.
	OpenStream(ctx context.Context) (Stream, error)
	AcceptStream(ctx context.Context) (Stream, error)
	// Peer is the verified certificate of the other side.
	Peer() *x509.Certificate
	RemoteAddr() net.Addr
	Close() error
	// Done is closed when the session ends, for any reason.
	Done() <-chan struct{}
}
