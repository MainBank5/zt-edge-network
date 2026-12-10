package mux

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"log"
	"log/slog"
	"net"
	"sync"
	"time"

	"github.com/hashicorp/yamux"
)

const (
	handshakeTimeout     = 10 * time.Second
	dialTimeout          = 10 * time.Second
	maxPendingHandshakes = 256 // concurrent unauthenticated connections the listener will hold
)

func yamuxConfig() *yamux.Config {
	c := yamux.DefaultConfig()
	c.EnableKeepAlive = true
	c.KeepAliveInterval = 15 * time.Second // a dead peer is noticed within roughly interval + write timeout
	c.ConnectionWriteTimeout = 10 * time.Second
	c.StreamOpenTimeout = 10 * time.Second
	c.LogOutput = nil // yamux rejects configs that set both
	c.Logger = log.New(io.Discard, "", 0)
	return c
}

type session struct {
	ys   *yamux.Session
	peer *x509.Certificate

	acceptOnce sync.Once
	accepted   chan *yamux.Stream
}

var _ Session = (*session)(nil)

func newSession(ys *yamux.Session, peer *x509.Certificate) *session {
	return &session{ys: ys, peer: peer}
}

func (s *session) Peer() *x509.Certificate { return s.peer }
func (s *session) RemoteAddr() net.Addr    { return s.ys.RemoteAddr() }
func (s *session) Close() error            { return s.ys.Close() }
func (s *session) Done() <-chan struct{}   { return s.ys.CloseChan() }

func (s *session) OpenStream(ctx context.Context) (Stream, error) {
	type result struct {
		st  *yamux.Stream
		err error
	}
	ch := make(chan result, 1)
	go func() {
		st, err := s.ys.OpenStream()
		ch <- result{st, err}
	}()
	select {
	case r := <-ch:
		if r.err != nil {
			return nil, r.err
		}
		return r.st, nil
	case <-ctx.Done():
		go func() { // do not leak a stream that opens after we gave up
			if r := <-ch; r.st != nil {
				r.st.Close()
			}
		}()
		return nil, ctx.Err()
	}
}

// AcceptStream adds context support to yamux's blocking accept via one pump goroutine
// that lives as long as the session.
func (s *session) AcceptStream(ctx context.Context) (Stream, error) {
	s.acceptOnce.Do(func() {
		s.accepted = make(chan *yamux.Stream)
		go func() {
			defer close(s.accepted)
			for {
				st, err := s.ys.AcceptStream()
				if err != nil {
					return
				}
				select {
				case s.accepted <- st:
				case <-s.ys.CloseChan():
					st.Close()
					return
				}
			}
		}()
	})
	select {
	case st, ok := <-s.accepted:
		if !ok {
			return nil, ErrSessionClosed
		}
		return st, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// DialTLS is the AGENT side: it dials the edge as a TLS client, then acts as the yamux
// SERVER. The roles are inverted on purpose: the agent connects out (so origins need no
// inbound port), but the edge is the one that opens a stream per proxied request.
func DialTLS(ctx context.Context, addr string, cfg *tls.Config) (Session, error) {
	d := &tls.Dialer{
		NetDialer: &net.Dialer{Timeout: dialTimeout, KeepAlive: 30 * time.Second},
		Config:    cfg,
	}
	conn, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, err
	}
	tc := conn.(*tls.Conn)
	st := tc.ConnectionState()
	if st.NegotiatedProtocol != ALPN {
		conn.Close()
		return nil, fmt.Errorf("mux: peer did not negotiate %q", ALPN)
	}
	if len(st.PeerCertificates) == 0 {
		conn.Close()
		return nil, errors.New("mux: peer presented no certificate")
	}
	ys, err := yamux.Server(conn, yamuxConfig())
	if err != nil {
		conn.Close()
		return nil, err
	}
	return newSession(ys, st.PeerCertificates[0]), nil
}

// Listener is the EDGE side: TLS server, yamux client.
type Listener struct {
	tcp net.Listener
	cfg *tls.Config
	log *slog.Logger
}

func Listen(addr string, cfg *tls.Config, logger *slog.Logger) (*Listener, error) {
	if logger == nil {
		logger = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	tcp, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, err
	}
	return &Listener{tcp: tcp, cfg: cfg, log: logger}, nil
}

func (l *Listener) Addr() net.Addr { return l.tcp.Addr() }
func (l *Listener) Close() error   { return l.tcp.Close() }

// Serve accepts connections until ctx is cancelled. Each connection is handshaken on its
// own goroutine (a slow client cannot stall accepts) under a timeout and a global cap on
// pending handshakes. handle is called only for peers that passed mutual TLS and ALPN.
func (l *Listener) Serve(ctx context.Context, handle func(Session)) error {
	go func() {
		<-ctx.Done()
		l.tcp.Close()
	}()
	pending := make(chan struct{}, maxPendingHandshakes)
	for {
		conn, err := l.tcp.Accept()
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return nil
			}
			l.log.Warn("accept failed", "err", err)
			select {
			case <-time.After(50 * time.Millisecond):
			case <-ctx.Done():
				return nil
			}
			continue
		}
		select {
		case pending <- struct{}{}:
		default:
			l.log.Warn("too many pending handshakes; dropping connection", "remote", conn.RemoteAddr())
			conn.Close()
			continue
		}
		go func() {
			defer func() { <-pending }()
			l.handshake(ctx, conn, handle)
		}()
	}
}

func (l *Listener) handshake(ctx context.Context, conn net.Conn, handle func(Session)) {
	tc := tls.Server(conn, l.cfg)
	hctx, cancel := context.WithTimeout(ctx, handshakeTimeout)
	defer cancel()
	if err := tc.HandshakeContext(hctx); err != nil {
		l.log.Warn("tunnel handshake failed", "remote", conn.RemoteAddr(), "err", err)
		conn.Close()
		return
	}
	st := tc.ConnectionState()
	if st.NegotiatedProtocol != ALPN || len(st.PeerCertificates) == 0 {
		l.log.Warn("tunnel peer refused: bad ALPN or no certificate", "remote", conn.RemoteAddr())
		conn.Close()
		return
	}
	ys, err := yamux.Client(tc, yamuxConfig())
	if err != nil {
		conn.Close()
		return
	}
	handle(newSession(ys, st.PeerCertificates[0]))
}
