// Package forward is the agent's data path: read the stream header, find the target in the
// agent's own rules, dial it, and splice bytes both ways.
package forward

import (
	"context"
	"io"
	"log/slog"
	"net"
	"time"

	"github.com/MainBank5/zt-edge-network/internal/shared/mux"
	"github.com/MainBank5/zt-edge-network/internal/shared/wire"
)

type Forwarder struct {
	Rules         *Rules
	Log           *slog.Logger
	HeaderTimeout time.Duration // default 5s
	DialTimeout   time.Duration // default 5s
}

func (f *Forwarder) log() *slog.Logger {
	if f.Log == nil {
		return slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	return f.Log
}

func orDefault(d, def time.Duration) time.Duration {
	if d > 0 {
		return d
	}
	return def
}

// Handle serves one stream. It matches dialer.Handler; the caller closes the stream on return.
// Every refusal happens BEFORE any dial, so a bad or hostile header never causes a connection.
func (f *Forwarder) Handle(ctx context.Context, s mux.Stream) {
	_ = s.SetReadDeadline(time.Now().Add(orDefault(f.HeaderTimeout, 5*time.Second)))
	h, err := wire.ReadHeader(s)
	_ = s.SetReadDeadline(time.Time{})
	if err != nil {
		f.log().Warn("refusing stream: bad header", "err", err)
		return
	}
	target, ok := f.Rules.Lookup(h.Hostname)
	if !ok {
		f.log().Warn("refusing stream: hostname not in ingress rules", "hostname", h.Hostname)
		return
	}
	d := net.Dialer{Timeout: orDefault(f.DialTimeout, 5*time.Second)}
	conn, err := d.DialContext(ctx, "tcp", target)
	if err != nil {
		f.log().Warn("cannot reach target", "hostname", h.Hostname, "target", target, "err", err)
		return
	}
	defer conn.Close()
	splice(ctx, s, conn)
}

// splice copies both directions, propagating half-close so request/response framing survives,
// and tears both sides down if ctx is cancelled.
func splice(ctx context.Context, s mux.Stream, conn net.Conn) {
	finished := make(chan struct{})
	defer close(finished)
	go func() {
		select {
		case <-ctx.Done():
			s.Close()
			conn.Close()
		case <-finished:
		}
	}()

	done := make(chan struct{}, 2)
	go func() { _, _ = io.Copy(conn, s); closeWrite(conn); done <- struct{}{} }()
	go func() { _, _ = io.Copy(s, conn); closeWrite(s); done <- struct{}{} }()
	<-done
	<-done
}

// closeWrite signals EOF in one direction. TCP connections have CloseWrite; a tunnel
// stream's Close already is a half-close.
func closeWrite(c net.Conn) {
	if cw, ok := c.(interface{ CloseWrite() error }); ok {
		_ = cw.CloseWrite()
		return
	}
	_ = c.Close()
}
