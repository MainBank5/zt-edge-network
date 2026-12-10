// Package dialer is the agent's connection to the edge: dial out, serve the streams
// the edge opens, reconnect with backoff when the session ends.
package dialer

import (
	"context"
	"crypto/tls"
	"io"
	"log/slog"
	"math/rand/v2"
	"time"

	"github.com/MainBank5/zt-edge-network/internal/shared/mux"
)

const (
	minBackoff        = time.Second
	maxBackoff        = time.Minute
	stableAfter       = 30 * time.Second // a session this long counts as healthy and resets the backoff
	defaultMaxStreams = 256
)

type Handler func(ctx context.Context, s mux.Stream)

type Agent struct {
	Addr    string
	TLS     *tls.Config
	Handler Handler
	Log     *slog.Logger
	// MaxStreams bounds concurrent streams per session; extra streams are refused, not queued.
	MaxStreams int
}

func (a *Agent) log() *slog.Logger {
	if a.Log == nil {
		return slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	return a.Log
}

// Run keeps one tunnel session alive until ctx is cancelled.
func (a *Agent) Run(ctx context.Context) error {
	backoff := minBackoff
	for ctx.Err() == nil {
		sess, err := mux.DialTLS(ctx, a.Addr, a.TLS)
		if err != nil {
			if ctx.Err() != nil {
				break
			}
			a.log().Warn("tunnel connect failed", "err", err, "retry_in", backoff)
			sleep(ctx, jitter(backoff))
			backoff = min(backoff*2, maxBackoff)
			continue
		}
		start := time.Now()
		a.log().Info("tunnel connected", "edge", a.Addr)
		a.serve(ctx, sess)

		if time.Since(start) >= stableAfter {
			backoff = minBackoff
		}
		a.log().Warn("tunnel session ended", "lasted", time.Since(start).Round(time.Millisecond), "retry_in", backoff)
		sleep(ctx, jitter(backoff))
		backoff = min(backoff*2, maxBackoff)
	}
	return ctx.Err()
}

func (a *Agent) serve(ctx context.Context, sess mux.Session) {
	defer sess.Close()
	limit := a.MaxStreams
	if limit <= 0 {
		limit = defaultMaxStreams
	}
	sem := make(chan struct{}, limit)
	for {
		s, err := sess.AcceptStream(ctx)
		if err != nil {
			return
		}
		select {
		case sem <- struct{}{}:
		default:
			a.log().Warn("stream limit reached; refusing stream", "limit", limit)
			s.Close()
			continue
		}
		go func() {
			defer func() { <-sem }()
			defer s.Close()
			a.Handler(ctx, s)
		}()
	}
}

func jitter(d time.Duration) time.Duration {
	return d/2 + time.Duration(rand.Int64N(int64(d/2)+1))
}

func sleep(ctx context.Context, d time.Duration) {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
	case <-t.C:
	}
}
