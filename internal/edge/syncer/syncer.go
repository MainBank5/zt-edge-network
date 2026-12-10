// Package syncer keeps the edge's routing table in step with the control plane.
//
// Safety rules, each backed by a test:
//  1. Never apply a snapshot whose signature does not verify.
//  2. Never apply a snapshot whose version is <= the one already applied
//     (rollback / replay protection).
//  3. Persist the last good signed snapshot so the edge keeps serving through a
//     control-plane outage or restart. It is re-verified on load, never trusted blindly.
package syncer

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"math/rand/v2"
	"sync/atomic"
	"time"

	"github.com/MainBank5/zt-edge-network/internal/shared/config"
	"github.com/MainBank5/zt-edge-network/internal/shared/signing"
)

var ErrStale = errors.New("syncer: snapshot version is not newer than the applied one")

const (
	minBackoff  = time.Second
	maxBackoff  = time.Minute
	rejectDelay = 5 * time.Second // stops a misbehaving control plane causing a hot loop
)

type Source interface {
	// Next blocks until the control plane has config newer than `since`, or the
	// poll times out. It returns (nil, nil) when there is nothing new.
	Next(ctx context.Context, since int64) (*signing.Envelope, error)
}

type Heartbeater interface {
	Heartbeat(ctx context.Context, appliedVersion int64) error
}

type Applier interface {
	Apply(*config.Snapshot)
}

type Persister interface {
	Load() (*signing.Envelope, error)
	Save(*signing.Envelope) error
}

type Syncer struct {
	Source   Source
	Verifier signing.Verifier
	Applier  Applier
	Persist  Persister
	Log      *slog.Logger

	version atomic.Int64
}

func (s *Syncer) Version() int64 { return s.version.Load() }

// LoadLastKnownGood applies the saved snapshot, if any. Call it synchronously
// before serving traffic so a restart during a control-plane outage still routes.
func (s *Syncer) LoadLastKnownGood() {
	env, err := s.Persist.Load()
	if err != nil {
		if !errors.Is(err, fs.ErrNotExist) {
			s.Log.Warn("could not read saved snapshot", "err", err)
		}
		return
	}
	if err := s.apply(env, false); err != nil {
		s.Log.Warn("ignoring saved snapshot", "err", err)
		return
	}
	s.Log.Info("loaded last-known-good config", "version", s.version.Load())
}

// Run polls until ctx is cancelled.
func (s *Syncer) Run(ctx context.Context) error {
	backoff := minBackoff
	for ctx.Err() == nil {
		env, err := s.Source.Next(ctx, s.version.Load())
		if err != nil {
			if ctx.Err() != nil {
				break
			}
			s.Log.Warn("config poll failed", "err", err, "retry_in", backoff)
			sleep(ctx, jitter(backoff))
			backoff = min(backoff*2, maxBackoff)
			continue
		}
		backoff = minBackoff
		if env == nil {
			continue // 304: nothing new, poll again
		}
		if err := s.apply(env, true); err != nil {
			s.Log.Error("rejected config snapshot", "err", err)
			sleep(ctx, rejectDelay)
		}
	}
	return ctx.Err()
}

func (s *Syncer) apply(env *signing.Envelope, persist bool) error {
	var snap config.Snapshot
	if err := signing.Open(s.Verifier, *env, &snap); err != nil {
		return fmt.Errorf("verify: %w", err)
	}
	if cur := s.version.Load(); snap.Version <= cur {
		return fmt.Errorf("%w (got %d, have %d)", ErrStale, snap.Version, cur)
	}
	s.Applier.Apply(&snap)
	s.version.Store(snap.Version)
	if persist {
		if err := s.Persist.Save(env); err != nil {
			s.Log.Warn("could not persist snapshot", "err", err) // serving continues
		}
	}
	return nil
}

// RunHeartbeat reports the applied version so the control plane can see lagging edges.
func (s *Syncer) RunHeartbeat(ctx context.Context, hb Heartbeater, every time.Duration) {
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if err := hb.Heartbeat(ctx, s.version.Load()); err != nil {
				s.Log.Warn("heartbeat failed", "err", err)
			}
		}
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
