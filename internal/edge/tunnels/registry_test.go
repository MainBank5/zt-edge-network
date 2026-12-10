package tunnels

import (
	"context"
	"crypto/x509"
	"errors"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/MainBank5/zt-edge-network/internal/shared/mux"
)

type fakeSession struct {
	done chan struct{}
	once sync.Once
}

func newFake() *fakeSession { return &fakeSession{done: make(chan struct{})} }

func (f *fakeSession) OpenStream(context.Context) (mux.Stream, error)   { return nil, errors.New("fake") }
func (f *fakeSession) AcceptStream(context.Context) (mux.Stream, error) { return nil, errors.New("fake") }
func (f *fakeSession) Peer() *x509.Certificate                          { return nil }
func (f *fakeSession) RemoteAddr() net.Addr                             { return &net.TCPAddr{} }
func (f *fakeSession) Done() <-chan struct{}                            { return f.done }
func (f *fakeSession) Close() error {
	f.once.Do(func() { close(f.done) })
	return nil
}

func waitUntil(t *testing.T, what string, cond func() bool) {
	t.Helper()
	for deadline := time.Now().Add(2 * time.Second); time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
		if cond() {
			return
		}
	}
	t.Fatalf("timed out waiting for: %s", what)
}

func TestPickIsRoundRobin(t *testing.T) {
	r := NewRegistry()
	a, b := newFake(), newFake()
	_ = r.Register("t", a)
	_ = r.Register("t", b)
	seen := map[mux.Session]int{}
	for i := 0; i < 4; i++ {
		s, ok := r.Pick("t")
		if !ok {
			t.Fatal("no session picked")
		}
		seen[s]++
	}
	if seen[a] != 2 || seen[b] != 2 {
		t.Fatalf("not round-robin: a=%d b=%d", seen[a], seen[b])
	}
	if _, ok := r.Pick("other"); ok {
		t.Fatal("picked a session for an unknown tunnel")
	}
}

func TestClosedSessionsAreRemovedAndSkipped(t *testing.T) {
	r := NewRegistry()
	a, b := newFake(), newFake()
	_ = r.Register("t", a)
	_ = r.Register("t", b)
	a.Close()
	waitUntil(t, "closed session to leave the registry", func() bool { return r.Count("t") == 1 })
	for i := 0; i < 3; i++ {
		if s, ok := r.Pick("t"); !ok || s != mux.Session(b) {
			t.Fatal("Pick returned a dead session")
		}
	}
	b.Close()
	waitUntil(t, "registry to empty", func() bool { return r.Total() == 0 })
}

func TestSessionsPerTunnelAreCapped(t *testing.T) {
	r := NewRegistry()
	for i := 0; i < MaxSessionsPerTunnel; i++ {
		if err := r.Register("t", newFake()); err != nil {
			t.Fatalf("session %d rejected: %v", i, err)
		}
	}
	if err := r.Register("t", newFake()); !errors.Is(err, ErrTooManySessions) {
		t.Fatalf("want ErrTooManySessions, got %v", err)
	}
	if err := r.Register("another-tunnel", newFake()); err != nil {
		t.Fatalf("the cap must be per tunnel, got %v", err)
	}
}

func TestRevokeClosesEverySession(t *testing.T) {
	r := NewRegistry()
	a, b := newFake(), newFake()
	_ = r.Register("t", a)
	_ = r.Register("t", b)
	if n := r.Revoke("t"); n != 2 {
		t.Fatalf("Revoke closed %d sessions, want 2", n)
	}
	for _, s := range []*fakeSession{a, b} {
		select {
		case <-s.Done():
		default:
			t.Fatal("a session survived Revoke")
		}
	}
	if r.Count("t") != 0 {
		t.Fatal("sessions still registered after Revoke")
	}
}
