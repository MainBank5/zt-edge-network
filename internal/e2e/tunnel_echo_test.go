package e2e

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/MainBank5/zt-edge-network/internal/agent/dialer"
	"github.com/MainBank5/zt-edge-network/internal/edge/tunnels"
	"github.com/MainBank5/zt-edge-network/internal/shared/mux"
	"github.com/MainBank5/zt-edge-network/internal/shared/pki"
)

// Phase 2 prototype: yamux over mutually-authenticated TLS 1.3 between a real agent
// loop and a real edge listener, with an echo handler standing in for the origin.

type tunnelWorld struct {
	ca   *pki.CA
	reg  *tunnels.Registry
	addr string
}

func newTunnelWorld(t *testing.T) *tunnelWorld {
	t.Helper()
	ca, err := pki.NewCA("zt-test-ca", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	srvCert, err := ca.IssueServer([]string{"edge.test"}, []net.IP{net.ParseIP("127.0.0.1")}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	ln, err := mux.Listen("127.0.0.1:0", mux.ServerTLS(srvCert, ca.Pool()), quietLog())
	if err != nil {
		t.Fatal(err)
	}
	reg := tunnels.NewRegistry()
	srv := &tunnels.Server{Listener: ln, Registry: reg, Log: quietLog()}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go func() { _ = srv.Serve(ctx) }()
	return &tunnelWorld{ca: ca, reg: reg, addr: ln.Addr().String()}
}

func (w *tunnelWorld) agentTLS(t *testing.T, tunnelID string) *tls.Config {
	t.Helper()
	cert, err := w.ca.IssueClient(tunnelID, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	return mux.ClientTLS(cert, w.ca.Pool(), "edge.test")
}

func echoHandler(_ context.Context, s mux.Stream) { _, _ = io.Copy(s, s) }

func (w *tunnelWorld) startAgent(t *testing.T, cfg *tls.Config) {
	t.Helper()
	w.startAgentWith(t, cfg, echoHandler)
}

func (w *tunnelWorld) startAgentWith(t *testing.T, cfg *tls.Config, h dialer.Handler) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	a := &dialer.Agent{Addr: w.addr, TLS: cfg, Handler: h, Log: quietLog()}
	go func() { _ = a.Run(ctx) }()
}

// roundTrip sends payload through one stream and checks the echo. It writes and reads
// concurrently so large payloads cannot deadlock on flow-control windows.
func roundTrip(sess mux.Session, payload []byte) error {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	s, err := sess.OpenStream(ctx)
	if err != nil {
		return fmt.Errorf("open stream: %w", err)
	}
	defer s.Close()
	_ = s.SetDeadline(time.Now().Add(10 * time.Second))

	werr := make(chan error, 1)
	go func() { _, err := s.Write(payload); werr <- err }()
	got := make([]byte, len(payload))
	if _, err := io.ReadFull(s, got); err != nil {
		return fmt.Errorf("read echo: %w", err)
	}
	if err := <-werr; err != nil {
		return fmt.Errorf("write: %w", err)
	}
	if !bytes.Equal(got, payload) {
		return fmt.Errorf("echo mismatch (%d bytes)", len(payload))
	}
	return nil
}

func randomBytes(t *testing.T, n int) []byte {
	t.Helper()
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return b
}

func pick(t *testing.T, w *tunnelWorld, id string) mux.Session {
	t.Helper()
	var sess mux.Session
	eventually(t, "tunnel "+id+" to register", func() bool {
		s, ok := w.reg.Pick(id)
		sess = s
		return ok
	})
	return sess
}

func TestTunnelEchoSingleStream(t *testing.T) {
	w := newTunnelWorld(t)
	w.startAgent(t, w.agentTLS(t, "tun-1"))
	sess := pick(t, w, "tun-1")
	if err := roundTrip(sess, []byte("hello through the tunnel")); err != nil {
		t.Fatal(err)
	}
}

func TestTunnelEchoManyConcurrentStreams(t *testing.T) {
	w := newTunnelWorld(t)
	w.startAgent(t, w.agentTLS(t, "tun-1"))
	sess := pick(t, w, "tun-1")

	const streams = 20
	var wg sync.WaitGroup
	for i := 0; i < streams; i++ {
		payload := randomBytes(t, 256<<10) // 256 KiB each: larger than the initial stream window
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			if err := roundTrip(sess, payload); err != nil {
				t.Errorf("stream %d: %v", i, err)
			}
		}(i)
	}
	wg.Wait()
}

// The tunnel identity is whatever the CA put in the certificate. An agent has no way to
// claim another one.
func TestTunnelIdentityComesFromCertificate(t *testing.T) {
	w := newTunnelWorld(t)
	w.startAgent(t, w.agentTLS(t, "tun-A"))
	pick(t, w, "tun-A")
	if w.reg.Count("tun-A") != 1 || w.reg.Total() != 1 {
		t.Fatalf("expected exactly tun-A to be registered, total=%d", w.reg.Total())
	}
	if _, ok := w.reg.Pick("tun-B"); ok {
		t.Fatal("a tunnel the agent has no certificate for is reachable")
	}
}

// Every way of presenting the wrong credentials must end with NO registered tunnel.
// Note: under TLS 1.3 the client finishes its handshake before the server has verified
// the client certificate, so a rejected agent may see Dial SUCCEED and the session then
// die. The assertion is therefore "never registered", not "dial always errors".
func TestTunnelRejectsUnacceptableClients(t *testing.T) {
	w := newTunnelWorld(t)
	otherCA, err := pki.NewCA("rogue-ca", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()

	rogueCert, _ := otherCA.IssueClient("evil", time.Hour)
	expiredCert, _ := w.ca.IssueClientWindow("late", now.Add(-2*time.Hour), now.Add(-time.Hour))
	serverAsClient, _ := w.ca.IssueServer([]string{"x.test"}, nil, time.Hour)

	good := w.agentTLS(t, "tun-ok")
	noCert := good.Clone()
	noCert.Certificates = nil
	wrongALPN := good.Clone()
	wrongALPN.NextProtos = []string{"h2"}

	cases := map[string]*tls.Config{
		"certificate from an untrusted CA":          mux.ClientTLS(rogueCert, w.ca.Pool(), "edge.test"),
		"expired certificate":                       mux.ClientTLS(expiredCert, w.ca.Pool(), "edge.test"),
		"server certificate used as client cert":    mux.ClientTLS(serverAsClient, w.ca.Pool(), "edge.test"),
		"no client certificate":                     noCert,
		"wrong ALPN":                                wrongALPN,
	}
	for name, cfg := range cases {
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			sess, err := mux.DialTLS(ctx, w.addr, cfg)
			if err == nil {
				select {
				case <-sess.Done():
				case <-time.After(3 * time.Second):
					t.Fatal("the edge kept a session open for unacceptable credentials")
				}
				sess.Close()
			}
			if n := w.reg.Total(); n != 0 {
				t.Fatalf("%d tunnel(s) registered for unacceptable credentials", n)
			}
		})
	}
}

// The agent must refuse an edge whose certificate is not from the pinned CA (a MITM or a
// rogue edge), before sending any tunnel traffic.
func TestAgentRefusesUnpinnedEdge(t *testing.T) {
	w := newTunnelWorld(t)
	otherCA, _ := pki.NewCA("rogue-ca", time.Hour)
	cert, _ := w.ca.IssueClient("tun-1", time.Hour)
	cfg := mux.ClientTLS(cert, otherCA.Pool(), "edge.test") // pins the WRONG CA
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if sess, err := mux.DialTLS(ctx, w.addr, cfg); err == nil {
		sess.Close()
		t.Fatal("the agent connected to an edge outside its pinned CA")
	}
}

// Revocation must drop live sessions at once; the agent loop then reconnects (in the real
// system the reconnect is refused once the tunnel's certificate is no longer accepted).
func TestRevokeClosesLiveSessionsAndAgentReconnects(t *testing.T) {
	w := newTunnelWorld(t)
	w.startAgent(t, w.agentTLS(t, "tun-R"))
	first := pick(t, w, "tun-R")

	if n := w.reg.Revoke("tun-R"); n != 1 {
		t.Fatalf("Revoke closed %d sessions, want 1", n)
	}
	select {
	case <-first.Done():
	case <-time.After(2 * time.Second):
		t.Fatal("the revoked session stayed open")
	}
	if w.reg.Count("tun-R") != 0 {
		t.Fatal("tunnel still registered right after Revoke")
	}

	second := pick(t, w, "tun-R") // the agent reconnects after backoff
	if second == first {
		t.Fatal("expected a new session after reconnect")
	}
	if err := roundTrip(second, []byte("back online")); err != nil {
		t.Fatal(err)
	}
}
