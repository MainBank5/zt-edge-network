package e2e

import (
	"bytes"
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/MainBank5/zt-edge-network/internal/agent/forward"
)

// Phase 2, step 3: real HTTP requests travel  client -> edge router -> tunnel stream ->
// agent forwarder -> origin, with no inbound port on the origin. Config arrives through the
// real control plane, so publishing a tunnel-backed app is exercised end to end.

type recordingOrigin struct {
	srv   *httptest.Server
	conns atomic.Int32 // TCP connections the origin has accepted
	mu    sync.Mutex
	last  *http.Request
}

func bigPattern() []byte {
	b := make([]byte, 0, 16*64<<10)
	for i := 0; i < 16; i++ {
		for j := 0; j < 64<<10; j++ {
			b = append(b, byte((i*(64<<10)+j)%251))
		}
	}
	return b
}

func newRecordingOrigin(t *testing.T) *recordingOrigin {
	t.Helper()
	o := &recordingOrigin{}
	big := bigPattern()
	o.srv = httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		o.mu.Lock()
		o.last = r.Clone(context.Background())
		o.mu.Unlock()
		switch {
		case r.URL.Path == "/big":
			_, _ = w.Write(big)
		case r.Method == http.MethodPost:
			body, _ := io.ReadAll(r.Body) // read ALL of it before replying
			_, _ = w.Write(body)
		default:
			_, _ = io.WriteString(w, "hello from origin")
		}
	}))
	o.srv.Config.ConnState = func(_ net.Conn, st http.ConnState) {
		if st == http.StateNew {
			o.conns.Add(1)
		}
	}
	o.srv.Start()
	t.Cleanup(o.srv.Close)
	return o
}

func (o *recordingOrigin) target() string { return strings.TrimPrefix(o.srv.URL, "http://") }

func (o *recordingOrigin) lastRequest() *http.Request {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.last
}

type tunnelScenario struct {
	tw     *tunnelWorld
	cp     *controlPlane
	edge   *edge
	origin *recordingOrigin
}

// newTunnelScenario wires everything. rules maps hostnames to the origin's address for the
// agent's ingress table; nil means no agent is started at all.
func newTunnelScenario(t *testing.T, tunnelID string, rules func(target string) map[string]string) *tunnelScenario {
	t.Helper()
	tw := newTunnelWorld(t)
	origin := newRecordingOrigin(t)
	pub, priv := keypair(t)
	cp := newControlPlane(t, priv)
	e := startEdgeWithTunnels(t, cp.ts.URL, cp.edgeTok, pub, filepath.Join(t.TempDir(), "snapshot.json"), tw.reg)

	if rules != nil {
		r, err := forward.NewRules(rules(origin.target()))
		if err != nil {
			t.Fatal(err)
		}
		f := &forward.Forwarder{Rules: r, Log: quietLog()}
		tw.startAgentWith(t, tw.agentTLS(t, tunnelID), f.Handle)
	}
	return &tunnelScenario{tw: tw, cp: cp, edge: e, origin: origin}
}

func (s *tunnelScenario) publish(t *testing.T, host, tunnelID string) {
	t.Helper()
	code, body := s.cp.admin(t, "POST", "/v1/apps", `{"hostname":"`+host+`","tunnel_id":"`+tunnelID+`"}`)
	if code != http.StatusCreated {
		t.Fatalf("publish %s via %s: %d %s", host, tunnelID, code, body)
	}
}

func (s *tunnelScenario) do(req *http.Request) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	s.edge.router.ServeHTTP(rec, req)
	return rec
}

func get(host, path string) *http.Request {
	return httptest.NewRequest("GET", "http://"+host+path, nil)
}

func forApp(host string) func(string) map[string]string {
	return func(target string) map[string]string { return map[string]string{host: target} }
}

func TestHTTPThroughTunnel(t *testing.T) {
	const host = "app.example.com"
	s := newTunnelScenario(t, "tun-1", forApp(host))
	s.publish(t, host, "tun-1")
	eventually(t, "a request to flow through the tunnel", statusIs(s.edge.router, host, http.StatusOK))

	req := get(host, "/hello?x=1")
	req.Header.Set("X-Zt-User-Email", "admin@example.com") // forged: must not reach the origin
	req.Header.Set("X-Forwarded-User", "root")             // forged: must not reach the origin
	rec := s.do(req)
	if rec.Code != http.StatusOK || rec.Body.String() != "hello from origin" {
		t.Fatalf("unexpected response: %d %q", rec.Code, rec.Body.String())
	}

	seen := s.origin.lastRequest()
	if seen.Host != host || seen.URL.Path != "/hello" || seen.URL.RawQuery != "x=1" {
		t.Fatalf("origin saw the wrong request: host=%q url=%s", seen.Host, seen.URL)
	}
	if v := seen.Header.Get("X-Zt-User-Email"); v != "" {
		t.Errorf("forged identity header crossed the tunnel: %q", v)
	}
	if v := seen.Header.Get("X-Forwarded-User"); v != "" {
		t.Errorf("forged X-Forwarded-User crossed the tunnel: %q", v)
	}
	if got := seen.Header.Get("X-Forwarded-For"); got != "192.0.2.1" {
		t.Errorf("X-Forwarded-For = %q, want the real client address", got)
	}
	if id := seen.Header.Get("X-Zt-Request-Id"); id == "" || id != rec.Header().Get("X-Zt-Request-Id") {
		t.Errorf("request id missing or inconsistent: origin=%q response=%q", id, rec.Header().Get("X-Zt-Request-Id"))
	}
}

func TestTunnelCarriesLargeBodies(t *testing.T) {
	const host = "app.example.com"
	s := newTunnelScenario(t, "tun-1", forApp(host))
	s.publish(t, host, "tun-1")
	eventually(t, "tunnel ready", statusIs(s.edge.router, host, http.StatusOK))

	payload := randomBytes(t, 256<<10) // request body larger than a stream's initial window
	post := httptest.NewRequest("POST", "http://"+host+"/echo", bytes.NewReader(payload))
	if rec := s.do(post); rec.Code != http.StatusOK || !bytes.Equal(rec.Body.Bytes(), payload) {
		t.Fatalf("request body corrupted or lost: %d, %d bytes back", rec.Code, rec.Body.Len())
	}

	rec := s.do(get(host, "/big")) // 1 MiB response
	if rec.Code != http.StatusOK || !bytes.Equal(rec.Body.Bytes(), bigPattern()) {
		t.Fatalf("response body corrupted or truncated: %d, %d bytes", rec.Code, rec.Body.Len())
	}
}

func TestTunnelHandlesConcurrentRequests(t *testing.T) {
	const host = "app.example.com"
	s := newTunnelScenario(t, "tun-1", forApp(host))
	s.publish(t, host, "tun-1")
	eventually(t, "tunnel ready", statusIs(s.edge.router, host, http.StatusOK))

	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		payload := randomBytes(t, 32<<10)
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			rec := s.do(httptest.NewRequest("POST", "http://"+host+"/echo", bytes.NewReader(payload)))
			if rec.Code != http.StatusOK || !bytes.Equal(rec.Body.Bytes(), payload) {
				t.Errorf("request %d: status %d, payload intact=%v", i, rec.Code, bytes.Equal(rec.Body.Bytes(), payload))
			}
		}(i)
	}
	wg.Wait()
}

// HTTP/1.1 keep-alive must reuse one stream (and therefore one origin connection) for
// sequential requests, instead of opening a stream per request.
func TestTunnelReusesConnections(t *testing.T) {
	const host = "app.example.com"
	s := newTunnelScenario(t, "tun-1", forApp(host))
	s.publish(t, host, "tun-1")
	eventually(t, "tunnel ready", statusIs(s.edge.router, host, http.StatusOK))

	for i := 0; i < 5; i++ {
		if rec := s.do(get(host, "/")); rec.Code != http.StatusOK {
			t.Fatalf("request %d: %d", i, rec.Code)
		}
		time.Sleep(20 * time.Millisecond) // let the connection return to the idle pool
	}
	if n := s.origin.conns.Load(); n != 1 {
		t.Fatalf("the origin saw %d connections for sequential requests, want 1", n)
	}
}

// The agent decides where traffic may go. A hostname missing from its rules is refused, and
// the origin never sees a connection.
func TestAgentRefusesHostnameNotInItsRules(t *testing.T) {
	s := newTunnelScenario(t, "tun-1", forApp("other.example.com")) // agent knows a DIFFERENT host
	s.publish(t, "app.example.com", "tun-1")
	eventually(t, "the app to reach the edge", func() bool { return s.edge.router.Has("app.example.com") })
	eventually(t, "the agent to connect", func() bool { return s.tw.reg.Count("tun-1") == 1 })

	rec := s.do(get("app.example.com", "/"))
	if rec.Code != http.StatusBadGateway {
		t.Fatalf("want 502, got %d", rec.Code)
	}
	time.Sleep(100 * time.Millisecond)
	if n := s.origin.conns.Load(); n != 0 || s.origin.lastRequest() != nil {
		t.Fatalf("the origin was contacted despite the agent refusing (%d connections)", n)
	}
}

func TestNoTunnelConnectedIs502(t *testing.T) {
	s := newTunnelScenario(t, "tun-1", nil) // nobody connects
	s.publish(t, "app.example.com", "tun-1")
	eventually(t, "the app to reach the edge", func() bool { return s.edge.router.Has("app.example.com") })

	rec := s.do(get("app.example.com", "/"))
	if rec.Code != http.StatusBadGateway || !strings.Contains(rec.Body.String(), "request id") {
		t.Fatalf("want 502 with a request id, got %d %q", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), "tunnel") || strings.Contains(rec.Body.String(), "session") {
		t.Fatalf("internal detail leaked to the client: %q", rec.Body.String())
	}
}

func TestRevokedTunnelStopsServingAtOnce(t *testing.T) {
	const host = "app.example.com"
	s := newTunnelScenario(t, "tun-1", forApp(host))
	s.publish(t, host, "tun-1")
	eventually(t, "tunnel ready", statusIs(s.edge.router, host, http.StatusOK))

	if n := s.tw.reg.Revoke("tun-1"); n != 1 {
		t.Fatalf("Revoke closed %d sessions, want 1", n)
	}
	if code := s.do(get(host, "/")).Code; code != http.StatusBadGateway {
		t.Fatalf("a revoked tunnel still served traffic: %d", code)
	}
	// The agent then reconnects (in production its certificate would no longer be accepted).
	eventually(t, "service to resume after reconnect", statusIs(s.edge.router, host, http.StatusOK))
}

func TestAppNeedsExactlyOneBackend(t *testing.T) {
	_, priv := keypair(t)
	cp := newControlPlane(t, priv)
	for _, c := range []struct {
		name, body string
		want       int
	}{
		{"both origin and tunnel", `{"hostname":"a.example.com","origin_url":"http://10.0.0.5:80","tunnel_id":"tun-1"}`, 422},
		{"neither", `{"hostname":"a.example.com"}`, 422},
		{"malformed tunnel id", `{"hostname":"a.example.com","tunnel_id":"not valid!"}`, 422},
		{"tunnel id with a path", `{"hostname":"a.example.com","tunnel_id":"a/b"}`, 422},
		{"valid tunnel-backed app", `{"hostname":"a.example.com","tunnel_id":"tun-1"}`, 201},
	} {
		if code, body := cp.admin(t, "POST", "/v1/apps", c.body); code != c.want {
			t.Errorf("%s: want %d, got %d (%s)", c.name, c.want, code, body)
		}
	}
	if v, _ := cp.ms.CurrentVersion(context.Background()); v != 1 {
		t.Fatalf("only the valid request should have changed config, version=%d", v)
	}
}
