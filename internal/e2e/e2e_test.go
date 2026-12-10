// Package e2e boots a real control plane (HTTP API + in-memory store), a real edge
// (syncer + router + proxy) and a fake origin inside one process, and checks the
// system-level claims from the threat model. No Postgres, no network, no root.
package e2e

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/MainBank5/zt-edge-network/internal/controlplane/api"
	"github.com/MainBank5/zt-edge-network/internal/controlplane/memstore"
	"github.com/MainBank5/zt-edge-network/internal/edge/proxy"
	"github.com/MainBank5/zt-edge-network/internal/edge/syncer"
	"github.com/MainBank5/zt-edge-network/internal/shared/config"
	"github.com/MainBank5/zt-edge-network/internal/shared/signing"
)

const waitFor = 5 * time.Second

// ---------- harness ----------

func quietLog() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

func keypair(t *testing.T) (ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return pub, priv
}

func newOrigin(t *testing.T) *httptest.Server {
	t.Helper()
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "hello from origin")
	}))
	t.Cleanup(s.Close)
	return s
}

type controlPlane struct {
	ts      *httptest.Server
	ms      *memstore.Store
	apiKey  string
	edgeTok string
}

// newControlPlane registers its cleanup BEFORE any edge is started, so edges are
// stopped first (t.Cleanup is LIFO) and held long-polls never block the server close.
func newControlPlane(t *testing.T, priv ed25519.PrivateKey) *controlPlane {
	t.Helper()
	ms := memstore.New()
	_, edgeTok := ms.NewEdge("edge-1", "test")
	srv := &api.Server{
		Store:                ms,
		Signer:               signing.Ed25519Signer{Key: priv},
		Bcast:                api.NewBroadcaster(),
		Log:                  quietLog(),
		AllowLoopbackOrigins: true, // the fake origin lives on 127.0.0.1
	}
	ts := httptest.NewServer(srv.Routes())
	t.Cleanup(ts.Close)
	return &controlPlane{ts: ts, ms: ms, apiKey: ms.NewAdminKey("test-admin"), edgeTok: edgeTok}
}

func (c *controlPlane) call(t *testing.T, method, path, body, key string) (int, []byte) {
	t.Helper()
	req, err := http.NewRequest(method, c.ts.URL+path, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	if key != "" {
		req.Header.Set("Authorization", "Bearer "+key)
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, b
}

func (c *controlPlane) admin(t *testing.T, method, path, body string) (int, []byte) {
	t.Helper()
	return c.call(t, method, path, body, c.apiKey)
}

func (c *controlPlane) createApp(t *testing.T, host, origin string) string {
	t.Helper()
	code, body := c.admin(t, "POST", "/v1/apps", `{"hostname":"`+host+`","origin_url":"`+origin+`"}`)
	if code != http.StatusCreated {
		t.Fatalf("create %s: %d %s", host, code, body)
	}
	var a struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(body, &a); err != nil || a.ID == "" {
		t.Fatalf("bad create response %q: %v", body, err)
	}
	return a.ID
}

type edge struct {
	router *proxy.Router
	sy     *syncer.Syncer
	stop   context.CancelFunc
}

// startEdge wires an edge exactly like cmd/edge does, minus TLS. The upstream guard
// is permissive because the fake origin is on loopback; the guard itself is covered
// in the proxy package tests.
func startEdge(t *testing.T, cpURL, token string, pub ed25519.PublicKey, statePath string) *edge {
	t.Helper()
	return startEdgeWithTunnels(t, cpURL, token, pub, statePath, nil)
}

// startEdgeWithTunnels is startEdge plus tunnel-backed routes served from picker.
func startEdgeWithTunnels(t *testing.T, cpURL, token string, pub ed25519.PublicKey, statePath string, picker proxy.SessionPicker) *edge {
	t.Helper()
	log := quietLog()
	router := proxy.NewRouter(log, proxy.NewTransport(func(netip.Addr) error { return nil }))
	if picker != nil {
		router.SetTunnels(picker)
	}
	sy := &syncer.Syncer{
		Source:   syncer.NewHTTPSource(cpURL, token),
		Verifier: signing.Ed25519Verifier{Keys: []ed25519.PublicKey{pub}},
		Applier:  router,
		Persist:  syncer.FileStore{Path: statePath},
		Log:      log,
	}
	sy.LoadLastKnownGood()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go func() { _ = sy.Run(ctx) }()
	return &edge{router: router, sy: sy, stop: cancel}
}

// via sends a request through the edge router (no TLS) and returns status and body.
func via(r *proxy.Router, host string) (int, string) {
	rec := httptest.NewRecorder()
	r.ServeHTTP(rec, httptest.NewRequest("GET", "http://"+host+"/", nil))
	return rec.Code, rec.Body.String()
}

func eventually(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(waitFor)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("timed out after %s waiting for: %s", waitFor, what)
}

func statusIs(r *proxy.Router, host string, want int) func() bool {
	return func() bool { code, _ := via(r, host); return code == want }
}

// stubCP serves pre-built envelopes, one per request, then idles with 304s. It lets
// tests play a hostile or buggy control plane without running the real one.
type stubCP struct {
	ts    *httptest.Server
	calls atomic.Int32
}

func newStubCP(t *testing.T, envs ...*signing.Envelope) *stubCP {
	t.Helper()
	s := &stubCP{}
	s.ts = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := int(s.calls.Add(1)) - 1
		if n < len(envs) {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(envs[n])
			return
		}
		select { // idle like a real long-poll, so the edge does not spin
		case <-r.Context().Done():
		case <-time.After(300 * time.Millisecond):
		}
		w.WriteHeader(http.StatusNotModified)
	}))
	t.Cleanup(s.ts.Close)
	return s
}

func seal(t *testing.T, priv ed25519.PrivateKey, version int64, host, origin string) *signing.Envelope {
	t.Helper()
	env, err := signing.Seal(signing.Ed25519Signer{Key: priv}, config.Snapshot{
		Version:  version,
		IssuedAt: time.Now().UTC(),
		Apps:     []config.App{{Hostname: host, OriginURL: origin}},
	})
	if err != nil {
		t.Fatal(err)
	}
	return &env
}

// ---------- tests ----------

// Phase 1 demo, automated: publish, serve, disable, re-enable, delete.
func TestPublishServeAndUnpublish(t *testing.T) {
	pub, priv := keypair(t)
	cp, origin := newControlPlane(t, priv), newOrigin(t)
	e := startEdge(t, cp.ts.URL, cp.edgeTok, pub, filepath.Join(t.TempDir(), "snapshot.json"))
	const host = "app.example.com"

	if code, _ := via(e.router, host); code != http.StatusNotFound {
		t.Fatalf("unpublished host should be 404, got %d", code)
	}

	id := cp.createApp(t, host, origin.URL)
	eventually(t, "edge to serve the new app", statusIs(e.router, host, http.StatusOK))
	if _, body := via(e.router, host); body != "hello from origin" {
		t.Fatalf("wrong body through the edge: %q", body)
	}

	if code, b := cp.admin(t, "PATCH", "/v1/apps/"+id, `{"enabled":false}`); code != http.StatusOK {
		t.Fatalf("disable: %d %s", code, b)
	}
	eventually(t, "edge to stop serving a disabled app", statusIs(e.router, host, http.StatusNotFound))

	if code, b := cp.admin(t, "PATCH", "/v1/apps/"+id, `{"enabled":true}`); code != http.StatusOK {
		t.Fatalf("enable: %d %s", code, b)
	}
	eventually(t, "edge to serve the re-enabled app", statusIs(e.router, host, http.StatusOK))

	if code, b := cp.admin(t, "DELETE", "/v1/apps/"+id, ""); code != http.StatusNoContent {
		t.Fatalf("delete: %d %s", code, b)
	}
	eventually(t, "edge to stop serving a deleted app", statusIs(e.router, host, http.StatusNotFound))

	actions := []string{}
	for _, a := range cp.ms.Audit() {
		actions = append(actions, a.Action)
	}
	if got := strings.Join(actions, ","); got != "app.create,app.update,app.update,app.delete" {
		t.Fatalf("audit trail wrong: %s", got)
	}
}

// Threat model: "Config tampering / rogue control plane". A server that signs with a
// key the edge does not trust must never change routing, however plausible its data.
func TestEdgeIgnoresConfigSignedByUntrustedKey(t *testing.T) {
	pub, _ := keypair(t)
	_, rogue := keypair(t)
	origin := newOrigin(t)
	stub := newStubCP(t, seal(t, rogue, 1, "evil.example.com", origin.URL))

	e := startEdge(t, stub.ts.URL, "zte_irrelevant", pub, filepath.Join(t.TempDir(), "snapshot.json"))
	eventually(t, "edge to poll the rogue server", func() bool { return stub.calls.Load() >= 1 })
	time.Sleep(300 * time.Millisecond) // let the edge finish (and reject) the snapshot

	if e.router.Has("evil.example.com") || e.sy.Version() != 0 {
		t.Fatalf("edge applied a snapshot signed by an untrusted key (version=%d)", e.sy.Version())
	}
	if code, _ := via(e.router, "evil.example.com"); code != http.StatusNotFound {
		t.Fatalf("rogue hostname is routable: %d", code)
	}
}

// Threat model: "Rollback". A validly signed but OLDER snapshot (replayed by an
// attacker or served by a restored backup) must not replace newer config.
func TestEdgeRejectsOlderSignedSnapshot(t *testing.T) {
	pub, priv := keypair(t)
	origin := newOrigin(t)
	stub := newStubCP(t,
		seal(t, priv, 5, "current.example.com", origin.URL),
		seal(t, priv, 3, "stale.example.com", origin.URL), // valid signature, older version
	)

	e := startEdge(t, stub.ts.URL, "zte_irrelevant", pub, filepath.Join(t.TempDir(), "snapshot.json"))
	eventually(t, "edge to apply version 5", func() bool { return e.sy.Version() == 5 })
	eventually(t, "edge to poll again and see version 3", func() bool { return stub.calls.Load() >= 2 })
	time.Sleep(300 * time.Millisecond)

	if e.sy.Version() != 5 || !e.router.Has("current.example.com") || e.router.Has("stale.example.com") {
		t.Fatalf("rollback was applied (version=%d)", e.sy.Version())
	}
}

// Threat model: "Stolen edge token". Revoking an edge must stop it receiving new
// config, including via a long-poll that was already being held when it was revoked.
// (Writing this test exposed exactly that gap; see recheckEdge in the control plane.)
func TestRevokedEdgeStopsReceivingConfig(t *testing.T) {
	pub, priv := keypair(t)
	cp, origin := newControlPlane(t, priv), newOrigin(t)
	e := startEdge(t, cp.ts.URL, cp.edgeTok, pub, filepath.Join(t.TempDir(), "snapshot.json"))

	cp.createApp(t, "a.example.com", origin.URL)
	eventually(t, "edge to serve a.example.com", statusIs(e.router, "a.example.com", http.StatusOK))

	cp.ms.RevokeEdge("edge-1")
	cp.createApp(t, "b.example.com", origin.URL) // wakes the held long-poll
	time.Sleep(1500 * time.Millisecond)          // ample time for a leak to show up

	if code, _ := via(e.router, "b.example.com"); code != http.StatusNotFound {
		t.Fatalf("revoked edge received new config (b.example.com -> %d)", code)
	}
	if code, _ := via(e.router, "a.example.com"); code != http.StatusOK {
		t.Fatalf("revoked edge should keep serving its last config, got %d", code)
	}
	if e.sy.Version() != 1 {
		t.Fatalf("revoked edge advanced to version %d", e.sy.Version())
	}
}

// Availability: the control plane is not in the data path. A restarted edge must
// serve from its saved snapshot even when the control plane is gone.
func TestEdgeServesFromSavedConfigWhenControlPlaneIsDown(t *testing.T) {
	pub, priv := keypair(t)
	cp, origin := newControlPlane(t, priv), newOrigin(t)
	state := filepath.Join(t.TempDir(), "snapshot.json")

	e1 := startEdge(t, cp.ts.URL, cp.edgeTok, pub, state)
	cp.createApp(t, "app.example.com", origin.URL)
	eventually(t, "edge to serve the app", statusIs(e1.router, "app.example.com", http.StatusOK))
	eventually(t, "snapshot to be persisted", func() bool { _, err := os.Stat(state); return err == nil })

	e1.stop()
	cp.ts.Close() // control plane gone

	e2 := startEdge(t, cp.ts.URL, cp.edgeTok, pub, state) // "restart"
	if code, body := via(e2.router, "app.example.com"); code != http.StatusOK || body != "hello from origin" {
		t.Fatalf("restarted edge did not serve saved config: %d %q", code, body)
	}
}

func TestHeartbeatReportsAppliedVersion(t *testing.T) {
	pub, priv := keypair(t)
	cp, origin := newControlPlane(t, priv), newOrigin(t)
	e := startEdge(t, cp.ts.URL, cp.edgeTok, pub, filepath.Join(t.TempDir(), "snapshot.json"))

	cp.createApp(t, "app.example.com", origin.URL)
	eventually(t, "edge to apply version 1", func() bool { return e.sy.Version() == 1 })

	src := syncer.NewHTTPSource(cp.ts.URL, cp.edgeTok)
	if err := src.Heartbeat(context.Background(), e.sy.Version()); err != nil {
		t.Fatal(err)
	}
	if got := cp.ms.AppliedVersion("edge-1"); got != 1 {
		t.Fatalf("control plane recorded applied version %d, want 1", got)
	}
}

// API boundary: credentials are not interchangeable, bad input never reaches the
// store, and a rejected request must not change served config.
func TestAdminAPIRejectsBadRequests(t *testing.T) {
	_, priv := keypair(t)
	cp := newControlPlane(t, priv)
	good := `{"hostname":"a.example.com","origin_url":"http://10.0.0.5:8080"}`

	for _, c := range []struct {
		name, key, method, path, body string
		want                          int
	}{
		{"no credentials", "", "GET", "/v1/apps", "", 401},
		{"unknown credentials", "ztk_nope", "GET", "/v1/apps", "", 401},
		{"edge token on the admin API", cp.edgeTok, "GET", "/v1/apps", "", 401},
		{"admin key on the edge API", cp.apiKey, "GET", "/v1/edge/config?since=0", "", 401},
		{"metadata IP as origin", cp.apiKey, "POST", "/v1/apps",
			`{"hostname":"a.example.com","origin_url":"http://169.254.169.254/latest/meta-data"}`, 422},
		{"uppercase hostname", cp.apiKey, "POST", "/v1/apps",
			`{"hostname":"A.Example.com","origin_url":"http://10.0.0.5"}`, 422},
		{"unknown JSON field", cp.apiKey, "POST", "/v1/apps",
			`{"hostname":"a.example.com","origin_url":"http://10.0.0.5","admin":true}`, 400},
		{"malformed JSON", cp.apiKey, "POST", "/v1/apps", `{`, 400},
		{"unknown app id", cp.apiKey, "GET", "/v1/apps/nope", "", 404},
	} {
		if code, body := cp.call(t, c.method, c.path, c.body, c.key); code != c.want {
			t.Errorf("%s: want %d, got %d (%s)", c.name, c.want, code, body)
		}
	}

	if v, _ := cp.ms.CurrentVersion(context.Background()); v != 0 {
		t.Fatalf("rejected requests changed served config: version=%d", v)
	}

	// Sanity: the same endpoint accepts a well-formed request, and a duplicate conflicts.
	if code, b := cp.admin(t, "POST", "/v1/apps", good); code != http.StatusCreated {
		t.Fatalf("valid create: %d %s", code, b)
	}
	if code, _ := cp.admin(t, "POST", "/v1/apps", good); code != http.StatusConflict {
		t.Fatalf("duplicate hostname: want 409, got %d", code)
	}
}
