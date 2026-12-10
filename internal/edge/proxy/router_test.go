package proxy

import (
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"

	"github.com/MainBank5/zt-edge-network/internal/shared/config"
)

func quietLog() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

func allowAll(netip.Addr) error { return nil }

// echoOrigin records what the origin actually receives.
func echoOrigin(t *testing.T, seen *http.Request) *httptest.Server {
	t.Helper()
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		*seen = *r.Clone(r.Context())
		_, _ = io.WriteString(w, "ok")
	}))
	t.Cleanup(s.Close)
	return s
}

func routerFor(t *testing.T, guard func(netip.Addr) error, originURL string) *Router {
	t.Helper()
	r := NewRouter(quietLog(), NewTransport(guard))
	r.Apply(&config.Snapshot{Version: 1, Apps: []config.App{{Hostname: "app.example.com", OriginURL: originURL}}})
	return r
}

func TestUnknownHostIs404(t *testing.T) {
	var seen http.Request
	r := routerFor(t, allowAll, echoOrigin(t, &seen).URL)
	rec := httptest.NewRecorder()
	r.ServeHTTP(rec, httptest.NewRequest("GET", "http://nope.example.com/", nil))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("want 404, got %d", rec.Code)
	}
}

func TestRoutesAndPreservesHost(t *testing.T) {
	var seen http.Request
	r := routerFor(t, allowAll, echoOrigin(t, &seen).URL)
	rec := httptest.NewRecorder()
	req := httptest.NewRequest("GET", "http://APP.Example.com:443/path?q=1", nil)
	r.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || rec.Body.String() != "ok" {
		t.Fatalf("unexpected response: %d %q", rec.Code, rec.Body.String())
	}
	if seen.URL.Path != "/path" || seen.URL.RawQuery != "q=1" {
		t.Fatalf("wrong path at origin: %s", seen.URL)
	}
	if seen.Host != "APP.Example.com:443" {
		t.Fatalf("origin should see the public Host, got %q", seen.Host)
	}
}

func TestForgedEdgeHeadersAreStripped(t *testing.T) {
	var seen http.Request
	r := routerFor(t, allowAll, echoOrigin(t, &seen).URL)
	req := httptest.NewRequest("GET", "http://app.example.com/", nil)
	req.Header.Set("X-Zt-User-Email", "admin@example.com") // forged identity
	req.Header.Set("X-Zt-Request-Id", "forged")
	r.ServeHTTP(httptest.NewRecorder(), req)

	if got := seen.Header.Get("X-Zt-User-Email"); got != "" {
		t.Fatalf("forged identity header reached the origin: %q", got)
	}
	if got := seen.Header.Get(HeaderRequestID); got == "" || got == "forged" {
		t.Fatalf("request id should be edge-generated, got %q", got)
	}
}

func TestClientCannotSpoofForwardedFor(t *testing.T) {
	var seen http.Request
	r := routerFor(t, allowAll, echoOrigin(t, &seen).URL)
	req := httptest.NewRequest("GET", "http://app.example.com/", nil) // RemoteAddr 192.0.2.1
	req.Header.Set("X-Forwarded-For", "6.6.6.6")
	r.ServeHTTP(httptest.NewRecorder(), req)
	if got := seen.Header.Get("X-Forwarded-For"); got != "192.0.2.1" {
		t.Fatalf("X-Forwarded-For should be the real client IP, got %q", got)
	}
}

func TestDialGuardBlocksLoopbackOrigin(t *testing.T) {
	var seen http.Request
	origin := echoOrigin(t, &seen) // listens on 127.0.0.1
	r := routerFor(t, DefaultGuard, origin.URL)
	rec := httptest.NewRecorder()
	r.ServeHTTP(rec, httptest.NewRequest("GET", "http://app.example.com/", nil))
	if rec.Code != http.StatusBadGateway {
		t.Fatalf("want 502 from the dial guard, got %d", rec.Code)
	}
	if seen.Method != "" {
		t.Fatal("request reached a loopback origin despite the guard")
	}
}

func TestApplyReplacesTable(t *testing.T) {
	var seen http.Request
	r := routerFor(t, allowAll, echoOrigin(t, &seen).URL)
	if !r.Has("app.example.com") {
		t.Fatal("route missing after Apply")
	}
	r.Apply(&config.Snapshot{Version: 2})
	if r.Has("app.example.com") {
		t.Fatal("route survived a snapshot that removed it")
	}
}

func TestDefaultGuard(t *testing.T) {
	for addr, wantErr := range map[string]bool{
		"127.0.0.1":       true,
		"::1":             true,
		"169.254.169.254": true, // cloud metadata
		"0.0.0.0":         true,
		"224.0.0.1":       true,
		"10.0.0.5":        false, // private origins are legitimate
		"192.168.1.10":    false,
		"93.184.216.34":   false,
	} {
		err := DefaultGuard(netip.MustParseAddr(addr))
		if (err != nil) != wantErr {
			t.Errorf("%s: wantErr=%v got %v", addr, wantErr, err)
		}
	}
}
