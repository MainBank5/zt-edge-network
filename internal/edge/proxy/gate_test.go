package proxy

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	"github.com/MainBank5/zt-edge-network/internal/shared/config"
)

func gateRouter() *Router {
	r := NewRouter(quietLog(), NewTransport(allowAll))
	r.Apply(&config.Snapshot{Version: 1, Apps: []config.App{
		{Hostname: "app.example.com", OriginURL: "http://10.0.0.5:8080"},
	}})
	return r
}

func TestAllowCertificate(t *testing.T) {
	r := gateRouter()
	for name, wantErr := range map[string]bool{
		"app.example.com":      false,
		"APP.Example.com":      false, // SNI is case-insensitive
		"app.example.com.":     false, // trailing dot
		"other.example.com":    true,
		"evil.app.example.com": true, // a subdomain of a served host is not a served host
		"example.com":          true,
		"203.0.113.7":          true, // IP-literal SNI
		"":                     true,
	} {
		if err := r.AllowCertificate(context.Background(), name); (err != nil) != wantErr {
			t.Errorf("%q: wantErr=%v got %v", name, wantErr, err)
		}
	}
}

func TestRedirectToHTTPS(t *testing.T) {
	h := gateRouter().RedirectToHTTPS()

	do := func(target, host string) *httptest.ResponseRecorder {
		req := httptest.NewRequest("GET", target, nil)
		if host != "" {
			req.Host = host
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}

	rec := do("http://app.example.com/a?b=1", "")
	if rec.Code != http.StatusPermanentRedirect || rec.Header().Get("Location") != "https://app.example.com/a?b=1" {
		t.Fatalf("known host: %d %q", rec.Code, rec.Header().Get("Location"))
	}

	rec = do("http://app.example.com/a", "APP.example.com:80") // port and case are normalised
	if loc := rec.Header().Get("Location"); rec.Code != http.StatusPermanentRedirect || loc != "https://app.example.com/a" {
		t.Fatalf("host with port: %d %q", rec.Code, loc)
	}

	rec = do("http://unknown.example.com/", "")
	if rec.Code != http.StatusNotFound || rec.Header().Get("Location") != "" {
		t.Fatalf("unknown host must 404 with no redirect: %d %q", rec.Code, rec.Header().Get("Location"))
	}

	// A path that looks like a protocol-relative URL must not change the redirect target host.
	rec = do("http://app.example.com//evil.example.net/x", "")
	u, err := url.Parse(rec.Header().Get("Location"))
	if err != nil || u.Host != "app.example.com" {
		t.Fatalf("open redirect via path: Location=%q", rec.Header().Get("Location"))
	}
}
