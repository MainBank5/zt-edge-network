package proxy

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

var spoofedNames = []string{
	"X-Zt-User-Email",
	"X-Forwarded-User", "X-Forwarded-Email", "X-Forwarded-Groups", "X-Forwarded-Prefix", "X-Forwarded-Port",
	"X-Remote-User", "X-Remote-Group", "Remote-User", "Remote-Groups",
	"X-Auth-Request-User", "X-Auth-Request-Email", "X-Auth-Request-Access-Token",
	"X-Authenticated-User", "X-Webauth-User",
	"X-Real-Ip", "X-Client-Ip", "True-Client-Ip", "Cf-Connecting-Ip",
	"X-User", "X-User-Email", "X-Auth-User",
}

// Credentials a client legitimately sends must still reach the origin.
var legitHeaders = map[string]string{
	"Authorization": "Bearer t0ken",
	"Cookie":        "session=abc",
	"X-Api-Key":     "key-123",
	"X-Auth-Token":  "tok-456",
	"Accept":        "text/html",
	"User-Agent":    "unit-test",
	"X-Custom-App":  "keep-me",
}

func TestSpoofableHeadersAreStripped(t *testing.T) {
	var seen http.Request
	r := routerFor(t, allowAll, echoOrigin(t, &seen).URL)

	req := httptest.NewRequest("GET", "http://app.example.com/", nil)
	for _, h := range spoofedNames {
		req.Header.Set(h, "attacker")
	}
	req.Header["x-auth-request-groups"] = []string{"admin"} // non-canonical key, inserted directly
	for k, v := range legitHeaders {
		req.Header.Set(k, v)
	}
	r.ServeHTTP(httptest.NewRecorder(), req)

	for _, h := range append(spoofedNames, "X-Auth-Request-Groups") {
		if v := seen.Header.Get(h); v != "" {
			t.Errorf("%s reached the origin with value %q", h, v)
		}
	}
	for k, want := range legitHeaders {
		if got := seen.Header.Get(k); got != want {
			t.Errorf("legitimate header %s was altered: got %q, want %q", k, got, want)
		}
	}
	// The edge's own forwarding headers are still set, from the real peer.
	if got := seen.Header.Get("X-Forwarded-For"); got != "192.0.2.1" {
		t.Errorf("X-Forwarded-For should come from the real peer, got %q", got)
	}
}

func TestStripSpoofableHeadersCanonicalises(t *testing.T) {
	h := http.Header{
		"x-forwarded-user":  {"a"}, // lower-case spelling must not slip through
		"X-FORWARDED-EMAIL": {"b"},
		"Authorization":     {"keep"},
	}
	StripSpoofableHeaders(h)
	if len(h) != 1 || h.Get("Authorization") != "keep" {
		t.Fatalf("unexpected headers left: %v", h)
	}
}
