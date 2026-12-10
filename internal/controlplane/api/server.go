package api

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"sync"

	"github.com/MainBank5/zt-edge-network/internal/controlplane/store"
	"github.com/MainBank5/zt-edge-network/internal/shared/signing"
)

type Server struct {
	Store  store.Store
	Signer signing.Signer
	Bcast  *Broadcaster
	Log    *slog.Logger

	// AllowLoopbackOrigins relaxes the origin SSRF check for loopback addresses.
	// For local development and tests ONLY; never set it in production.
	AllowLoopbackOrigins bool
}

func (s *Server) Routes() http.Handler {
	mux := http.NewServeMux()

	// Admin API
	mux.Handle("POST /v1/apps", s.admin(s.createApp))
	mux.Handle("GET /v1/apps", s.admin(s.listApps))
	mux.Handle("GET /v1/apps/{id}", s.admin(s.getApp))
	mux.Handle("PATCH /v1/apps/{id}", s.admin(s.patchApp))
	mux.Handle("DELETE /v1/apps/{id}", s.admin(s.deleteApp))

	// Edge sync API
	mux.Handle("GET /v1/edge/config", s.edge(s.edgeConfig))
	mux.Handle("POST /v1/edge/heartbeat", s.edge(s.edgeHeartbeat))

	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) })

	return limitBody(mux, 1<<20) // 1 MiB cap on request bodies
}

// ---- auth middleware ----

type actorKey struct{}
type edgeKey struct{}

func bearer(r *http.Request) (string, bool) {
	h := r.Header.Get("Authorization")
	if !strings.HasPrefix(h, "Bearer ") {
		return "", false
	}
	return strings.TrimPrefix(h, "Bearer "), true
}

func hashToken(tok string) []byte {
	sum := sha256.Sum256([]byte(tok))
	return sum[:]
}

func (s *Server) admin(next http.HandlerFunc) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		tok, ok := bearer(r)
		if !ok {
			s.deny(w, r, "admin", "missing_bearer", nil)
			return
		}
		name, err := s.Store.AdminByKeyHash(r.Context(), hashToken(tok))
		if err != nil {
			s.deny(w, r, "admin", "unknown_or_revoked", err)
			return
		}
		next(w, r.WithContext(context.WithValue(r.Context(), actorKey{}, name)))
	})
}

func (s *Server) edge(next http.HandlerFunc) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		tok, ok := bearer(r)
		if !ok {
			s.deny(w, r, "edge", "missing_bearer", nil)
			return
		}
		e, err := s.Store.EdgeByTokenHash(r.Context(), hashToken(tok))
		if err != nil {
			s.deny(w, r, "edge", "unknown_or_revoked", err)
			return
		}
		next(w, r.WithContext(context.WithValue(r.Context(), edgeKey{}, e)))
	})
}

// deny answers a failed authentication.
//
// Only a definite "no such credential" is a 401. Anything else is a backend failure
// and surfaces as a 500: otherwise a database outage looks like a wave of bad logins
// and hides the real problem. Clients get the same generic body either way, so the
// response does not reveal whether a credential exists or was revoked.
//
// Failures are logged with endpoint, reason, source and the credential KIND (its
// non-secret "ztk_"/"zte_" prefix, which exposes an edge token used on the admin API).
// The token itself is never logged.
func (s *Server) deny(w http.ResponseWriter, r *http.Request, endpoint, reason string, err error) {
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		s.Log.Error("authentication backend error",
			"endpoint", endpoint, "method", r.Method, "path", r.URL.Path, "err", err)
		writeErr(w, http.StatusInternalServerError, "internal error")
		return
	}
	s.Log.Warn("authentication failed",
		"endpoint", endpoint, "reason", reason, "token_kind", tokenKind(r),
		"remote", remoteIP(r), "method", r.Method, "path", r.URL.Path)
	writeErr(w, http.StatusUnauthorized, "invalid credentials")
}

func tokenKind(r *http.Request) string {
	tok, ok := bearer(r)
	if !ok || tok == "" {
		return "none"
	}
	for _, p := range []string{"ztk_", "zte_"} {
		if strings.HasPrefix(tok, p) {
			return p
		}
	}
	return "unknown"
}

// remoteIP is the TCP peer, deliberately not X-Forwarded-For (client-controlled).
func remoteIP(r *http.Request) string {
	if host, _, err := net.SplitHostPort(r.RemoteAddr); err == nil {
		return host
	}
	return r.RemoteAddr
}

func actor(r *http.Request) string { n, _ := r.Context().Value(actorKey{}).(string); return n }
func edgeFrom(r *http.Request) store.Edge {
	e, _ := r.Context().Value(edgeKey{}).(store.Edge)
	return e
}

// ---- helpers ----

func limitBody(next http.Handler, n int64) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.Body = http.MaxBytesReader(w, r.Body, n)
		next.ServeHTTP(w, r)
	})
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, code int, msg string) {
	writeJSON(w, code, map[string]string{"error": msg})
}

func (s *Server) storeErr(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, store.ErrNotFound):
		writeErr(w, http.StatusNotFound, "not found")
	case errors.Is(err, store.ErrConflict):
		writeErr(w, http.StatusConflict, "already exists")
	default:
		s.Log.Error("store error", "err", err)
		writeErr(w, http.StatusInternalServerError, "internal error")
	}
}

// Broadcaster wakes every waiting long-poll when config changes.
// Single-process only; swap for Postgres LISTEN/NOTIFY when you run >1 control-plane replica.
type Broadcaster struct {
	mu sync.Mutex
	ch chan struct{}
}

func NewBroadcaster() *Broadcaster { return &Broadcaster{ch: make(chan struct{})} }

func (b *Broadcaster) Wait() <-chan struct{} {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.ch
}

func (b *Broadcaster) Notify() {
	b.mu.Lock()
	close(b.ch)
	b.ch = make(chan struct{})
	b.mu.Unlock()
}
