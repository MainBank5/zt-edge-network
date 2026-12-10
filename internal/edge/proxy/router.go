// Package proxy routes inbound requests to origins by Host header.
package proxy

import (
	"crypto/rand"
	"encoding/hex"
	"log/slog"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/MainBank5/zt-edge-network/internal/shared/config"
)

// HeaderRequestID is owned by the edge. Inbound copies of anything under "X-Zt-" are
// always stripped (see headers.go), so an origin can trust these headers.
const HeaderRequestID = "X-Zt-Request-Id"

type table struct {
	byHost map[string]http.Handler
}

// Router holds an immutable routing table behind an atomic pointer: the hot path
// takes no locks, and a snapshot swap is a single pointer store.
type Router struct {
	log       *slog.Logger
	transport http.RoundTripper
	tunnels   SessionPicker // nil when this edge does not run a tunnel listener
	t         atomic.Pointer[table]

	mu       sync.Mutex // guards tunnelRT; Apply is its only writer
	tunnelRT map[string]*http.Transport
}

func NewRouter(log *slog.Logger, transport http.RoundTripper) *Router {
	r := &Router{log: log, transport: transport, tunnelRT: map[string]*http.Transport{}}
	r.t.Store(&table{byHost: map[string]http.Handler{}})
	return r
}

// SetTunnels enables tunnel-backed apps. Call it before the first Apply.
func (r *Router) SetTunnels(p SessionPicker) { r.tunnels = p }

// Apply builds a fresh table from the snapshot and swaps it in atomically.
//
// An app is served either by a tunnel (tunnel_id) or directly (origin_url). The API enforces
// "exactly one"; if a snapshot somehow carries both, the tunnel wins, because it is the
// stricter path (the origin needs no inbound port).
func (r *Router) Apply(s *config.Snapshot) {
	r.mu.Lock()
	defer r.mu.Unlock()

	next := &table{byHost: make(map[string]http.Handler, len(s.Apps))}
	liveTunnelRT := map[string]bool{}

	for _, a := range s.Apps {
		host := NormalizeHost(a.Hostname)
		switch {
		case a.TunnelID != "":
			if r.tunnels == nil {
				r.log.Warn("skipping tunnel-backed app: tunnels are not enabled on this edge", "hostname", a.Hostname)
				continue
			}
			// Reuse the transport across config updates so pooled streams survive an
			// unrelated change; it is closed below when its route disappears.
			key := a.TunnelID + "\x00" + host
			rt := r.tunnelRT[key]
			if rt == nil {
				rt = NewTunnelTransport(r.tunnels, a.TunnelID, host)
				r.tunnelRT[key] = rt
			}
			liveTunnelRT[key] = true
			next.byHost[host] = r.newProxy(&url.URL{Scheme: "http", Host: host}, rt)

		case a.OriginURL != "":
			u, err := url.Parse(a.OriginURL)
			if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
				r.log.Warn("skipping app with bad origin", "hostname", a.Hostname)
				continue
			}
			next.byHost[host] = r.newProxy(u, r.transport)

		default:
			r.log.Warn("skipping app with no origin and no tunnel", "hostname", a.Hostname)
		}
	}

	for key, rt := range r.tunnelRT {
		if !liveTunnelRT[key] {
			rt.CloseIdleConnections()
			delete(r.tunnelRT, key)
		}
	}

	r.t.Store(next)
	r.log.Info("routing table applied", "version", s.Version, "routes", len(next.byHost))
}

// Has reports whether a hostname is served. The TLS layer uses it to decide
// whether to obtain a certificate, so nobody can make the edge request certs
// for names it does not serve.
func (r *Router) Has(host string) bool {
	_, ok := r.t.Load().byHost[NormalizeHost(host)]
	return ok
}

func (r *Router) ServeHTTP(w http.ResponseWriter, req *http.Request) {
	h, ok := r.t.Load().byHost[NormalizeHost(req.Host)]
	if !ok {
		http.Error(w, "no such app", http.StatusNotFound) // deny unknown hosts
		return
	}

	// Drop every inbound header a client could use to impersonate the edge, an upstream
	// proxy or an authenticated user (see headers.go), then set our own.
	StripSpoofableHeaders(req.Header)
	id := newRequestID()
	req.Header.Set(HeaderRequestID, id)
	w.Header().Set(HeaderRequestID, id)

	h.ServeHTTP(w, req)
}

func (r *Router) newProxy(target *url.URL, rt http.RoundTripper) http.Handler {
	return &httputil.ReverseProxy{
		Transport: rt,
		// Rewrite (not Director): the proxy removes inbound Forwarded / X-Forwarded-*
		// headers before calling it, so a client cannot spoof its own IP.
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.SetURL(target)
			pr.Out.Host = pr.In.Host // origin sees the public hostname
			pr.SetXForwarded()
		},
		ErrorHandler: func(w http.ResponseWriter, req *http.Request, err error) {
			id := req.Header.Get(HeaderRequestID)
			r.log.Warn("upstream error", "request_id", id, "host", req.Host, "err", err)
			// Details stay in the log; the client only gets the request id.
			http.Error(w, "bad gateway (request id "+id+")", http.StatusBadGateway)
		},
	}
}

// NormalizeHost lowercases, strips a port and any trailing dot.
func NormalizeHost(h string) string {
	if host, _, err := net.SplitHostPort(h); err == nil {
		h = host
	}
	return strings.ToLower(strings.TrimSuffix(h, "."))
}

func newRequestID() string {
	var b [8]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}
