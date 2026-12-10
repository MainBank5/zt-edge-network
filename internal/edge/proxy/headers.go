package proxy

import (
	"net/http"
	"strings"
)

// Headers a CLIENT must never be able to set toward an origin. Origins commonly
// trust these because "a proxy in front sets them": if the edge forwarded a
// client-supplied copy, anyone could log in as anyone (X-Forwarded-User) or fake
// their address (X-Real-IP). The edge is the first hop, so it drops them all.
//
// Credentials a client legitimately sends (Authorization, Cookie, X-Api-Key,
// X-Auth-Token) are deliberately NOT listed: they pass through untouched.
//
// If this edge is ever placed behind another proxy or CDN, the client-IP headers
// that proxy sets would be dropped too. Add an explicit trusted-proxy allowlist
// before doing that; never loosen this list.
var (
	spoofablePrefixes = []string{
		"X-Zt-",           // owned by the edge itself (request id now, identity in Phase 3)
		"X-Forwarded-",    // the edge re-sets For/Host/Proto itself; Prefix, Port, User... are client-controlled
		"X-Auth-Request-", // oauth2-proxy / nginx auth_request conventions
		"X-Authenticated-",
		"X-Webauth-",
		"X-Remote-",
		"Remote-", // Authelia-style Remote-User, Remote-Groups, ...
	}

	spoofableExact = canonicalSet(
		"Forwarded",
		"X-Real-Ip", "X-Client-Ip", "X-Cluster-Client-Ip", "True-Client-Ip",
		"Cf-Connecting-Ip", "Fastly-Client-Ip", "X-Original-Forwarded-For",
		"X-User", "X-Username", "X-User-Id", "X-User-Email", "X-Email",
		"X-Auth-User", "X-Auth-Email",
	)
)

func canonicalSet(names ...string) map[string]struct{} {
	m := make(map[string]struct{}, len(names))
	for _, n := range names {
		m[http.CanonicalHeaderKey(n)] = struct{}{}
	}
	return m
}

func isSpoofable(canonicalName string) bool {
	if _, ok := spoofableExact[canonicalName]; ok {
		return true
	}
	for _, p := range spoofablePrefixes {
		if strings.HasPrefix(canonicalName, p) {
			return true
		}
	}
	return false
}

// StripSpoofableHeaders removes client-controlled identity and address headers.
// It canonicalises each key first, so a non-canonical spelling cannot slip past.
func StripSpoofableHeaders(h http.Header) {
	for k := range h {
		if isSpoofable(http.CanonicalHeaderKey(k)) {
			delete(h, k)
		}
	}
}
