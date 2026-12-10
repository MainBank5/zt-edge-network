package api

import (
	"errors"
	"net"
	"net/netip"
	"net/url"
	"regexp"
	"strings"
)

var hostnameRe = regexp.MustCompile(`^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$`)

func validateHostname(h string) error {
	if h != strings.ToLower(h) || !hostnameRe.MatchString(h) {
		return errors.New("hostname must be a lowercase DNS name, e.g. app.example.com")
	}
	return nil
}

// validateOrigin is the first SSRF guard: reject obviously dangerous origins at
// creation time. It is NOT sufficient alone (DNS can change after validation),
// so the edge also re-checks the resolved IP at dial time.
// Private RANGES (10/8, 172.16/12, 192.168/16) stay allowed on purpose: that is
// where legitimate origins live. Loopback is allowed only when allowLoopback is
// set, which exists for local development and tests.
func validateOrigin(raw string, allowLoopback bool) error {
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" {
		return errors.New("origin_url must be an http(s) URL with a host")
	}
	if u.User != nil {
		return errors.New("origin_url must not contain credentials")
	}
	if ip, err := netip.ParseAddr(u.Hostname()); err == nil {
		if (ip.IsLoopback() && !allowLoopback) || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() ||
			ip.IsUnspecified() || ip.IsMulticast() {
			return errors.New("origin_url points at a disallowed address")
		}
	} else if strings.EqualFold(u.Hostname(), "localhost") && !allowLoopback {
		return errors.New("origin_url points at a disallowed address")
	}
	if p := u.Port(); p != "" {
		if _, err := net.LookupPort("tcp", p); err != nil {
			return errors.New("invalid port")
		}
	}
	return nil
}
