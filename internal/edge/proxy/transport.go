package proxy

import (
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"syscall"
	"time"
)

// DefaultGuard rejects destinations an origin should never legitimately have.
// Private ranges (10/8, 172.16/12, 192.168/16) are allowed: real origins live there.
func DefaultGuard(ip netip.Addr) error {
	ip = ip.Unmap()
	if ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() ||
		ip.IsUnspecified() || ip.IsMulticast() {
		return fmt.Errorf("blocked destination %s", ip)
	}
	return nil
}

// NewTransport builds the upstream transport. The guard runs in the dialer's
// Control hook, i.e. on the IP the kernel is about to connect to AFTER DNS
// resolution, which closes the "validated at creation, rebinds later" SSRF gap.
func NewTransport(guard func(netip.Addr) error) *http.Transport {
	d := &net.Dialer{
		Timeout:   5 * time.Second,
		KeepAlive: 30 * time.Second,
		Control: func(_, address string, _ syscall.RawConn) error {
			ap, err := netip.ParseAddrPort(address)
			if err != nil {
				return err
			}
			return guard(ap.Addr())
		},
	}
	return &http.Transport{
		Proxy:                 nil,  // never honour HTTP(S)_PROXY from the environment
		DisableCompression:    true, // a proxy forwards bytes; it must not transparently decode
		DialContext:           d.DialContext,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          256,
		MaxIdleConnsPerHost:   32,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: 30 * time.Second,
		ExpectContinueTimeout: time.Second,
	}
}
