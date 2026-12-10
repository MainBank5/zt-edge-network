package proxy

import (
	"context"
	"errors"
	"net"
	"net/http"
	"time"

	"github.com/MainBank5/zt-edge-network/internal/shared/mux"
	"github.com/MainBank5/zt-edge-network/internal/shared/wire"
)

var ErrNoTunnel = errors.New("no live tunnel session")

const streamHeaderTimeout = 5 * time.Second

// SessionPicker is satisfied by tunnels.Registry.
type SessionPicker interface {
	Pick(tunnelID string) (mux.Session, bool)
}

// NewTunnelTransport returns an http.Transport whose "dial" opens a stream on a live agent
// session and writes the stream header. Everything else (the reverse proxy, header
// stripping, error handling) is reused unchanged. One transport serves one (tunnel,
// hostname) pair, so the hostname in the header is fixed. HTTP/1.1 keep-alive reuses a
// stream across requests, which works because the agent just copies bytes.
func NewTunnelTransport(picker SessionPicker, tunnelID, hostname string) *http.Transport {
	return &http.Transport{
		Proxy: nil,
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			sess, ok := picker.Pick(tunnelID)
			if !ok {
				return nil, ErrNoTunnel
			}
			s, err := sess.OpenStream(ctx)
			if err != nil {
				return nil, err
			}
			_ = s.SetWriteDeadline(time.Now().Add(streamHeaderTimeout))
			err = wire.WriteHeader(s, wire.StreamHeader{
				Version: wire.Version, Hostname: hostname, Protocol: wire.ProtocolHTTP,
			})
			_ = s.SetWriteDeadline(time.Time{})
			if err != nil {
				s.Close()
				return nil, err
			}
			return s, nil
		},
		DisableCompression:    true, // a proxy forwards bytes; it must not transparently decode
		MaxIdleConnsPerHost:   16,
		IdleConnTimeout:       60 * time.Second,
		ResponseHeaderTimeout: 30 * time.Second,
	}
}
