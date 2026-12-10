package forward

import (
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"

	"github.com/MainBank5/zt-edge-network/internal/shared/wire"
)

// Rules maps a public hostname to the local target the agent may dial for it. They are the
// ONLY thing that decides where traffic goes: the edge sends a hostname, never an address,
// so it cannot make the agent connect anywhere it was not configured to.
type Rules struct{ m map[string]string }

func NewRules(m map[string]string) (*Rules, error) {
	if len(m) == 0 {
		return nil, errors.New("forward: at least one ingress rule is required")
	}
	out := make(map[string]string, len(m))
	for host, target := range m {
		if !wire.ValidHostname(host) {
			return nil, fmt.Errorf("forward: invalid hostname %q", host)
		}
		if err := validTarget(target); err != nil {
			return nil, fmt.Errorf("forward: rule for %q: %w", host, err)
		}
		out[host] = target
	}
	return &Rules{m: out}, nil
}

func validTarget(t string) error {
	host, port, err := net.SplitHostPort(t)
	if err != nil || host == "" {
		return errors.New("target must look like host:port")
	}
	if n, err := strconv.Atoi(port); err != nil || n < 1 || n > 65535 {
		return errors.New("invalid port")
	}
	return nil
}

// ParseRules parses "app.example.com=127.0.0.1:3000,api.example.com=localhost:8080".
func ParseRules(spec string) (*Rules, error) {
	m := map[string]string{}
	for _, part := range strings.Split(spec, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		host, target, ok := strings.Cut(part, "=")
		if !ok {
			return nil, fmt.Errorf("forward: rule %q must look like hostname=host:port", part)
		}
		host, target = strings.TrimSpace(host), strings.TrimSpace(target)
		if _, dup := m[host]; dup {
			return nil, fmt.Errorf("forward: duplicate rule for %q", host)
		}
		m[host] = target
	}
	return NewRules(m)
}

// Lookup is an exact match; there are no wildcards or fallbacks.
func (r *Rules) Lookup(host string) (string, bool) {
	t, ok := r.m[host]
	return t, ok
}
