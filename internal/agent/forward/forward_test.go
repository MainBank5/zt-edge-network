package forward

import (
	"context"
	"encoding/binary"
	"io"
	"log/slog"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/MainBank5/zt-edge-network/internal/shared/wire"
)

func quiet() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

// tcpEcho is a stand-in origin that echoes whatever it receives.
func tcpEcho(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() { _, _ = io.Copy(c, c); c.Close() }()
		}
	}()
	return ln.Addr().String()
}

// canary counts connections: if the forwarder ever dials it, a refusal test fails.
func canary(t *testing.T) (string, *atomic.Int32) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	var n atomic.Int32
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			n.Add(1)
			c.Close()
		}
	}()
	return ln.Addr().String(), &n
}

func newForwarder(t *testing.T, rules map[string]string) *Forwarder {
	t.Helper()
	r, err := NewRules(rules)
	if err != nil {
		t.Fatal(err)
	}
	return &Forwarder{Rules: r, Log: quiet()}
}

// runHandle drives Handle over an in-memory stream and reports whether it returned in time.
func runHandle(f *Forwarder, client func(c net.Conn)) bool {
	c, s := net.Pipe()
	defer c.Close()
	done := make(chan struct{})
	go func() {
		f.Handle(context.Background(), s)
		s.Close()
		close(done)
	}()
	client(c)
	select {
	case <-done:
		return true
	case <-time.After(2 * time.Second):
		return false
	}
}

func frame(body string) []byte {
	b := make([]byte, 4+len(body))
	binary.BigEndian.PutUint32(b, uint32(len(body)))
	copy(b[4:], body)
	return b
}

func TestForwardsBytesBothWays(t *testing.T) {
	f := newForwarder(t, map[string]string{"app.example.com": tcpEcho(t)})
	ok := runHandle(f, func(c net.Conn) {
		if err := wire.WriteHeader(c, wire.StreamHeader{Version: wire.Version, Hostname: "app.example.com", Protocol: wire.ProtocolHTTP}); err != nil {
			t.Error(err)
			return
		}
		_, _ = c.Write([]byte("ping"))
		buf := make([]byte, 4)
		if _, err := io.ReadFull(c, buf); err != nil || string(buf) != "ping" {
			t.Errorf("echo = %q, %v", buf, err)
		}
		c.Close() // the edge hangs up; the forwarder must wind down on its own
	})
	if !ok {
		t.Fatal("the handler did not finish after the stream closed")
	}
}

func TestForwarderRefusesUnknownHostname(t *testing.T) {
	addr, dialed := canary(t)
	f := newForwarder(t, map[string]string{"app.example.com": addr})
	ok := runHandle(f, func(c net.Conn) {
		_ = wire.WriteHeader(c, wire.StreamHeader{Version: wire.Version, Hostname: "other.example.com", Protocol: wire.ProtocolHTTP})
	})
	if !ok {
		t.Fatal("the handler did not return")
	}
	time.Sleep(100 * time.Millisecond)
	if n := dialed.Load(); n != 0 {
		t.Fatalf("the forwarder dialled a target for an unknown hostname (%d connections)", n)
	}
}

// Every malformed or hostile header must be refused BEFORE any dial. The "unknown field" case
// is the important one: an edge cannot name its own target.
func TestForwarderRefusesBadHeaders(t *testing.T) {
	addr, dialed := canary(t)
	f := newForwarder(t, map[string]string{"app.example.com": addr})

	for name, raw := range map[string][]byte{
		"oversized length":    {0xFF, 0xFF, 0xFF, 0xFF},
		"zero length":         {0, 0, 0, 0},
		"not JSON":            frame("hello"),
		"edge names a target": frame(`{"v":1,"hostname":"app.example.com","protocol":"http","target":"169.254.169.254:80"}`),
		"raw tcp":             frame(`{"v":1,"hostname":"app.example.com","protocol":"tcp"}`),
		"wrong version":       frame(`{"v":9,"hostname":"app.example.com","protocol":"http"}`),
		"uppercase hostname":  frame(`{"v":1,"hostname":"APP.example.com","protocol":"http"}`),
	} {
		ok := runHandle(f, func(c net.Conn) { _, _ = c.Write(raw) })
		if !ok {
			t.Errorf("%s: the handler did not return", name)
		}
	}
	time.Sleep(100 * time.Millisecond)
	if n := dialed.Load(); n != 0 {
		t.Fatalf("a bad header caused %d dial(s)", n)
	}
}

func TestForwarderGivesUpOnSilentPeer(t *testing.T) {
	f := newForwarder(t, map[string]string{"app.example.com": "127.0.0.1:1"})
	f.HeaderTimeout = 100 * time.Millisecond
	if !runHandle(f, func(c net.Conn) {}) { // sends nothing at all
		t.Fatal("the handler waited forever for a header")
	}
}
