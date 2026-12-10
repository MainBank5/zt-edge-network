// Package wire defines what the edge writes at the start of every tunnel stream.
//
// Framing: 4-byte big-endian length, then that many bytes of JSON (max 4 KiB). ReadHeader
// reads EXACTLY the header and nothing more, so the bytes that follow on the stream are
// the proxied traffic, untouched. JSON is used because the toolchain has no protobuf
// generation step yet; the version field leaves room to change the encoding later.
//
// Only per-CONNECTION facts live here. A stream outlives a single HTTP request (keep-alive
// reuses it), so per-request facts such as the request id and client address stay in HTTP
// headers (X-Zt-Request-Id, X-Forwarded-For).
package wire

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
)

const (
	Version           = 1
	MaxHeaderBytes    = 4 << 10
	ProtocolHTTP      = "http"
	ProtocolWebSocket = "websocket"
)

var hostnameRe = regexp.MustCompile(`^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$`)

// ValidHostname reports whether h is a lowercase, well-formed DNS name.
func ValidHostname(h string) bool { return len(h) <= 253 && hostnameRe.MatchString(h) }

type StreamHeader struct {
	Version  int    `json:"v"`
	Hostname string `json:"hostname"`
	Protocol string `json:"protocol"`
}

func (h StreamHeader) validate() error {
	if h.Version != Version {
		return fmt.Errorf("wire: unsupported header version %d", h.Version)
	}
	if h.Protocol != ProtocolHTTP && h.Protocol != ProtocolWebSocket {
		return fmt.Errorf("wire: unsupported protocol %q", h.Protocol)
	}
	if !ValidHostname(h.Hostname) {
		return errors.New("wire: malformed hostname")
	}
	return nil
}

// WriteHeader writes the header in a single Write so it cannot interleave with later bytes.
func WriteHeader(w io.Writer, h StreamHeader) error {
	if err := h.validate(); err != nil {
		return err
	}
	body, err := json.Marshal(h)
	if err != nil {
		return err
	}
	buf := make([]byte, 4+len(body))
	binary.BigEndian.PutUint32(buf, uint32(len(body)))
	copy(buf[4:], body)
	_, err = w.Write(buf)
	return err
}

// ReadHeader is strict: bounded length, no unknown fields, no trailing data, valid values.
func ReadHeader(r io.Reader) (StreamHeader, error) {
	var lenBuf [4]byte
	if _, err := io.ReadFull(r, lenBuf[:]); err != nil {
		return StreamHeader{}, fmt.Errorf("wire: reading header length: %w", err)
	}
	n := binary.BigEndian.Uint32(lenBuf[:])
	if n == 0 || n > MaxHeaderBytes {
		return StreamHeader{}, fmt.Errorf("wire: header length %d out of range", n)
	}
	body := make([]byte, n)
	if _, err := io.ReadFull(r, body); err != nil {
		return StreamHeader{}, fmt.Errorf("wire: reading header: %w", err)
	}
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.DisallowUnknownFields()
	var h StreamHeader
	if err := dec.Decode(&h); err != nil {
		return StreamHeader{}, fmt.Errorf("wire: malformed header: %w", err)
	}
	if dec.More() {
		return StreamHeader{}, errors.New("wire: trailing data after header")
	}
	if err := h.validate(); err != nil {
		return StreamHeader{}, err
	}
	return h, nil
}
