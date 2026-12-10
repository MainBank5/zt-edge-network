package wire

import (
	"bytes"
	"encoding/binary"
	"testing"
)

func frame(body []byte) []byte {
	b := make([]byte, 4+len(body))
	binary.BigEndian.PutUint32(b, uint32(len(body)))
	copy(b[4:], body)
	return b
}

func TestHeaderRoundTrip(t *testing.T) {
	var buf bytes.Buffer
	want := StreamHeader{Version: Version, Hostname: "app.example.com", Protocol: ProtocolHTTP}
	if err := WriteHeader(&buf, want); err != nil {
		t.Fatal(err)
	}
	got, err := ReadHeader(&buf)
	if err != nil || got != want {
		t.Fatalf("round trip: got %+v, %v", got, err)
	}
	if buf.Len() != 0 {
		t.Fatalf("%d unread bytes left after the header", buf.Len())
	}
}

// The bytes after the header are the proxied HTTP request; reading the header must not eat them.
func TestReadHeaderDoesNotOverRead(t *testing.T) {
	var buf bytes.Buffer
	_ = WriteHeader(&buf, StreamHeader{Version: Version, Hostname: "app.example.com", Protocol: ProtocolHTTP})
	const payload = "GET / HTTP/1.1\r\nHost: app.example.com\r\n\r\n"
	buf.WriteString(payload)
	if _, err := ReadHeader(&buf); err != nil {
		t.Fatal(err)
	}
	if buf.String() != payload {
		t.Fatalf("payload corrupted: %q", buf.String())
	}
}

func TestReadHeaderRejectsBadInput(t *testing.T) {
	good := `"v":1,"hostname":"app.example.com","protocol":"http"`
	for name, raw := range map[string][]byte{
		"zero length":            {0, 0, 0, 0},
		"huge length":            {0xFF, 0xFF, 0xFF, 0xFF},
		"just over the limit":    {0, 0, 0x10, 0x01}, // 4097
		"truncated body":         append([]byte{0, 0, 0, 50}, []byte("short")...),
		"empty input":            {},
		"not JSON":               frame([]byte("hello")),
		"unknown field":          frame([]byte(`{` + good + `,"target":"169.254.169.254:80"}`)),
		"wrong version":          frame([]byte(`{"v":2,"hostname":"app.example.com","protocol":"http"}`)),
		"raw tcp is unsupported": frame([]byte(`{"v":1,"hostname":"app.example.com","protocol":"tcp"}`)),
		"uppercase hostname":     frame([]byte(`{"v":1,"hostname":"App.Example.com","protocol":"http"}`)),
		"empty hostname":         frame([]byte(`{"v":1,"hostname":"","protocol":"http"}`)),
		"ip as hostname":         frame([]byte(`{"v":1,"hostname":"10.0.0.5","protocol":"http"}`)),
		"trailing data":          frame([]byte(`{` + good + `}{` + good + `}`)),
	} {
		if h, err := ReadHeader(bytes.NewReader(raw)); err == nil {
			t.Errorf("%s: accepted as %+v", name, h)
		}
	}
}

func TestWriteHeaderRejectsInvalid(t *testing.T) {
	var buf bytes.Buffer
	for _, h := range []StreamHeader{
		{Version: 0, Hostname: "app.example.com", Protocol: ProtocolHTTP},
		{Version: Version, Hostname: "App.example.com", Protocol: ProtocolHTTP},
		{Version: Version, Hostname: "app.example.com", Protocol: "tcp"},
	} {
		if err := WriteHeader(&buf, h); err == nil {
			t.Errorf("invalid header %+v was written", h)
		}
	}
	if buf.Len() != 0 {
		t.Fatal("bytes were written for an invalid header")
	}
}
