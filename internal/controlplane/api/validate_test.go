package api

import "testing"

func TestValidateHostname(t *testing.T) {
	for host, wantErr := range map[string]bool{
		"app.example.com":   false,
		"a-b.c.example.org": false,
		"App.Example.com":   true, // must be lowercase
		"localhost":         true, // needs a dot and a TLD
		"-bad.example.com":  true,
		"app..example.com":  true,
		"app.example.com/":  true,
		"":                  true,
	} {
		if err := validateHostname(host); (err != nil) != wantErr {
			t.Errorf("%q: wantErr=%v got %v", host, wantErr, err)
		}
	}
}

func TestValidateOrigin(t *testing.T) {
	cases := []struct {
		origin        string
		allowLoopback bool
		wantErr       bool
	}{
		{"http://10.0.0.5:8080", false, false}, // private ranges are legitimate origins
		{"https://app.internal.example.com", false, false},
		{"http://192.168.1.10", false, false},
		{"http://127.0.0.1:9000", false, true},
		{"http://localhost:3000", false, true},
		{"http://[::1]:80", false, true},
		{"http://169.254.169.254/latest/meta-data", false, true}, // cloud metadata
		{"http://0.0.0.0", false, true},
		{"http://224.0.0.1", false, true},
		{"ftp://10.0.0.5", false, true},
		{"http://user:pass@10.0.0.5", false, true},
		{"not a url", false, true},
		{"http://127.0.0.1:9000", true, false},            // dev/test opt-in
		{"http://169.254.169.254/latest", true, true},     // still blocked with the opt-in
	}
	for _, c := range cases {
		if err := validateOrigin(c.origin, c.allowLoopback); (err != nil) != c.wantErr {
			t.Errorf("%q (allowLoopback=%v): wantErr=%v got %v", c.origin, c.allowLoopback, c.wantErr, err)
		}
	}
}
