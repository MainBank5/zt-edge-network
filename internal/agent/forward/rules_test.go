package forward

import "testing"

func TestParseRules(t *testing.T) {
	r, err := ParseRules(" app.example.com=127.0.0.1:3000 , api.example.com=localhost:8080 ")
	if err != nil {
		t.Fatal(err)
	}
	if got, ok := r.Lookup("app.example.com"); !ok || got != "127.0.0.1:3000" {
		t.Fatalf("app.example.com -> %q, %v", got, ok)
	}
	if got, ok := r.Lookup("api.example.com"); !ok || got != "localhost:8080" {
		t.Fatalf("api.example.com -> %q, %v", got, ok)
	}

	for _, bad := range []string{
		"",
		"app.example.com",
		"App.Example.com=127.0.0.1:80",
		"app.example.com=localhost",
		"app.example.com=:80",
		"app.example.com=h:0",
		"app.example.com=h:99999",
		"app.example.com=h:http",
		"a.example.com=h:1,a.example.com=h:2",
	} {
		if _, err := ParseRules(bad); err == nil {
			t.Errorf("%q was accepted", bad)
		}
	}
}

func TestRulesLookupIsExact(t *testing.T) {
	r, _ := ParseRules("app.example.com=127.0.0.1:3000")
	for _, host := range []string{"APP.example.com", "sub.app.example.com", "example.com", "app.example.com.", ""} {
		if _, ok := r.Lookup(host); ok {
			t.Errorf("%q matched; lookups must be exact", host)
		}
	}
}
