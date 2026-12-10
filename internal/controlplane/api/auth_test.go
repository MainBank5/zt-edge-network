package api

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/MainBank5/zt-edge-network/internal/controlplane/memstore"
	"github.com/MainBank5/zt-edge-network/internal/controlplane/store"
	"github.com/MainBank5/zt-edge-network/internal/shared/signing"
)

// flakyStore fails credential lookups with a configured error, like a database outage would.
type flakyStore struct {
	*memstore.Store
	err error
}

func (f flakyStore) AdminByKeyHash(ctx context.Context, h []byte) (string, error) {
	if f.err != nil {
		return "", f.err
	}
	return f.Store.AdminByKeyHash(ctx, h)
}

func (f flakyStore) EdgeByTokenHash(ctx context.Context, h []byte) (store.Edge, error) {
	if f.err != nil {
		return store.Edge{}, f.err
	}
	return f.Store.EdgeByTokenHash(ctx, h)
}

func handlerFor(t *testing.T, st store.Store, logs *bytes.Buffer) http.Handler {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return (&Server{
		Store:  st,
		Signer: signing.Ed25519Signer{Key: priv},
		Bcast:  NewBroadcaster(),
		Log:    slog.New(slog.NewJSONHandler(logs, nil)),
	}).Routes()
}

func do(h http.Handler, path, bearerToken string) *httptest.ResponseRecorder {
	req := httptest.NewRequest("GET", path, nil) // RemoteAddr is 192.0.2.1:1234
	if bearerToken != "" {
		req.Header.Set("Authorization", "Bearer "+bearerToken)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

// G-12: a database failure must not masquerade as a bad login.
func TestBackendErrorIsNotReportedAsBadCredentials(t *testing.T) {
	var logs bytes.Buffer
	broken := handlerFor(t, flakyStore{Store: memstore.New(), err: errors.New("connection refused: db down")}, &logs)

	for _, path := range []string{"/v1/apps", "/v1/edge/config?since=0"} {
		rec := do(broken, path, "ztk_anything")
		if rec.Code != http.StatusInternalServerError {
			t.Errorf("%s with a failing backend: want 500, got %d", path, rec.Code)
		}
		if strings.Contains(rec.Body.String(), "db down") {
			t.Errorf("%s leaked the backend error to the client: %s", path, rec.Body.String())
		}
	}
	if !strings.Contains(logs.String(), "authentication backend error") || !strings.Contains(logs.String(), "db down") {
		t.Errorf("backend error should be logged with its cause: %s", logs.String())
	}

	// A definite "no such credential" is still a plain 401.
	notFound := handlerFor(t, flakyStore{Store: memstore.New(), err: store.ErrNotFound}, &logs)
	if rec := do(notFound, "/v1/apps", "ztk_anything"); rec.Code != http.StatusUnauthorized {
		t.Fatalf("ErrNotFound should be 401, got %d", rec.Code)
	}
}

// G-2 (logging half): failed authentication is visible, without ever recording the token.
func TestAuthFailureIsLoggedWithoutSecret(t *testing.T) {
	ms := memstore.New()
	_, edgeTok := ms.NewEdge("edge-1", "test")
	var logs bytes.Buffer
	h := handlerFor(t, ms, &logs)

	const secret = "ztk_SUPERSECRETVALUE"
	for _, c := range []struct{ path, token string }{
		{"/v1/apps", secret},                       // wrong admin key
		{"/v1/apps", ""},                           // no credentials at all
		{"/v1/apps", edgeTok},                      // edge token used on the admin API
		{"/v1/edge/config?since=0", "zte_unknown"}, // unknown edge token
	} {
		if rec := do(h, c.path, c.token); rec.Code != http.StatusUnauthorized {
			t.Fatalf("%s: want 401, got %d", c.path, rec.Code)
		}
	}

	out := logs.String()
	for _, want := range []string{
		`"msg":"authentication failed"`,
		`"endpoint":"admin"`, `"endpoint":"edge"`,
		`"token_kind":"ztk_"`, `"token_kind":"zte_"`, `"token_kind":"none"`,
		`"reason":"missing_bearer"`, `"reason":"unknown_or_revoked"`,
		`"remote":"192.0.2.1"`,
	} {
		if !strings.Contains(out, want) {
			t.Errorf("log is missing %s\n%s", want, out)
		}
	}
	for _, secretText := range []string{"SUPERSECRETVALUE", edgeTok, "zte_unknown"} {
		if strings.Contains(out, secretText) {
			t.Errorf("a credential leaked into the logs: %q", secretText)
		}
	}
}
