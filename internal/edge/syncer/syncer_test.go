package syncer

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"io"
	"log/slog"
	"path/filepath"
	"testing"
	"time"

	"github.com/MainBank5/zt-edge-network/internal/shared/config"
	"github.com/MainBank5/zt-edge-network/internal/shared/signing"
)

type recorder struct {
	last *config.Snapshot
	n    int
}

func (r *recorder) Apply(s *config.Snapshot) { r.last, r.n = s, r.n+1 }

func keys(t *testing.T) (ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return pub, priv
}

func newSyncer(t *testing.T, pub ed25519.PublicKey) (*Syncer, *recorder) {
	t.Helper()
	rec := &recorder{}
	return &Syncer{
		Verifier: signing.Ed25519Verifier{Keys: []ed25519.PublicKey{pub}},
		Applier:  rec,
		Persist:  FileStore{Path: filepath.Join(t.TempDir(), "snapshot.json")},
		Log:      slog.New(slog.NewTextHandler(io.Discard, nil)),
	}, rec
}

func seal(t *testing.T, priv ed25519.PrivateKey, version int64, host string) *signing.Envelope {
	t.Helper()
	env, err := signing.Seal(signing.Ed25519Signer{Key: priv}, config.Snapshot{
		Version:  version,
		IssuedAt: time.Now().UTC(),
		Apps:     []config.App{{Hostname: host, OriginURL: "http://10.0.0.5:8080"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	return &env
}

func TestAppliesValidSnapshot(t *testing.T) {
	pub, priv := keys(t)
	s, rec := newSyncer(t, pub)
	if err := s.apply(seal(t, priv, 1, "app.example.com"), true); err != nil {
		t.Fatal(err)
	}
	if rec.n != 1 || s.Version() != 1 || rec.last.Apps[0].Hostname != "app.example.com" {
		t.Fatalf("snapshot not applied: n=%d version=%d", rec.n, s.Version())
	}
}

func TestRejectsTamperedPayload(t *testing.T) {
	pub, priv := keys(t)
	s, rec := newSyncer(t, pub)
	env := seal(t, priv, 1, "app.example.com")
	env.Payload = bytes.Replace(env.Payload, []byte("app.example.com"), []byte("evil.example.com"), 1)
	if err := s.apply(env, true); !errors.Is(err, signing.ErrBadSignature) {
		t.Fatalf("want ErrBadSignature, got %v", err)
	}
	if rec.n != 0 {
		t.Fatal("tampered snapshot was applied")
	}
}

func TestRejectsWrongSigningKey(t *testing.T) {
	pub, _ := keys(t)
	_, otherPriv := keys(t)
	s, rec := newSyncer(t, pub)
	if err := s.apply(seal(t, otherPriv, 1, "app.example.com"), true); !errors.Is(err, signing.ErrBadSignature) {
		t.Fatalf("want ErrBadSignature, got %v", err)
	}
	if rec.n != 0 {
		t.Fatal("snapshot signed by an unknown key was applied")
	}
}

func TestRejectsRollbackAndReplay(t *testing.T) {
	pub, priv := keys(t)
	s, rec := newSyncer(t, pub)
	if err := s.apply(seal(t, priv, 5, "app.example.com"), true); err != nil {
		t.Fatal(err)
	}
	for _, v := range []int64{5, 4, 1} { // replay and rollback, both validly signed
		if err := s.apply(seal(t, priv, v, "old.example.com"), true); !errors.Is(err, ErrStale) {
			t.Fatalf("version %d: want ErrStale, got %v", v, err)
		}
	}
	if rec.n != 1 || s.Version() != 5 {
		t.Fatalf("state changed by stale snapshots: n=%d version=%d", rec.n, s.Version())
	}
}

func TestLastKnownGoodSurvivesRestart(t *testing.T) {
	pub, priv := keys(t)
	s1, _ := newSyncer(t, pub)
	if err := s1.apply(seal(t, priv, 7, "app.example.com"), true); err != nil {
		t.Fatal(err)
	}

	// "Restart": a new syncer with the same persisted file, control plane unreachable.
	s2, rec2 := newSyncer(t, pub)
	s2.Persist = s1.Persist
	s2.LoadLastKnownGood()
	if rec2.n != 1 || s2.Version() != 7 {
		t.Fatalf("saved snapshot not restored: n=%d version=%d", rec2.n, s2.Version())
	}
}

func TestSavedSnapshotIsReverified(t *testing.T) {
	pub, priv := keys(t)
	s1, _ := newSyncer(t, pub)
	env := seal(t, priv, 3, "app.example.com")
	env.Payload = bytes.Replace(env.Payload, []byte("app.example.com"), []byte("evil.example.com"), 1)
	if err := s1.Persist.Save(env); err != nil { // someone edits the state file
		t.Fatal(err)
	}
	s2, rec2 := newSyncer(t, pub)
	s2.Persist = s1.Persist
	s2.LoadLastKnownGood()
	if rec2.n != 0 {
		t.Fatal("tampered state file was applied")
	}
}
