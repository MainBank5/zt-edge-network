package pgstore

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/MainBank5/zt-edge-network/internal/controlplane/store"
)

// testStore resets the schema of TEST_DATABASE_URL and applies every migration.
// It DROPS the public schema, so it refuses any database whose name lacks "test".
func testStore(t *testing.T) *Store {
	t.Helper()
	url := os.Getenv("TEST_DATABASE_URL")
	if url == "" {
		t.Skip("TEST_DATABASE_URL not set")
	}
	cfg, err := pgx.ParseConfig(url)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(cfg.Database, "test") {
		t.Fatalf("refusing to reset database %q: name must contain \"test\"", cfg.Database)
	}

	ctx := context.Background()
	pool, err := pgxpool.New(ctx, url)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)

	if _, err := pool.Exec(ctx, `drop schema public cascade; create schema public`); err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{"0001_init.up.sql", "0002_unique_active_names.up.sql", "0003_tunnel_id_text.up.sql"} {
		sql, err := os.ReadFile("../../../migrations/" + f)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := pool.Exec(ctx, string(sql)); err != nil { // no args => simple protocol, multi-statement OK
			t.Fatalf("migration %s: %v", f, err)
		}
	}
	return New(pool)
}

func newApp(t *testing.T, s *Store, host string) store.App {
	t.Helper()
	a, err := s.CreateApp(context.Background(),
		store.App{Hostname: host, OriginURL: "http://10.0.0.5:8080", Enabled: true}, "tester")
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func TestCreateBumpsVersionAndWritesAudit(t *testing.T) {
	s, ctx := testStore(t), context.Background()
	if v, _ := s.CurrentVersion(ctx); v != 0 {
		t.Fatalf("fresh version should be 0, got %d", v)
	}
	a := newApp(t, s, "app.example.com")
	if v, _ := s.CurrentVersion(ctx); v != 1 {
		t.Fatalf("version after create: want 1, got %d", v)
	}
	var n int
	if err := s.pool.QueryRow(ctx,
		`select count(*) from audit_log where action = 'app.create' and target_id = $1 and actor = 'tester'`,
		a.ID).Scan(&n); err != nil || n != 1 {
		t.Fatalf("audit row missing: n=%d err=%v", n, err)
	}
}

func TestDuplicateHostnameConflicts(t *testing.T) {
	s, ctx := testStore(t), context.Background()
	newApp(t, s, "app.example.com")
	_, err := s.CreateApp(ctx, store.App{Hostname: "app.example.com", OriginURL: "http://10.0.0.6:80", Enabled: true}, "tester")
	if !errors.Is(err, store.ErrConflict) {
		t.Fatalf("want ErrConflict, got %v", err)
	}
	// A failed mutation must not bump the version (it rolled back as a unit).
	if v, _ := s.CurrentVersion(ctx); v != 1 {
		t.Fatalf("failed create changed the version: %d", v)
	}
}

func TestSnapshotExcludesDisabledApps(t *testing.T) {
	s, ctx := testStore(t), context.Background()
	newApp(t, s, "a.example.com")
	b := newApp(t, s, "b.example.com")
	off := false
	if _, err := s.UpdateApp(ctx, b.ID, store.AppPatch{Enabled: &off}, "tester"); err != nil {
		t.Fatal(err)
	}
	snap, err := s.Snapshot(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if snap.Version != 3 || len(snap.Apps) != 1 || snap.Apps[0].Hostname != "a.example.com" {
		t.Fatalf("unexpected snapshot: %+v", snap)
	}
}

func TestEmptySnapshotHasEmptyArrayNotNull(t *testing.T) {
	s := testStore(t)
	snap, err := s.Snapshot(context.Background())
	if err != nil || snap.Apps == nil {
		t.Fatalf("Apps must be a non-nil slice (JSON []), got %+v err=%v", snap, err)
	}
}

func TestUpdateAndDelete(t *testing.T) {
	s, ctx := testStore(t), context.Background()
	a := newApp(t, s, "app.example.com")

	newOrigin := "http://10.0.0.9:9000"
	u, err := s.UpdateApp(ctx, a.ID, store.AppPatch{OriginURL: &newOrigin}, "tester")
	if err != nil || u.OriginURL != newOrigin || !u.Enabled {
		t.Fatalf("update failed: %+v err=%v", u, err)
	}
	// Empty patch: no change, no version bump.
	before, _ := s.CurrentVersion(ctx)
	if _, err := s.UpdateApp(ctx, a.ID, store.AppPatch{}, "tester"); err != nil {
		t.Fatal(err)
	}
	if after, _ := s.CurrentVersion(ctx); after != before {
		t.Fatalf("empty patch bumped version %d -> %d", before, after)
	}

	if err := s.DeleteApp(ctx, a.ID, "tester"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.GetApp(ctx, a.ID); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("want ErrNotFound after delete, got %v", err)
	}
	if err := s.DeleteApp(ctx, a.ID, "tester"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("second delete: want ErrNotFound, got %v", err)
	}
}

func TestMalformedIDIsNotFound(t *testing.T) {
	s := testStore(t)
	if _, err := s.GetApp(context.Background(), "not-a-uuid"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("want ErrNotFound, got %v", err)
	}
}

func TestAuditLogIsAppendOnly(t *testing.T) {
	s, ctx := testStore(t), context.Background()
	newApp(t, s, "app.example.com")
	if _, err := s.pool.Exec(ctx, `update audit_log set actor = 'attacker'`); err == nil {
		t.Fatal("audit_log UPDATE succeeded; it must be append-only")
	}
	if _, err := s.pool.Exec(ctx, `delete from audit_log`); err == nil {
		t.Fatal("audit_log DELETE succeeded; it must be append-only")
	}
}

func TestAPIKeyLifecycle(t *testing.T) {
	s, ctx := testStore(t), context.Background()
	tok, err := s.CreateAPIKey(ctx, "laptop", "tester")
	if err != nil || !strings.HasPrefix(tok, "ztk_") {
		t.Fatalf("bad token %q err=%v", tok, err)
	}
	name, err := s.AdminByKeyHash(ctx, HashToken(tok))
	if err != nil || name != "laptop" {
		t.Fatalf("auth failed: %q %v", name, err)
	}
	if _, err := s.CreateAPIKey(ctx, "laptop", "tester"); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("duplicate active name: want ErrConflict, got %v", err)
	}
	// The plaintext must never be stored.
	var n int
	if err := s.pool.QueryRow(ctx, `select count(*) from api_keys where key_hash = $1`, []byte(tok)).Scan(&n); err != nil || n != 0 {
		t.Fatalf("plaintext token found in the table: n=%d err=%v", n, err)
	}

	if err := s.RevokeAPIKey(ctx, "laptop", "tester"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.AdminByKeyHash(ctx, HashToken(tok)); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("revoked key still authenticates: %v", err)
	}
	// Name is reusable once the old key is revoked.
	if _, err := s.CreateAPIKey(ctx, "laptop", "tester"); err != nil {
		t.Fatalf("name should be reusable after revoke: %v", err)
	}
}

func TestEdgeLifecycleAndHeartbeat(t *testing.T) {
	s, ctx := testStore(t), context.Background()
	id, tok, err := s.CreateEdge(ctx, "edge-fsn", "eu-central", "tester")
	if err != nil || !strings.HasPrefix(tok, "zte_") {
		t.Fatalf("bad edge token %q err=%v", tok, err)
	}
	e, err := s.EdgeByTokenHash(ctx, HashToken(tok))
	if err != nil || e.ID != id || e.Region != "eu-central" {
		t.Fatalf("edge auth failed: %+v %v", e, err)
	}
	if err := s.RecordHeartbeat(ctx, id, 5); err != nil {
		t.Fatal(err)
	}
	edges, err := s.ListEdges(ctx)
	if err != nil || len(edges) != 1 || edges[0].AppliedVersion != 5 || edges[0].LastSeen == nil {
		t.Fatalf("heartbeat not recorded: %+v %v", edges, err)
	}
	if err := s.RevokeEdge(ctx, "edge-fsn", "tester"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.EdgeByTokenHash(ctx, HashToken(tok)); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("revoked edge still authenticates: %v", err)
	}
}

// Concurrent writers must produce gap-free, strictly increasing versions and one
// audit row each: this is what the edge's rollback protection relies on.
func TestConcurrentCreatesSerialiseVersions(t *testing.T) {
	s, ctx := testStore(t), context.Background()
	const n = 20
	var wg sync.WaitGroup
	errs := make(chan error, n)
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			_, err := s.CreateApp(ctx, store.App{
				Hostname: fmt.Sprintf("a%d.example.com", i), OriginURL: "http://10.0.0.5:8080", Enabled: true,
			}, "tester")
			errs <- err
		}(i)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}
	if v, _ := s.CurrentVersion(ctx); v != n {
		t.Fatalf("version after %d concurrent creates: got %d", n, v)
	}
	var audits int
	if err := s.pool.QueryRow(ctx, `select count(*) from audit_log where action = 'app.create'`).Scan(&audits); err != nil || audits != n {
		t.Fatalf("audit rows: got %d err=%v", audits, err)
	}
}

func TestTunnelBackedApp(t *testing.T) {
	s, ctx := testStore(t), context.Background()
	a, err := s.CreateApp(ctx, store.App{Hostname: "t.example.com", TunnelID: "tun-1", Enabled: true}, "tester")
	if err != nil || a.TunnelID != "tun-1" || a.OriginURL != "" {
		t.Fatalf("tunnel-backed create failed: %+v err=%v", a, err)
	}
	snap, err := s.Snapshot(ctx)
	if err != nil || len(snap.Apps) != 1 || snap.Apps[0].TunnelID != "tun-1" || snap.Apps[0].OriginURL != "" {
		t.Fatalf("snapshot should carry the tunnel id: %+v err=%v", snap, err)
	}
	// The database enforces the same identifier format as the CA and the API.
	if _, err := s.CreateApp(ctx, store.App{Hostname: "bad.example.com", TunnelID: "not a valid id!", Enabled: true}, "tester"); err == nil {
		t.Fatal("a malformed tunnel id was stored")
	}
	// An app needs some backend at all.
	if _, err := s.CreateApp(ctx, store.App{Hostname: "none.example.com", Enabled: true}, "tester"); err == nil {
		t.Fatal("an app with neither origin nor tunnel was stored")
	}
}
