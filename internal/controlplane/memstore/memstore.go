// Package memstore is an in-memory store.Store for tests and local experiments.
// It mirrors pgstore's behaviour (version bump + audit on every mutation, conflict
// on duplicate hostnames, hashed credentials) without needing a database.
package memstore

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"sort"
	"sync"
	"time"

	"github.com/MainBank5/zt-edge-network/internal/controlplane/store"
	"github.com/MainBank5/zt-edge-network/internal/shared/config"
)

type AuditEntry struct{ Actor, Action, TargetType, TargetID string }

type edgeRec struct {
	id, name, region string
	applied          int64
	revoked          bool
}

type Store struct {
	mu      sync.Mutex
	version int64
	nextID  int
	apps    map[string]store.App
	admins  map[string]string   // token hash (hex) -> name
	edges   map[string]*edgeRec // token hash (hex) -> edge
	audit   []AuditEntry
}

var _ store.Store = (*Store)(nil)

func New() *Store {
	return &Store{
		apps:   map[string]store.App{},
		admins: map[string]string{},
		edges:  map[string]*edgeRec{},
	}
}

func hashHex(tok string) string {
	sum := sha256.Sum256([]byte(tok))
	return hex.EncodeToString(sum[:])
}

func newToken(prefix string) string {
	var b [32]byte
	_, _ = rand.Read(b[:])
	return prefix + base64.RawURLEncoding.EncodeToString(b[:])
}

// ---- helpers for test setup ----

func (s *Store) NewAdminKey(name string) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	tok := newToken("ztk_")
	s.admins[hashHex(tok)] = name
	return tok
}

func (s *Store) NewEdge(name, region string) (id, token string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.nextID++
	id = fmt.Sprintf("edge-%d", s.nextID)
	token = newToken("zte_")
	s.edges[hashHex(token)] = &edgeRec{id: id, name: name, region: region}
	return id, token
}

func (s *Store) RevokeEdge(name string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, e := range s.edges {
		if e.name == name {
			e.revoked = true
		}
	}
}

func (s *Store) AppliedVersion(name string) int64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, e := range s.edges {
		if e.name == name {
			return e.applied
		}
	}
	return -1
}

func (s *Store) Audit() []AuditEntry {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]AuditEntry(nil), s.audit...)
}

func (s *Store) record(actor, action, id string) {
	s.audit = append(s.audit, AuditEntry{Actor: actor, Action: action, TargetType: "app", TargetID: id})
}

// ---- store.Store ----

func (s *Store) AdminByKeyHash(_ context.Context, hash []byte) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if name, ok := s.admins[hex.EncodeToString(hash)]; ok {
		return name, nil
	}
	return "", store.ErrNotFound
}

func (s *Store) EdgeByTokenHash(_ context.Context, hash []byte) (store.Edge, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	e, ok := s.edges[hex.EncodeToString(hash)]
	if !ok || e.revoked {
		return store.Edge{}, store.ErrNotFound
	}
	return store.Edge{ID: e.id, Name: e.name, Region: e.region}, nil
}

func (s *Store) CreateApp(_ context.Context, a store.App, actor string) (store.App, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, existing := range s.apps {
		if existing.Hostname == a.Hostname {
			return store.App{}, store.ErrConflict
		}
	}
	s.nextID++
	now := time.Now().UTC()
	a.ID = fmt.Sprintf("app-%d", s.nextID)
	a.CreatedAt, a.UpdatedAt = now, now
	s.apps[a.ID] = a
	s.version++
	s.record(actor, "app.create", a.ID)
	return a, nil
}

func (s *Store) GetApp(_ context.Context, id string) (store.App, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	a, ok := s.apps[id]
	if !ok {
		return store.App{}, store.ErrNotFound
	}
	return a, nil
}

func (s *Store) ListApps(_ context.Context) ([]store.App, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]store.App, 0, len(s.apps))
	for _, a := range s.apps {
		out = append(out, a)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Hostname < out[j].Hostname })
	return out, nil
}

func (s *Store) UpdateApp(_ context.Context, id string, p store.AppPatch, actor string) (store.App, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	a, ok := s.apps[id]
	if !ok {
		return store.App{}, store.ErrNotFound
	}
	if p.OriginURL == nil && p.Enabled == nil {
		return a, nil // no change: no version bump
	}
	if p.OriginURL != nil {
		a.OriginURL = *p.OriginURL
	}
	if p.Enabled != nil {
		a.Enabled = *p.Enabled
	}
	a.UpdatedAt = time.Now().UTC()
	s.apps[id] = a
	s.version++
	s.record(actor, "app.update", id)
	return a, nil
}

func (s *Store) DeleteApp(_ context.Context, id, actor string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.apps[id]; !ok {
		return store.ErrNotFound
	}
	delete(s.apps, id)
	s.version++
	s.record(actor, "app.delete", id)
	return nil
}

func (s *Store) CurrentVersion(_ context.Context) (int64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.version, nil
}

func (s *Store) Snapshot(_ context.Context) (store.Snapshot, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	snap := store.Snapshot{Version: s.version, Apps: []config.App{}}
	for _, a := range s.apps {
		if a.Enabled {
			snap.Apps = append(snap.Apps, config.App{Hostname: a.Hostname, OriginURL: a.OriginURL, TunnelID: a.TunnelID})
		}
	}
	sort.Slice(snap.Apps, func(i, j int) bool { return snap.Apps[i].Hostname < snap.Apps[j].Hostname })
	return snap, nil
}

func (s *Store) RecordHeartbeat(_ context.Context, edgeID string, appliedVersion int64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, e := range s.edges {
		if e.id == edgeID {
			e.applied = appliedVersion
			return nil
		}
	}
	return store.ErrNotFound
}
