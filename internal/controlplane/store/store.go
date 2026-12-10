// Package store defines what the API needs from persistence. The Postgres
// implementation (pgx) lives beside this file; tests use an in-memory fake.
package store

import (
	"context"
	"errors"
	"time"

	"github.com/MainBank5/zt-edge-network/internal/shared/config"
)

var (
	ErrNotFound = errors.New("not found")
	ErrConflict = errors.New("conflict") // e.g. duplicate hostname
)

type App struct {
	ID        string    `json:"id"`
	Hostname  string    `json:"hostname"`
	OriginURL string    `json:"origin_url,omitempty"`
	TunnelID  string    `json:"tunnel_id,omitempty"`
	Enabled   bool      `json:"enabled"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

type AppPatch struct {
	OriginURL *string `json:"origin_url"`
	Enabled   *bool   `json:"enabled"`
}

type Edge struct {
	ID     string
	Name   string
	Region string
}

// Snapshot types live in shared/config so the edge can use them without importing control-plane code.
type (
	SnapshotApp = config.App
	Snapshot    = config.Snapshot
)

// Store methods that mutate config MUST, in one transaction:
//  1. apply the change, 2. bump config_state.version, 3. write the audit row.
type Store interface {
	// Auth. Callers pass sha256(token); the store never sees raw secrets.
	AdminByKeyHash(ctx context.Context, hash []byte) (name string, err error)
	EdgeByTokenHash(ctx context.Context, hash []byte) (Edge, error)

	CreateApp(ctx context.Context, a App, actor string) (App, error)
	GetApp(ctx context.Context, id string) (App, error)
	ListApps(ctx context.Context) ([]App, error)
	UpdateApp(ctx context.Context, id string, p AppPatch, actor string) (App, error)
	DeleteApp(ctx context.Context, id, actor string) error

	CurrentVersion(ctx context.Context) (int64, error)
	Snapshot(ctx context.Context) (Snapshot, error) // enabled apps only

	RecordHeartbeat(ctx context.Context, edgeID string, appliedVersion int64) error
}
