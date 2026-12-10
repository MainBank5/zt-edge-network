// Package pgstore is the Postgres implementation of store.Store.
//
// Invariant: every mutation of served config runs in ONE transaction that
// (1) applies the change, (2) bumps config_state.version, (3) writes an audit row.
// The UPDATE on the single config_state row takes a row lock, so concurrent
// mutations are serialised and versions are gap-free and strictly increasing.
package pgstore

import (
	"context"
	"errors"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/MainBank5/zt-edge-network/internal/controlplane/store"
	"github.com/MainBank5/zt-edge-network/internal/shared/config"
)

type Store struct{ pool *pgxpool.Pool }

func New(pool *pgxpool.Pool) *Store { return &Store{pool: pool} }

var _ store.Store = (*Store)(nil)

const appCols = `id::text, hostname, coalesce(origin_url, ''), coalesce(tunnel_id::text, ''), enabled, created_at, updated_at`

func scanApp(row pgx.Row) (store.App, error) {
	var a store.App
	err := row.Scan(&a.ID, &a.Hostname, &a.OriginURL, &a.TunnelID, &a.Enabled, &a.CreatedAt, &a.UpdatedAt)
	return a, err
}

func mapErr(err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, pgx.ErrNoRows) {
		return store.ErrNotFound
	}
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) {
		switch pgErr.Code {
		case "23505": // unique_violation
			return store.ErrConflict
		case "22P02": // invalid_text_representation: malformed uuid in a path param
			return store.ErrNotFound
		}
	}
	return err
}

func bumpVersion(ctx context.Context, tx pgx.Tx) error {
	_, err := tx.Exec(ctx, `update config_state set version = version + 1`)
	return err
}

func audit(ctx context.Context, tx pgx.Tx, actor, action, targetType, targetID string, detail map[string]any) error {
	_, err := tx.Exec(ctx,
		`insert into audit_log (actor, action, target_type, target_id, detail) values ($1, $2, $3, $4, $5)`,
		actor, action, targetType, targetID, detail)
	return err
}

// ---- auth ----

// Tokens are 256-bit random values, so a plain indexed lookup of their SHA-256 is
// sufficient (there is nothing to brute-force, unlike human passwords).

func (s *Store) AdminByKeyHash(ctx context.Context, hash []byte) (string, error) {
	var name string
	err := s.pool.QueryRow(ctx,
		`select name from api_keys where key_hash = $1 and revoked_at is null`, hash).Scan(&name)
	return name, mapErr(err)
}

func (s *Store) EdgeByTokenHash(ctx context.Context, hash []byte) (store.Edge, error) {
	var e store.Edge
	err := s.pool.QueryRow(ctx,
		`select id::text, name, region from edges where token_hash = $1 and revoked_at is null`, hash).
		Scan(&e.ID, &e.Name, &e.Region)
	return e, mapErr(err)
}

// ---- apps ----

func (s *Store) CreateApp(ctx context.Context, a store.App, actor string) (store.App, error) {
	var out store.App
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		var err error
		out, err = scanApp(tx.QueryRow(ctx,
			`insert into apps (hostname, origin_url, tunnel_id, enabled)
			 values ($1, nullif($2, ''), nullif($3, ''), $4)
			 returning `+appCols,
			a.Hostname, a.OriginURL, a.TunnelID, a.Enabled))
		if err != nil {
			return err
		}
		if err := bumpVersion(ctx, tx); err != nil {
			return err
		}
		return audit(ctx, tx, actor, "app.create", "app", out.ID,
			map[string]any{"hostname": out.Hostname, "origin_url": out.OriginURL, "tunnel_id": out.TunnelID})
	})
	return out, mapErr(err)
}

func (s *Store) GetApp(ctx context.Context, id string) (store.App, error) {
	a, err := scanApp(s.pool.QueryRow(ctx, `select `+appCols+` from apps where id = $1::uuid`, id))
	return a, mapErr(err)
}

func (s *Store) ListApps(ctx context.Context) ([]store.App, error) {
	rows, err := s.pool.Query(ctx, `select `+appCols+` from apps order by hostname`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	apps := []store.App{}
	for rows.Next() {
		a, err := scanApp(rows)
		if err != nil {
			return nil, err
		}
		apps = append(apps, a)
	}
	return apps, rows.Err()
}

func (s *Store) UpdateApp(ctx context.Context, id string, p store.AppPatch, actor string) (store.App, error) {
	if p.OriginURL == nil && p.Enabled == nil {
		return s.GetApp(ctx, id) // nothing to change: no version bump, no audit noise
	}
	var out store.App
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		var err error
		out, err = scanApp(tx.QueryRow(ctx,
			`update apps
			    set origin_url = coalesce($2::text, origin_url),
			        enabled    = coalesce($3::boolean, enabled),
			        updated_at = now()
			  where id = $1::uuid
			  returning `+appCols,
			id, p.OriginURL, p.Enabled))
		if err != nil {
			return err
		}
		if err := bumpVersion(ctx, tx); err != nil {
			return err
		}
		return audit(ctx, tx, actor, "app.update", "app", out.ID,
			map[string]any{"hostname": out.Hostname, "origin_url": out.OriginURL, "enabled": out.Enabled})
	})
	return out, mapErr(err)
}

func (s *Store) DeleteApp(ctx context.Context, id, actor string) error {
	return mapErr(pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		var hostname string
		if err := tx.QueryRow(ctx,
			`delete from apps where id = $1::uuid returning hostname`, id).Scan(&hostname); err != nil {
			return err
		}
		if err := bumpVersion(ctx, tx); err != nil {
			return err
		}
		return audit(ctx, tx, actor, "app.delete", "app", id, map[string]any{"hostname": hostname})
	}))
}

// ---- sync ----

func (s *Store) CurrentVersion(ctx context.Context) (int64, error) {
	var v int64
	err := s.pool.QueryRow(ctx, `select version from config_state`).Scan(&v)
	return v, err
}

// Snapshot reads the version and the apps in ONE repeatable-read transaction.
// Without that, a concurrent change could produce a snapshot labelled with an
// older version than its contents, or (worse) a newer label than its contents,
// in which case an edge would record the new version and never fetch the change.
func (s *Store) Snapshot(ctx context.Context) (store.Snapshot, error) {
	tx, err := s.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		return store.Snapshot{}, err
	}
	defer tx.Rollback(ctx) //nolint:errcheck // read-only; nothing to lose on rollback

	snap := store.Snapshot{Apps: []config.App{}}
	if err := tx.QueryRow(ctx, `select version from config_state`).Scan(&snap.Version); err != nil {
		return store.Snapshot{}, err
	}
	rows, err := tx.Query(ctx,
		`select hostname, coalesce(origin_url, ''), coalesce(tunnel_id::text, '')
		   from apps where enabled order by hostname`)
	if err != nil {
		return store.Snapshot{}, err
	}
	defer rows.Close()
	for rows.Next() {
		var a config.App
		if err := rows.Scan(&a.Hostname, &a.OriginURL, &a.TunnelID); err != nil {
			return store.Snapshot{}, err
		}
		snap.Apps = append(snap.Apps, a)
	}
	return snap, rows.Err()
}

func (s *Store) RecordHeartbeat(ctx context.Context, edgeID string, appliedVersion int64) error {
	tag, err := s.pool.Exec(ctx,
		`update edges set last_seen_at = now(), applied_version = $2 where id = $1::uuid`, edgeID, appliedVersion)
	if err != nil {
		return mapErr(err)
	}
	if tag.RowsAffected() == 0 {
		return store.ErrNotFound
	}
	return nil
}
