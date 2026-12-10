package pgstore

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"time"

	"github.com/jackc/pgx/v5"
)

// Token prefixes make leaked secrets greppable (add them as custom gitleaks rules).
const (
	prefixAPIKey = "ztk_"
	prefixEdge   = "zte_"
)

func newToken(prefix string) (string, error) {
	var b [32]byte // 256 bits
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return prefix + base64.RawURLEncoding.EncodeToString(b[:]), nil
}

// HashToken must match what the API middleware computes: sha256 of the full token string.
func HashToken(tok string) []byte {
	sum := sha256.Sum256([]byte(tok))
	return sum[:]
}

// CreateAPIKey returns the plaintext token ONCE; only its hash is stored.
func (s *Store) CreateAPIKey(ctx context.Context, name, actor string) (string, error) {
	tok, err := newToken(prefixAPIKey)
	if err != nil {
		return "", err
	}
	err = pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		var id string
		if err := tx.QueryRow(ctx,
			`insert into api_keys (name, key_hash) values ($1, $2) returning id::text`,
			name, HashToken(tok)).Scan(&id); err != nil {
			return err
		}
		return audit(ctx, tx, actor, "apikey.create", "apikey", id, map[string]any{"name": name})
	})
	if err != nil {
		return "", mapErr(err)
	}
	return tok, nil
}

func (s *Store) RevokeAPIKey(ctx context.Context, name, actor string) error {
	return mapErr(pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		var id string
		if err := tx.QueryRow(ctx,
			`update api_keys set revoked_at = now() where name = $1 and revoked_at is null returning id::text`,
			name).Scan(&id); err != nil {
			return err
		}
		return audit(ctx, tx, actor, "apikey.revoke", "apikey", id, map[string]any{"name": name})
	}))
}

// CreateEdge registers an edge and returns its id and a one-time plaintext token.
func (s *Store) CreateEdge(ctx context.Context, name, region, actor string) (id, token string, err error) {
	token, err = newToken(prefixEdge)
	if err != nil {
		return "", "", err
	}
	err = pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		if err := tx.QueryRow(ctx,
			`insert into edges (name, region, token_hash) values ($1, $2, $3) returning id::text`,
			name, region, HashToken(token)).Scan(&id); err != nil {
			return err
		}
		return audit(ctx, tx, actor, "edge.enroll", "edge", id, map[string]any{"name": name, "region": region})
	})
	if err != nil {
		return "", "", mapErr(err)
	}
	return id, token, nil
}

// RevokeEdge takes effect on the edge's next poll (401). It does not change served config.
func (s *Store) RevokeEdge(ctx context.Context, name, actor string) error {
	return mapErr(pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		var id string
		if err := tx.QueryRow(ctx,
			`update edges set revoked_at = now() where name = $1 and revoked_at is null returning id::text`,
			name).Scan(&id); err != nil {
			return err
		}
		return audit(ctx, tx, actor, "edge.revoke", "edge", id, map[string]any{"name": name})
	}))
}

type EdgeStatus struct {
	Name           string
	Region         string
	LastSeen       *time.Time
	AppliedVersion int64
	Revoked        bool
}

func (s *Store) ListEdges(ctx context.Context) ([]EdgeStatus, error) {
	rows, err := s.pool.Query(ctx,
		`select name, region, last_seen_at, applied_version, revoked_at is not null
		   from edges order by name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []EdgeStatus{}
	for rows.Next() {
		var e EdgeStatus
		if err := rows.Scan(&e.Name, &e.Region, &e.LastSeen, &e.AppliedVersion, &e.Revoked); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}
