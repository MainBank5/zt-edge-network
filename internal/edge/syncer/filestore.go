package syncer

import (
	"encoding/json"
	"os"
	"path/filepath"

	"github.com/MainBank5/zt-edge-network/internal/shared/signing"
)

// FileStore persists the SIGNED envelope (not the parsed config), so it is
// re-verified on every load and a tampered file is rejected like any other snapshot.
type FileStore struct{ Path string }

func (f FileStore) Load() (*signing.Envelope, error) {
	b, err := os.ReadFile(f.Path)
	if err != nil {
		return nil, err
	}
	var env signing.Envelope
	if err := json.Unmarshal(b, &env); err != nil {
		return nil, err
	}
	return &env, nil
}

// Save writes atomically (temp file + rename) so a crash never leaves a torn file.
func (f FileStore) Save(env *signing.Envelope) error {
	b, err := json.Marshal(env)
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(f.Path), ".snapshot-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name()) // no-op after a successful rename
	if _, err := tmp.Write(b); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Chmod(tmp.Name(), 0o600); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), f.Path)
}
