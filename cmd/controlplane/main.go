package main

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/MainBank5/zt-edge-network/internal/controlplane/api"
	"github.com/MainBank5/zt-edge-network/internal/controlplane/pgstore"
	"github.com/MainBank5/zt-edge-network/internal/shared/signing"
)

func main() {
	log := slog.New(slog.NewJSONHandler(os.Stdout, nil))
	if err := run(log); err != nil {
		log.Error("control plane exited", "err", err)
		os.Exit(1)
	}
}

func run(log *slog.Logger) error {
	// Signing key from the environment for the demo. In production load it from a
	// secrets manager / KMS; never write it to disk or logs.
	raw, err := base64.StdEncoding.DecodeString(os.Getenv("CP_SIGNING_KEY_B64"))
	if err != nil || len(raw) != ed25519.PrivateKeySize {
		return errors.New("CP_SIGNING_KEY_B64 must be a base64 ed25519 private key (see: ztadmin gen-signing-key)")
	}
	dbURL := os.Getenv("DATABASE_URL")
	if dbURL == "" {
		return errors.New("DATABASE_URL is required")
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	pool, err := pgxpool.New(ctx, dbURL)
	if err != nil {
		return fmt.Errorf("connect to postgres: %w", err)
	}
	defer pool.Close()
	pingCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	if err := pool.Ping(pingCtx); err != nil {
		return fmt.Errorf("postgres not reachable: %w", err)
	}

	srv := &api.Server{
		Store:  pgstore.New(pool),
		Signer: signing.Ed25519Signer{Key: ed25519.PrivateKey(raw)},
		Bcast:  api.NewBroadcaster(), // in-process: run ONE replica until this moves to LISTEN/NOTIFY
		Log:    log,
	}

	// Loopback by default: the admin API carries bearer tokens and has no TLS of its own.
	// Reach it over an SSH tunnel, or put it behind TLS before exposing it.
	addr := os.Getenv("CP_ADDR")
	if addr == "" {
		addr = "127.0.0.1:8080"
	}
	httpSrv := &http.Server{
		Addr:              addr,
		Handler:           srv.Routes(),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		// No WriteTimeout: the edge long-poll holds responses open for ~30s.
		IdleTimeout: 60 * time.Second,
	}

	errc := make(chan error, 1)
	go func() { errc <- httpSrv.ListenAndServe() }()
	log.Info("control plane listening", "addr", addr)

	select {
	case <-ctx.Done():
	case err := <-errc:
		if !errors.Is(err, http.ErrServerClosed) {
			return err
		}
	}
	shutCtx, cancelShut := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancelShut()
	return httpSrv.Shutdown(shutCtx)
}
