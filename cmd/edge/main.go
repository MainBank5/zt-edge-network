package main

import (
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/caddyserver/certmagic"

	"github.com/MainBank5/zt-edge-network/internal/edge/proxy"
	"github.com/MainBank5/zt-edge-network/internal/edge/syncer"
	"github.com/MainBank5/zt-edge-network/internal/edge/tunnels"
	"github.com/MainBank5/zt-edge-network/internal/shared/mux"
	"github.com/MainBank5/zt-edge-network/internal/shared/signing"
)

type settings struct {
	ControlURL string
	Token      string
	StateDir   string
	ACMEEmail  string
	ACMECA     string
	HTTPSAddr  string
	HTTPAddr   string
	PubKeys    []ed25519.PublicKey

	// Tunnel listener (optional; enabled when the three files are set together).
	TunnelAddr     string
	TunnelCertFile string
	TunnelKeyFile  string
	TunnelCAFile   string
}

func (s settings) tunnelsEnabled() bool { return s.TunnelCertFile != "" }

func main() {
	log := slog.New(slog.NewJSONHandler(os.Stdout, nil))
	if err := run(log); err != nil {
		log.Error("edge exited", "err", err)
		os.Exit(1)
	}
}

func run(log *slog.Logger) error {
	cfg, err := loadSettings()
	if err != nil {
		return err
	}
	if err := os.MkdirAll(cfg.StateDir, 0o700); err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	// ---- routing + sync ----
	router := proxy.NewRouter(log, proxy.NewTransport(proxy.DefaultGuard))
	var registry *tunnels.Registry
	if cfg.tunnelsEnabled() {
		registry = tunnels.NewRegistry()
		router.SetTunnels(registry)
	}
	src := syncer.NewHTTPSource(cfg.ControlURL, cfg.Token)
	sy := &syncer.Syncer{
		Source:   src,
		Verifier: signing.Ed25519Verifier{Keys: cfg.PubKeys},
		Applier:  router,
		Persist:  syncer.FileStore{Path: filepath.Join(cfg.StateDir, "snapshot.json")},
		Log:      log,
	}
	sy.LoadLastKnownGood() // before serving: restarts during an outage still route
	go func() { _ = sy.Run(ctx) }()
	go sy.RunHeartbeat(ctx, src, 30*time.Second)

	// ---- TLS (ACME) ----
	certmagic.Default.Storage = &certmagic.FileStorage{Path: filepath.Join(cfg.StateDir, "certs")}
	magic := certmagic.NewDefault()
	magic.OnDemand = &certmagic.OnDemandConfig{
		// Only ever request certificates for hostnames we actually serve.
		DecisionFunc: router.AllowCertificate,
	}
	issuer := certmagic.NewACMEIssuer(magic, certmagic.ACMEIssuer{
		CA: cfg.ACMECA, Email: cfg.ACMEEmail, Agreed: true,
	})
	magic.Issuers = []certmagic.Issuer{issuer}

	httpsSrv := &http.Server{
		Handler:           router,
		TLSConfig:         magic.TLSConfig(),
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       120 * time.Second,
		MaxHeaderBytes:    64 << 10,
	}
	httpSrv := &http.Server{
		Addr:              cfg.HTTPAddr,
		Handler:           issuer.HTTPChallengeHandler(router.RedirectToHTTPS()),
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	errc := make(chan error, 3)
	go func() {
		ln, err := net.Listen("tcp", cfg.HTTPSAddr)
		if err != nil {
			errc <- err
			return
		}
		errc <- httpsSrv.ServeTLS(ln, "", "") // certs come from TLSConfig.GetCertificate
	}()
	go func() { errc <- httpSrv.ListenAndServe() }()
	if registry != nil {
		ln, err := listenTunnels(cfg, log)
		if err != nil {
			return err
		}
		tunnelSrv := &tunnels.Server{Listener: ln, Registry: registry, Log: log}
		go func() {
			if err := tunnelSrv.Serve(ctx); err != nil { // nil on a normal shutdown
				errc <- err
			}
		}()
		log.Info("tunnel listener ready", "addr", cfg.TunnelAddr)
	}
	log.Info("edge listening", "https", cfg.HTTPSAddr, "http", cfg.HTTPAddr, "ca", cfg.ACMECA)

	select {
	case <-ctx.Done():
	case err := <-errc:
		if !errors.Is(err, http.ErrServerClosed) {
			return err
		}
	}
	shutCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	_ = httpsSrv.Shutdown(shutCtx)
	_ = httpSrv.Shutdown(shutCtx)
	return nil
}

func loadSettings() (settings, error) {
	var s settings
	var err error
	for name, dst := range map[string]*string{
		"EDGE_CONTROL_URL": &s.ControlURL,
		"EDGE_TOKEN":       &s.Token,
		"EDGE_ACME_EMAIL":  &s.ACMEEmail,
	} {
		if *dst = os.Getenv(name); *dst == "" {
			return s, fmt.Errorf("%s is required", name)
		}
	}
	s.StateDir = getenv("EDGE_STATE_DIR", "/var/lib/zt-edge")
	s.HTTPSAddr = getenv("EDGE_HTTPS_ADDR", ":443")
	s.HTTPAddr = getenv("EDGE_HTTP_ADDR", ":80")

	s.TunnelAddr = getenv("EDGE_TUNNEL_ADDR", ":7443")
	s.TunnelCertFile = os.Getenv("EDGE_TUNNEL_CERT_FILE")
	s.TunnelKeyFile = os.Getenv("EDGE_TUNNEL_KEY_FILE")
	s.TunnelCAFile = os.Getenv("EDGE_TUNNEL_CA_FILE")
	set := 0
	for _, f := range []string{s.TunnelCertFile, s.TunnelKeyFile, s.TunnelCAFile} {
		if f != "" {
			set++
		}
	}
	if set != 0 && set != 3 {
		return s, errors.New("EDGE_TUNNEL_CERT_FILE, EDGE_TUNNEL_KEY_FILE and EDGE_TUNNEL_CA_FILE must be set together")
	}

	// Default to Let's Encrypt STAGING so a misconfigured demo can't burn production rate limits.
	switch getenv("EDGE_ACME_CA", "staging") {
	case "staging":
		s.ACMECA = certmagic.LetsEncryptStagingCA
	case "production":
		s.ACMECA = certmagic.LetsEncryptProductionCA
	default:
		return s, errors.New(`EDGE_ACME_CA must be "staging" or "production"`)
	}

	// Comma-separated base64 ed25519 public keys (several during key rotation).
	for _, k := range strings.Split(os.Getenv("EDGE_SIGNING_PUBKEYS_B64"), ",") {
		k = strings.TrimSpace(k)
		if k == "" {
			continue
		}
		raw, derr := base64.StdEncoding.DecodeString(k)
		if derr != nil || len(raw) != ed25519.PublicKeySize {
			return s, errors.New("EDGE_SIGNING_PUBKEYS_B64 contains an invalid ed25519 public key")
		}
		s.PubKeys = append(s.PubKeys, ed25519.PublicKey(raw))
	}
	if len(s.PubKeys) == 0 {
		return s, errors.New("EDGE_SIGNING_PUBKEYS_B64 is required")
	}
	return s, err
}

func getenv(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}

// listenTunnels opens the agent-facing listener: TLS 1.3, client certificate required and
// verified against the pinned CA, ALPN "zt-tunnel/1".
func listenTunnels(cfg settings, log *slog.Logger) (*mux.Listener, error) {
	cert, err := tls.LoadX509KeyPair(cfg.TunnelCertFile, cfg.TunnelKeyFile)
	if err != nil {
		return nil, fmt.Errorf("load tunnel certificate: %w", err)
	}
	caPEM, err := os.ReadFile(cfg.TunnelCAFile)
	if err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caPEM) {
		return nil, errors.New("EDGE_TUNNEL_CA_FILE contains no certificate")
	}
	return mux.Listen(cfg.TunnelAddr, mux.ServerTLS(cert, pool), log)
}
