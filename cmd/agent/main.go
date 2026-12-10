// Command agent runs next to a private service: it dials OUT to the edge over mutual TLS and
// forwards the streams the edge opens to local targets named in its own ingress rules.
//
// Configuration (environment):
//
//	AGENT_EDGE_ADDR   host:port of the edge tunnel listener (required)
//	AGENT_EDGE_NAME   TLS server name to verify (default: the host part of AGENT_EDGE_ADDR)
//	AGENT_CERT_FILE   this agent's certificate (PEM)    required
//	AGENT_KEY_FILE    this agent's private key (PEM)    required
//	AGENT_CA_FILE     the CA that signed the edge's certificate (PEM)    required
//	AGENT_INGRESS     "app.example.com=127.0.0.1:3000,api.example.com=localhost:8080"    required
//
// Certificates are short-lived and renewal/enrollment is not implemented yet, so until it is
// the agent stops reconnecting once its certificate expires.
package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"os"
	"os/signal"
	"syscall"

	"github.com/MainBank5/zt-edge-network/internal/agent/dialer"
	"github.com/MainBank5/zt-edge-network/internal/agent/forward"
	"github.com/MainBank5/zt-edge-network/internal/shared/mux"
)

func main() {
	log := slog.New(slog.NewJSONHandler(os.Stdout, nil))
	if err := run(log); err != nil {
		log.Error("agent exited", "err", err)
		os.Exit(1)
	}
}

func required(name string) (string, error) {
	v := os.Getenv(name)
	if v == "" {
		return "", fmt.Errorf("%s is required", name)
	}
	return v, nil
}

func run(log *slog.Logger) error {
	var addr, certFile, keyFile, caFile, ingress string
	for name, dst := range map[string]*string{
		"AGENT_EDGE_ADDR": &addr, "AGENT_CERT_FILE": &certFile, "AGENT_KEY_FILE": &keyFile,
		"AGENT_CA_FILE": &caFile, "AGENT_INGRESS": &ingress,
	} {
		v, err := required(name)
		if err != nil {
			return err
		}
		*dst = v
	}
	serverName := os.Getenv("AGENT_EDGE_NAME")
	if serverName == "" {
		host, _, err := net.SplitHostPort(addr)
		if err != nil {
			return fmt.Errorf("AGENT_EDGE_ADDR must be host:port: %w", err)
		}
		serverName = host
	}

	rules, err := forward.ParseRules(ingress)
	if err != nil {
		return err
	}
	cert, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		return fmt.Errorf("load agent certificate: %w", err)
	}
	caPEM, err := os.ReadFile(caFile)
	if err != nil {
		return err
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caPEM) {
		return errors.New("AGENT_CA_FILE contains no certificate")
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	fwd := &forward.Forwarder{Rules: rules, Log: log}
	agent := &dialer.Agent{
		Addr:    addr,
		TLS:     mux.ClientTLS(cert, pool, serverName),
		Handler: fwd.Handle,
		Log:     log,
	}
	if err := agent.Run(ctx); err != nil && !errors.Is(err, context.Canceled) {
		return err
	}
	return nil
}
