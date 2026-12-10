// ztadmin is the operator CLI. Secrets are printed to stdout exactly once
// (so they can be captured: KEY=$(ztadmin create-api-key -name x)); all
// human-readable messages go to stderr. The database URL comes from the
// environment, never from flags, to keep it out of shell history.
package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"flag"
	"fmt"
	"os"
	"text/tabwriter"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/MainBank5/zt-edge-network/internal/controlplane/pgstore"
	"github.com/MainBank5/zt-edge-network/internal/controlplane/store"
)

const actor = "ztadmin"

const usage = `usage: ztadmin <command> [flags]

  gen-signing-key                      generate the config-signing keypair (no DB needed)
  create-api-key  -name NAME           print a new admin API key (shown once)
  revoke-api-key  -name NAME
  create-edge     -name NAME -region R register an edge and print its token (shown once)
  revoke-edge     -name NAME
  list-edges                           show last heartbeat and applied config version

environment: DATABASE_URL (required except for gen-signing-key)
`

func main() {
	if len(os.Args) < 2 {
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	if err := run(os.Args[1], os.Args[2:]); err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

func run(cmd string, args []string) error {
	if cmd == "gen-signing-key" {
		return genSigningKey()
	}

	url := os.Getenv("DATABASE_URL")
	if url == "" {
		return errors.New("DATABASE_URL is required")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	pool, err := pgxpool.New(ctx, url)
	if err != nil {
		return err
	}
	defer pool.Close()
	st := pgstore.New(pool)

	fs := flag.NewFlagSet(cmd, flag.ContinueOnError)
	name := fs.String("name", "", "name")
	region := fs.String("region", "", "region")
	if err := fs.Parse(args); err != nil {
		return err
	}
	needName := func() error {
		if *name == "" {
			return errors.New("-name is required")
		}
		return nil
	}

	switch cmd {
	case "create-api-key":
		if err := needName(); err != nil {
			return err
		}
		tok, err := st.CreateAPIKey(ctx, *name, actor)
		if err != nil {
			return explain(err, "an active API key with that name already exists")
		}
		fmt.Fprintln(os.Stderr, "API key created. This is the only time it is shown; store it in a secret manager.")
		fmt.Println(tok)

	case "revoke-api-key":
		if err := needName(); err != nil {
			return err
		}
		if err := st.RevokeAPIKey(ctx, *name, actor); err != nil {
			return explain(err, "")
		}
		fmt.Fprintln(os.Stderr, "revoked")

	case "create-edge":
		if err := needName(); err != nil {
			return err
		}
		if *region == "" {
			return errors.New("-region is required")
		}
		id, tok, err := st.CreateEdge(ctx, *name, *region, actor)
		if err != nil {
			return explain(err, "an edge with that name already exists")
		}
		fmt.Fprintf(os.Stderr, "edge %q registered (id %s). Token shown once; set it as EDGE_TOKEN on that edge.\n", *name, id)
		fmt.Println(tok)

	case "revoke-edge":
		if err := needName(); err != nil {
			return err
		}
		if err := st.RevokeEdge(ctx, *name, actor); err != nil {
			return explain(err, "")
		}
		fmt.Fprintln(os.Stderr, "revoked; the edge is rejected on its next poll")

	case "list-edges":
		edges, err := st.ListEdges(ctx)
		if err != nil {
			return err
		}
		w := tabwriter.NewWriter(os.Stdout, 0, 8, 2, ' ', 0)
		fmt.Fprintln(w, "NAME\tREGION\tAPPLIED\tLAST SEEN\tSTATUS")
		for _, e := range edges {
			seen, status := "never", "active"
			if e.LastSeen != nil {
				seen = time.Since(*e.LastSeen).Round(time.Second).String() + " ago"
			}
			if e.Revoked {
				status = "revoked"
			}
			fmt.Fprintf(w, "%s\t%s\t%d\t%s\t%s\n", e.Name, e.Region, e.AppliedVersion, seen, status)
		}
		return w.Flush()

	default:
		fmt.Fprint(os.Stderr, usage)
		return fmt.Errorf("unknown command %q", cmd)
	}
	return nil
}

func explain(err error, conflictMsg string) error {
	switch {
	case errors.Is(err, store.ErrConflict) && conflictMsg != "":
		return errors.New(conflictMsg)
	case errors.Is(err, store.ErrNotFound):
		return errors.New("no active record with that name")
	}
	return err
}

func genSigningKey() error {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	fmt.Fprintln(os.Stderr, "Keep the private key in a secret manager. Never commit it. Edges only ever need the public key.")
	fmt.Printf("CP_SIGNING_KEY_B64=%s\n", base64.StdEncoding.EncodeToString(priv))
	fmt.Printf("EDGE_SIGNING_PUBKEYS_B64=%s\n", base64.StdEncoding.EncodeToString(pub))
	return nil
}
