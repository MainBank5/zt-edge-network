# zt-edge

A self-hosted Zero Trust edge: publish private services with **no inbound port on the origin**,
behind a signed-config control plane and a hardened edge proxy. Written in Go.

**Status: work in progress. The code has been written but not yet compiled or run end to end.**
Treat every "Tested" claim in `docs/threat-model.md` as "a test exists", until you have run the suite.

## First run

```sh
# 1. Set your module path (replace with your GitHub user/org and repo name)
grep -rl YOUR_USER . | xargs sed -i 's#YOUR_USER#MainBank5#g'
go mod edit -module github.com/MainBank5/zt-edge     # if go.mod still says YOUR_USER

# 2. Fetch dependencies, then build and test
go mod tidy
gofmt -l . ; go vet ./...
go test -race ./...                                    # unit, proxy, syncer, tunnel and e2e tests (no database needed)

# 3. Database-backed tests (this DROPS the public schema; the database name must contain "test")
TEST_DATABASE_URL='postgres://zt:zt@127.0.0.1:5432/zt_test?sslmode=disable' go test ./internal/controlplane/pgstore/...
```

Expect a handful of compile errors on the first pass; none of this has met a compiler yet.

## Layout

| Path | What it is |
|---|---|
| `cmd/controlplane` | Admin API + signed config sync (Postgres) |
| `cmd/edge` | Edge proxy: ACME TLS, router, config syncer, optional tunnel listener |
| `cmd/agent` | Runs next to a private service; dials out to the edge |
| `cmd/ztadmin` | Operator CLI: signing keys, API keys, edges |
| `internal/controlplane` | `api`, `pgstore`, `memstore`, `store` |
| `internal/edge` | `proxy` (routing, header stripping, SSRF guard, tunnel transport), `syncer`, `tunnels` |
| `internal/agent` | `dialer` (connect-out loop), `forward` (hostname to local target) |
| `internal/shared` | `signing`, `config`, `pki`, `mux`, `wire` |
| `internal/e2e` | In-process end-to-end tests (control plane + edge + agent + origin) |
| `migrations` | SQL migrations 0001 to 0003 |
| `infra/terraform/edge` | Hetzner server, firewall, hardened cloud-init |
| `docs` | Threat model, tunnel protocol, deployment and demo runbooks |
| `scripts/deploy.sh` | Static build and atomic upload to the server |

## Read these first

1. `docs/threat-model.md` : what is defended, how, and what proves it
2. `docs/tunnel-protocol.md` : Phase 2 design, decisions D1 to D7
3. `docs/deploy-hetzner.md` : provisioning and deployment

## Build status

| Phase | State |
|---|---|
| 1. Control plane, signed config, edge proxy, Terraform | Written |
| 2, steps 1-3. Tunnel transport (mTLS), identity, HTTP data path | Written, tested in-process only |
| 2, step 4. Enrollment, certificate issuance, renewal | Designed (D6), not built |
| 2, steps 5-6. Control stream, revocation via snapshot | Designed, not built |
| 3-5. Identity-aware access, multi-region, WAF and rate limits | Planned |

A live tunnel deployment needs step 4, because nothing yet issues agent certificates.
