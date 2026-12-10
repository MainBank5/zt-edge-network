# Phase 1 demo: publish an origin through the edge

Goal: `curl https://app.example.com` returns the origin's response, while the origin
itself is unreachable from the internet.

## Layout
- **Edge box** (public VPS): runs the edge and, for this demo, the control plane + Postgres.
- **Origin box** (separate VPS or private network): serves HTTP on :8080 and its firewall
  allows :8080 ONLY from the edge box's IP.
- DNS: `app.example.com` A record -> edge box.

> Edge and control plane share a host here, so `EDGE_CONTROL_URL` is plain loopback HTTP.
> With edges in other regions (Phase 4) that link needs TLS/mTLS. Record it as an ADR.

## 1. Database and migrations
```sh
docker compose -f deploy/docker-compose.dev.yml up -d
export DATABASE_URL='postgres://zt:zt@127.0.0.1:5432/zt?sslmode=disable'
for f in migrations/*.up.sql; do psql "$DATABASE_URL" -v ON_ERROR_STOP=1 -f "$f"; done
```

## 2. Keys and credentials
```sh
go run ./cmd/ztadmin gen-signing-key            # prints CP_SIGNING_KEY_B64 and EDGE_SIGNING_PUBKEYS_B64
export CP_SIGNING_KEY_B64=...                   # private key: control plane only
export EDGE_SIGNING_PUBKEYS_B64=...             # public key: edges

export ZT_API_KEY=$(go run ./cmd/ztadmin create-api-key -name my-laptop)
export EDGE_TOKEN=$(go run ./cmd/ztadmin create-edge -name edge-1 -region eu-central)
```

## 3. Start the control plane, then the edge
```sh
go run ./cmd/controlplane                       # listens on 127.0.0.1:8080

export EDGE_CONTROL_URL=http://127.0.0.1:8080
export EDGE_ACME_EMAIL=you@example.com
export EDGE_STATE_DIR=./edge-state
# EDGE_ACME_CA defaults to Let's Encrypt STAGING. Ports 80/443 need root or
# CAP_NET_BIND_SERVICE (systemd: AmbientCapabilities=CAP_NET_BIND_SERVICE).
go run ./cmd/edge
```

## 4. Publish the app
```sh
curl -sS -X POST http://127.0.0.1:8080/v1/apps \
  -H "Authorization: Bearer $ZT_API_KEY" -H 'Content-Type: application/json' \
  -d '{"hostname":"app.example.com","origin_url":"http://10.0.0.5:8080"}'
go run ./cmd/ztadmin list-edges                 # APPLIED should match the config version
```

## 5. Prove it
```sh
curl -k https://app.example.com/                # via the edge: works (-k because the staging CA is untrusted)
curl --max-time 5 http://<origin-public-ip>:8080/   # direct: times out
curl -ki https://other.example.com/             # unknown host: 404
```
Switch to `EDGE_ACME_CA=production` once this works and drop `-k`.

## 6. Failure drills (each one is a threat-model row)
1. **Disable** the app (`PATCH /v1/apps/{id}` with `{"enabled":false}`): the edge returns 404 within a poll cycle.
2. **Control plane down**: stop it, restart the edge, requests still route (last-known-good).
3. **Revoke the edge** (`ztadmin revoke-edge -name edge-1`): its next poll gets 401; the edge keeps serving its last config until restarted, so decide whether that is acceptable.
4. **Audit trail**: `psql "$DATABASE_URL" -c 'select ts, actor, action, target_id from audit_log order by id'`.
