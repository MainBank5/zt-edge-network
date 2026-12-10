# Tunnel protocol (Phase 2)

**Status:** transport, identity and session management are prototyped and tested
(`internal/shared/pki`, `internal/shared/mux`, `internal/edge/tunnels`, `internal/agent/dialer`,
`internal/e2e/tunnel_echo_test.go`). The HTTP data path is implemented and tested in-process (section 7). Enrollment, the control stream and
revocation-by-snapshot are designed here but **not built yet**; section 10 says which is which.

## 1. Goal

Publish a service that has **no inbound port open**. An agent next to the service dials *out* to
the edge; the edge routes `app.example.com` down that connection. Anyone can run an agent, so the
protocol assumes the agent host may be stolen, cloned or compromised, and the network between
agent and edge is hostile.

**Non-goals (Phase 2):** UDP, raw TCP publishing, QUIC, agent auto-update, and cross-edge forwarding
(an agent connects to every edge it should serve, see section 8).

## 2. Overview

```
 Control plane ---signed config (hostname -> tunnel_id, revoked tunnels)---> Edge
                                                                              ^  |
   Agent --(1) TLS 1.3 + client cert, dials OUT to :7443 (ALPN zt-tunnel/1)---+  |
   Agent <--(2) edge opens one multiplexed stream per proxied request-------------+
     |
     +--(3) dials the local target named by its OWN ingress rules --> private service
```

Two layers, kept deliberately separate:

| Layer | Provides | Code |
|---|---|---|
| Identity and transport | Who is connecting; one authenticated connection carrying many streams | `pki`, `mux` |
| Tunnel semantics | Which hostnames a tunnel serves; what an agent may reach | edge `tunnels`, agent `dialer`, later `ingress` |

## 3. Identity (implemented)

### 3.1 Certificates

| | Edge listener certificate | Agent (tunnel) certificate |
|---|---|---|
| Issued by | Internal CA | Internal CA |
| Extended key usage | `serverAuth` only | `clientAuth` only |
| Identity | DNS/IP SAN of the edge | URI SAN `spiffe://zt-edge/tunnel/<tunnel_id>` |
| Key | ECDSA P-256, generated on the edge | ECDSA P-256, **generated on the agent** |
| Lifetime | Operator-chosen | Default 24h, hard cap 7d (CA refuses longer) |

Rules enforced in code (`pki.SignClientCSR`, `pki.TunnelIDFromCert`):

1. **The CA decides identity.** A CSR contributes only its public key. Names, URIs, usages and
   lifetime requested in it are ignored (`TestCSRIdentityIsAssignedByCA`).
2. **Proof of possession.** The CSR signature is checked, so a request cannot be made for someone
   else's public key (`TestTamperedCSRIsRejected`).
3. **Tunnel ids are constrained** to `[A-Za-z0-9][A-Za-z0-9_-]{0,63}`, so an id can never smuggle a
   path, query or second identity (`TestInvalidTunnelIDsAreRejected`).
4. **Extraction is strict:** exactly one URI SAN, our scheme and trust domain, nothing extra
   (`TestTunnelIDFromCertIsStrict`).
5. **Certificates cannot change role:** a server certificate fails client verification
   (`TestServerCertificateIsNotAClientCertificate`).
6. **The CA is path-length 0:** it can sign leaves, never sub-CAs.

### 3.2 Why certificates and not a bearer token per connection

A bearer token is a secret the agent must *send*; anyone who sees or steals it can replay it. With
mTLS the agent proves possession of a private key that never leaves its host, the credential expires
on its own, and the edge needs no database lookup to authenticate a connection. Cost: a CA to run
and a renewal flow (section 4).

### 3.3 Transport settings

TLS 1.3 only. ALPN `zt-tunnel/1` is mandatory on both sides. The agent trusts **only** the pinned CA
(never system roots) and verifies the edge's name, so a rogue or intercepting edge fails before any
tunnel traffic (`TestAgentRefusesUnpinnedEdge`). The tunnel listener is on its own port (7443), not
multiplexed with the public 443. First-time enrollment, which has no client certificate yet, uses a
separate server-auth-only port (7444), so 7443 can require a client certificate unconditionally.

> **Gotcha, tested for.** In TLS 1.3 the client finishes its handshake *before* the server verifies
> the client certificate. A rejected agent can therefore see `Dial` succeed and the session die a
> moment later. Never treat "dial succeeded" as "authenticated"; the edge registers a tunnel only
> after its own verification and identity extraction. `TestTunnelRejectsUnacceptableClients`
> asserts "never registered", not "dial fails".

## 4. Enrollment and renewal (designed, not built)

### 4.1 Enrollment

**Goal:** an agent obtains its first certificate with the enrollment secret never crossing the
network, and with the relaying edge unable to obtain a certificate for any key but the agent's.

**The enrollment token** is created by `ztadmin create-tunnel` and shown once. It is one string,
`zta_<base64url>`, with a fixed binary layout:

| Field | Size | Purpose |
|---|---|---|
| version | 1 byte | `1` |
| token_id | 16 bytes | Public lookup handle. Sent on the wire; reveals nothing by itself. |
| seed | 32 bytes | **The secret. Never sent.** Deterministically derives an Ed25519 enrollment key pair. |
| ca_fingerprint | 32 bytes | SHA-256 of the CA certificate, so the agent pins the CA from its very first connection (no trust-on-first-use). |
| tunnel_id | rest, UTF-8 | The identity the issued certificate must carry; the agent checks the result against it. |

The control plane stores, per enrollment: `token_id`, `tunnel_id`, the **public** enrollment key
derived from the seed, `expires_at` (default 15 minutes), `used_at`, `created_by`, and after use the
issued certificate and the SHA-256 of the CSR. It never stores the seed, so a database read cannot
forge an enrollment.

```
agent:  key, csr = NewKeyAndCSR()                       # private key stays on the agent
        ek  = ed25519.NewKeyFromSeed(seed)
        sig = Sign(ek, "zt-enroll-v1" 0x00 token_id 0x00 sha256(csr))

agent --TLS 1.3, server auth only, CA pinned by fingerprint--> edge :7444   POST /v1/enroll {token_id, csr, sig}
edge  --authenticated as the edge--> control plane              POST /v1/edge/enroll (body forwarded unmodified;
                                                                  8 KiB and 10 s limits)
control plane:
   1. look up token_id                          (unknown, used or expired: one generic failure)
   2. verify sig against the stored public key  # the sender holds the seed AND the CSR is unmodified
   3. parse the CSR; verify its own signature; require ECDSA P-256
   4. burn atomically:  UPDATE enrollments SET used_at = now()
                        WHERE token_id = $1 AND used_at IS NULL AND expires_at > now() RETURNING ...
   5. sign: URI SAN spiffe://zt-edge/tunnel/<tunnel_id FROM THE RECORD>, clientAuth only
   6. audit "tunnel.enroll" (token_id, tunnel_id, relaying edge); store csr_sha256 and certificate

agent <-- {certificate, ca_certificate}                          (relayed)
agent: certificate's public key equals my own; chains to a CA whose SHA-256 equals ca_fingerprint;
       URI SAN tunnel id equals the token's tunnel_id.  Then persist cert + CA and discard the seed.
```

What each property defeats:

| Attack by a malicious or compromised relay | Why it fails |
|---|---|
| Substitute its own CSR to get a certificate for its own key | The signature covers `sha256(csr)` and needs the seed, which it never saw (step 2). |
| Keep a forwarded token and enroll later, then impersonate the tunnel at *another* edge | Nothing it saw contains the seed; token_id alone enrolls nothing. |
| Replay a captured request after the real one succeeded | The token is burned (step 4). Replayed *before* use, it produces a certificate for the agent's own key, which is useless to the relay. |
| Return a different certificate to the agent | The agent's final check rejects a wrong key, wrong CA or wrong identity. |
| Pick the tunnel identity | Identity comes from the stored record, never from the request (step 5). |

A database read yields only public keys and issued certificates, so it cannot forge an enrollment
either.

**Lost responses.** If the response is lost after the token is burned, a retry with the *same*
`token_id` and the *same* CSR hash before expiry returns the stored certificate. Any other request
for a used token fails. The agent therefore keeps its key and CSR until it has the certificate.

**Remaining exposure, stated plainly:**

- The relay can refuse, delay or drop enrollments (denial of service), and it learns that a tunnel is
  enrolling and which public key it uses.
- Until it is used or expires, the token is as sensitive as a password. Deliver it over a trusted
  channel and keep the expiry short.
- Port 7444 is a **pre-authentication surface on the edge**. It needs per-IP rate limits and the
  small body and time limits above, so it depends on the throttling work in G-2 and G-4 of the threat
  model. Do not expose it before those exist.

### 4.2 Renewal

Over an existing authenticated session the agent sends a fresh CSR; the CA issues a new certificate
for the **same** tunnel id. Renew at two-thirds of lifetime so a transient outage cannot expire a
working tunnel. A certificate that has expired cannot renew; the agent must re-enroll.

### 4.3 Revocation

Three layers, because no single one is both fast and simple:

1. **Short lifetime** bounds exposure of a stolen certificate to at most its remaining validity.
2. **Revoked-tunnel list in the signed config snapshot** (`config.Snapshot.RevokedTunnels`): the edge
   closes live sessions and refuses reconnects for listed ids. `Registry.Revoke` already closes
   every session at once (`TestRevokeClosesEverySession`); wiring it to the snapshot is the
   remaining work.
3. **Refuse re-enrollment** for a revoked tunnel at the control plane.

## 5. Session management (implemented)

### 5.1 Multiplexing: yamux over TLS/TCP

One authenticated connection carries many independent streams, each with its own flow-control
window. QUIC would remove TCP head-of-line blocking and survive IP changes but is blocked on some
networks and adds a UDP path to harden; it stays behind the `mux.Session` interface for later.

**Roles are inverted on purpose.** TLS: agent = client, edge = server (the agent connects out).
yamux: agent = *server*, edge = *client* (the edge opens a stream per request). The interfaces in
`mux.go` hide this from everything above.

### 5.2 Liveness

yamux keep-alive every 15s with a 10s write timeout, so a dead peer is noticed in roughly 25s and
the session closes. There is no application-level ping: it would duplicate yamux and cannot detect
anything yamux cannot.

### 5.3 Limits (all enforced, all tested or trivially checkable)

| Limit | Value | Protects against | Where |
|---|---|---|---|
| Handshake timeout | 10s | Slow or stalled TLS clients | `mux.Listener` |
| Pending handshakes | 256 | Connection floods before authentication | `mux.Listener` |
| Sessions per tunnel | 8 | One identity exhausting memory and descriptors (`TestSessionsPerTunnelAreCapped`) | `tunnels.Registry` |
| Streams per session | 256, extras refused not queued | A confused or malicious edge flooding the agent | `dialer.Agent` |
| Stream open timeout | 10s | Hung opens | `mux` config |

hashicorp/yamux has no built-in cap on incoming streams, so stream limits are applied by the
application on both sides.

### 5.4 Reconnect (agent)

Exponential backoff with jitter, 1s to 60s. A session that lasts 30s or more counts as healthy and
resets the backoff, so a revoked agent that is accepted and immediately dropped cannot spin
(`TestRevokeClosesLiveSessionsAndAgentReconnects`).

## 6. Control stream (designed, not built)

The agent opens the first stream after connecting; it is the control stream.
Framing: 4-byte big-endian length, then a protobuf message, maximum 64 KiB.

| Message | Direction | Purpose |
|---|---|---|
| `Hello {agent_version, tunnel_id}` | agent to edge | `tunnel_id` is **informational only**; the edge compares it to the certificate and drops the session on mismatch. It never grants anything. |
| `ConfigUpdate {ingress_rules[]}` | edge to agent | `hostname -> local target` pairs. Centrally managed, so an agent has no policy of its own. |
| `RenewRequest {csr}` / `RenewResponse {cert}` | agent / edge | Section 4.2. |
| `Drain {reason}` | either | Graceful shutdown before an edge deploy or agent restart. |
| `Error {code, message}` | either | Fatal protocol errors, followed by close. |

## 7. Data streams (implemented; tested in-process)

The edge opens one stream per upstream **connection** (HTTP/1.1 keep-alive reuses a stream across
requests) and writes one length-prefixed header before any HTTP bytes: a 4-byte big-endian length,
then JSON, at most 4 KiB.

```
{"v":1,"hostname":"app.example.com","protocol":"http"}
```

Only per-connection facts live in it. A stream outlives a request, so per-request facts (request id,
client address) stay in HTTP headers (`X-Zt-Request-Id`, `X-Forwarded-For`). `wire.ReadHeader` reads
exactly the header and nothing more, so the bytes after it are the HTTP request, untouched
(`TestReadHeaderDoesNotOverRead`). The encoding is JSON because the toolchain has no protobuf
generation step yet; the version field leaves room to change it.

**Agent** (`internal/agent/forward`):

1. Read the header under a 5s deadline. Strict decode: unknown fields, a wrong version, a protocol
   other than `http`/`websocket`, or a malformed hostname are refused, **before any dial**.
2. Look `hostname` up in the agent's **own** ingress rules, exact match. Unknown: refuse. The edge
   sends a hostname, never an address, so it cannot make the agent connect anywhere it was not
   configured to (`TestForwarderRefusesBadHeaders` includes a header that tries to name a target).
3. Dial the mapped `host:port` (5s timeout), then splice both directions with half-close
   propagation and context cancellation.

Rules come from agent configuration today (`AGENT_INGRESS`). Central management over the control
stream is step 5.

**Edge** (`proxy.NewTunnelTransport`): an `http.Transport` whose `DialContext` picks a live session,
opens a stream and writes the header. The existing reverse proxy, header stripping and error
handling are reused unchanged. One transport serves one (tunnel, hostname) pair; it is kept across
config updates, so unrelated changes do not drop pooled streams, and it is closed when its route
disappears. Compression is passed through, not decoded.

Limits today: plain HTTP to the agent's target only (TLS to the origin through the stream would need
an `origin_tls` setting on the app); response-header timeout 30s and idle connection 60s; no
per-stream total or idle timeout yet. Flow control gives backpressure for free.

## 8. Edge routing (implemented for HTTP)

An app has **exactly one** backend, enforced by the API: `origin_url` (direct) or `tunnel_id`
(through a tunnel). Tunnel ids are plain identifiers chosen by the control plane, checked by one
shared definition (`pki.ValidTunnelID`), the API and a database constraint (migration 0003).
A snapshot entry with a `tunnel_id` becomes a tunnel route; if both were somehow present, the tunnel
wins, because it is the stricter path. A tunnel app on an edge with no tunnel listener is skipped
with a warning.

`Registry.Pick` chooses a live session (round-robin today, least-connections once streams are
counted). No live session, a refused stream or an agent error all produce `502` with the request id
and no internal detail (`TestNoTunnelConnectedIs502`, `TestAgentRefusesHostnameNotInItsRules`).
Revoking a tunnel takes effect on the very next request (`TestRevokedTunnelStopsServingAtOnce`).

Redundancy: run two or more agents per tunnel. Multi-region (Phase 4): the agent dials **every** edge
that should serve it. That avoids edge-to-edge forwarding (a new trust path) at the cost of more
outbound connections per agent.

## 9. Threats this design answers

| Threat (see `threat-model.md`) | Mechanism | Evidence today |
|---|---|---|
| P2-1 Stolen or forged agent credential | Client key never leaves the agent; enrollment secret never transmitted; short-lived cert; CA-decided identity; capped lifetime; strict verification | `TestTunnelRejectsUnacceptableClients`, `TestCSRIdentityIsAssignedByCA`, `TestMaxClientValidityIsEnforced` |
| P2-2 Agent claims another tunnel | Identity only from the certificate; no claim message grants anything | `TestTunnelIdentityComesFromCertificate`, `TestTunnelIDFromCertIsStrict` |
| P2-3 Agent as open proxy / SSRF pivot | The edge sends a hostname, never an address; the agent dials only targets in its own rules; strict header, refusals happen before any dial | `TestForwarderRefusesUnknownHostname`, `TestForwarderRefusesBadHeaders`, `TestAgentRefusesHostnameNotInItsRules`; central rules planned |
| P2-4 Revocation leaves live sessions | `Registry.Revoke`; revoked list in snapshot | `TestRevokeClosesEverySession`; snapshot wiring planned |
| P2-5 Session or stream flood | Section 5.3 limits | `TestSessionsPerTunnelAreCapped` |
| P2-6 Rogue edge impersonates the real one | Pinned CA, name check, TLS 1.3 | `TestAgentRefusesUnpinnedEdge` |
| P2-7 Handshake flood | Handshake timeout and pending cap | By construction; no flood test yet |
| P2-8 Compromised relay steals or redirects an enrollment | Secret never on the wire; signed CSR hash; single-use token; public key only in the database; agent verifies key, CA and identity | Planned (enrollment) |
| P2-9 Pre-authentication abuse of the enrollment port | Separate port; 8 KiB and 10 s limits; one generic failure for unknown, used and expired tokens; rate limiting before exposure | Planned (enrollment; needs G-2 and G-4) |

## 10. Build status

| Step | Content | State |
|---|---|---|
| 1 | yamux echo between agent and edge | **Done** (`TestTunnelEcho*`) |
| 2 | mTLS with an internal CA, identity from the certificate | **Done** (`pki`, rejection tests) |
| 3 | HTTP data path: stream header, agent forwarder, `TunnelTransport`, tunnel-backed apps in the API, schema and routing | **Done in-process** (`tunnel_http_test.go`). A live deployment also needs certificates, i.e. step 4. |
| 4 | Enrollment: token codec, signed CSR, `/v1/edge/enroll` and the edge relay on :7444, idempotent retry, `enrollments` table, renewal, `ztadmin create-tunnel` | Planned (design settled, see D6) |
| 5 | Control stream, ingress rules, `Drain` | Planned |
| 6 | Revoked-tunnel list in snapshots; sessions closed on revocation | Planned |

Nothing here has been run yet: it needs `go get github.com/hashicorp/yamux` and `go test -race ./...`.

## 11. Decisions (record each as an ADR when you confirm it)

**D1. Per-connection mTLS with short-lived certificates, not bearer tokens.** Key never transmitted,
automatic expiry, no per-connection database lookup. Costs a CA and a renewal flow.

**D2. yamux over TLS/TCP first; QUIC later behind `mux.Session`.** Works through nearly every
network and keeps the first version small. Accepts TCP head-of-line blocking.

**D3. Identity is a CA-assigned URI SAN.** Not CN (deprecated and ambiguous), not a DNS SAN (it would
overlap the edge's own names), not anything the agent can request.

**D4. Separate tunnel port (7443) with an internal CA, rather than ALPN-routing on 443.** The agent
can pin the CA and ignore the public PKI entirely, and the public listener's attack surface is
untouched. Costs one more open port; a single-port ALPN router can come later.

**D5. The edge opens data streams; the agent never accepts inbound requests from anywhere else.**
This is what keeps origins free of inbound ports.

**D6. Decided: enrollment reaches the control plane through an edge relay, and the enrollment secret
is never transmitted.**

*Context.* The control plane is loopback-only, and a new agent has no certificate yet, so it cannot
use the mutually authenticated tunnel port.

*Decision.* The edge relays enrollment on a separate port (7444) to a dedicated control-plane
endpoint. The agent proves it holds the token by **signing its CSR hash with an Ed25519 key derived
from the token's seed**; the seed itself is never sent (section 4.1).

*Why not simply forward the token.* With one edge that is equivalent, since the edge sees all tunnel
traffic anyway. With several edges that trust the same CA (Phase 4) it is not: a compromised edge A
could keep a forwarded token, enroll *its own* key, and impersonate the tunnel at edge B, capturing
traffic that never touched A. A signature over the CSR hash closes that, because nothing the relay
sees lets it obtain a certificate for any key but the agent's.

*Why a signature and not an HMAC keyed by the token.* An HMAC needs the control plane to store the
key (or the token), so a database read would reveal pending enrollment secrets. With a derived
Ed25519 key only the public half is stored. (An earlier draft of this decision said "MAC"; this is
the stronger form of the same idea.)

*Alternatives rejected.*

- **Public enrollment endpoint on the control plane.** Puts the process that holds the signing key,
  the CA key and the database role on the internet; makes a routing mistake between enroll and admin
  routes catastrophic; needs its own public certificate and abuse controls; and the agent would have
  to trust the system root store, which the transport rules forbid. If direct enrollment is wanted
  later, build it as a **separate small process** with its own user and port that can reach only the
  CA, never inside the control plane.
- **HMAC-keyed token.** See above.

*Consequences.* One more edge listener (7444) with its own pre-authentication hardening; an
`enrollments` table; a versioned token format; the relay can deny service but cannot forge
certificates; the agent bootstraps trust from a pinned CA fingerprint carried in the token.

**D7. No application-level ping.** yamux keep-alive covers liveness.

## 12. Open questions

- CA key custody: offline root plus an online intermediate on the control plane, or a KMS-backed signer?
- Ingress rule format: hostname to `host:port` only, or path rules too?
- WebSocket and `Upgrade`: works as byte copy, but confirm idle timeouts do not cut long-lived sockets.
- Per-tunnel bandwidth and request-rate limits (shared with Phase 5 rate limiting).
- Enrollment idempotency window: how long to keep serving the stored certificate to a repeated identical request (the token's expiry is the default).
- Rate limiting and abuse controls for port 7444 before it is exposed (blocked on G-2 and G-4).
- Token delivery: print once, or support wrapping it for a secret manager?
