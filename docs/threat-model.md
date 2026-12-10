# Threat model: zt-edge (Phase 1)

**Scope:** the control plane, the edge proxy, the config-sync channel, the single-host deployment
(Terraform + cloud-init + systemd) and the CI pipeline, **as built for Phase 1**. Tunnels (Phase 2),
identity-aware access (Phase 3), multi-region (Phase 4) and WAF/rate limiting (Phase 5) are listed as
planned threats at the end, because designing them in now is cheaper than retrofitting.

**Method:** a lightweight STRIDE pass over the data-flow diagram below. Every mitigation is tagged
with what actually backs it, so the document cannot claim more than the code proves.

| Status tag | Meaning |
|---|---|
| **Tested** | An automated test asserts it. The test name is in the Evidence column. |
| **Implemented** | Built, but only verified by review or the manual checks in section 8. |
| **Accepted** | A deliberate trade-off; the reasoning is recorded. |
| **Gap** | Not mitigated yet. Listed again in section 6 with a proposed fix. |
| **Planned (Phase N)** | Belongs to a later phase; the intended mitigation is stated. |

> **Honesty note.** "Tested" means a test exists that asserts the behaviour, not that it has been
> run recently. Fill in the line below after each full run, and treat any date older than the last
> code change as unverified.
>
> **Last full `go test -race ./...` (with Postgres):** `2026-12-10` &nbsp; **Commit:** `9537cba` (green on GitHub Actions: tests with Postgres, govulncheck, gitleaks, Trivy, terraform validate)

---

## 1. System and data flows

```
                       Internet clients
                             |
              (B1)  TLS 443 / HTTP 80 (ACME + redirect)
                             v
 +--------------------- Edge host ---------------------+
 |  edge process (user zt-edge)                         |
 |   TLS (ACME) -> router (Host match) -> reverse proxy |
 |        ^ syncer: verify signature, version check,    |
 |        |         persist last-known-good             |
 +--------|---------------------------------------|----+
          | (B2) long-poll, bearer edge token     | (B4) HTTP(S) to origin_url
          | signed snapshot (Ed25519)             v
 +--------|----------------+            +------------------+
 |  control plane (zt)     |            |  Origin service  |
 |  admin API + sync API   |            +------------------+
 |  signs snapshots        |
 +--------|-------+--------+
          |       ^ (B3) bearer admin API key, loopback + SSH tunnel
 (B5) unix socket, peer auth       Operator
          v
     PostgreSQL (local)
```

Trust boundaries:

| ID | Boundary | Notes |
|---|---|---|
| B1 | Internet <-> edge | Fully untrusted input. |
| B2 | Edge <-> control plane | Edges trust the control plane's *signature*, not the network path. |
| B3 | Operator <-> control plane | Admin API (loopback only) and SSH to the host. |
| B4 | Edge <-> origin | Origins are semi-trusted: operator-chosen, but may be misconfigured or compromised. |
| B5 | Control plane <-> database | Local unix socket. |
| B6 | Build, CI and deploy path | Source -> binaries -> server. |
| B7 | Host and infrastructure | VM, OS, firewall, systemd sandbox, cloud account. |

## 2. Assets

| Asset | Why it matters |
|---|---|
| Config-signing **private key** | Whoever holds it controls what every edge serves. Highest value. |
| Edge TLS private keys and ACME account key | Impersonation of the published hostnames. |
| Edge token, admin API key | Impersonation of an edge, or full config control. |
| Origin services | The things being protected; must be reachable only via the edge. |
| Config integrity and version history | Wrong routing is an outage or a traffic hijack. |
| Audit log | Attribution after an incident. |
| Cloud account token (`HCLOUD_TOKEN`) | Can destroy or rebuild the infrastructure. |

## 3. Security goals

1. Only config signed by the control plane's key, and newer than what the edge already runs, is applied.
2. Origins are never directly reachable from the internet (no inbound ports required on origins in the Phase 2 design).
3. A compromise of one component has a bounded blast radius (section 5 states the bounds).
4. Every config change is attributable to a named actor.
5. The data plane keeps serving when the control plane is down.

## 4. Attacker model

| Attacker | Capability assumed |
|---|---|
| Anonymous internet user | Arbitrary requests to ports 80/443; may craft headers, SNI and Host values. |
| Holder of a leaked edge token | Can poll the sync API as that edge until revoked. |
| Holder of a leaked admin API key | Can change config through the admin API until revoked. |
| Compromised origin | Controls responses returned through the edge. |
| Compromised edge process | Code execution as `zt-edge` on the edge host. |
| Malicious or compromised dependency | Code execution inside any binary that imports it. |

**Out of scope:** volumetric DDoS, hypervisor or cloud-provider compromise, a compromised operator
laptop that already holds the SSH key and API key, side channels, and vulnerabilities in the origin
applications themselves.

## 5. Threats and mitigations

### B1: Internet <-> edge

| ID | Threat (STRIDE) | Mitigation | Status | Evidence |
|---|---|---|---|---|
| T-01 | **Spoofing.** Client sends forged edge-owned headers (e.g. `X-Zt-User-Email`) hoping the origin trusts them. | All inbound `X-Zt-*` headers are stripped at entry; the edge sets its own request id. | Tested | `TestForgedEdgeHeadersAreStripped` |
| T-02 | **Spoofing.** Client forges its source IP via `X-Forwarded-For` / `Forwarded`. | `ReverseProxy.Rewrite` removes inbound forwarding headers, then the edge sets them from the real peer. | Tested | `TestClientCannotSpoofForwardedFor` |
| T-03 | **Tampering.** Host-header confusion routes a request to another tenant's app, or a default app. | Exact match on a normalised host (lowercase, port and trailing dot removed); unknown host returns 404. | Tested | `TestUnknownHostIs404`, `TestRoutesAndPreservesHost`, `TestApplyReplacesTable` |
| T-04 | **Info disclosure.** Upstream errors leak internal addresses or error text. | Error handler returns only a request id; detail goes to the log. | Implemented | Tests assert the 502 status, not the body (`TestDialGuardBlocksLoopbackOrigin`). |
| T-05 | **DoS.** Slow-header attacks and oversized headers. | `ReadHeaderTimeout` 10s, `MaxHeaderBytes` 64 KiB, `IdleTimeout` 120s. | Implemented | No automated test. **Gap:** no body-read or write timeouts, no rate limiting, no connection caps (see G-4). |
| T-06 | **DoS / abuse.** Handshakes with arbitrary SNI make the edge request certificates for names it does not serve, exhausting ACME rate limits. | The TLS decision hook (`Router.AllowCertificate`) refuses any name not in the routing table, including subdomains of served hosts and IP-literal SNI; the port-80 redirect (`Router.RedirectToHTTPS`) only acts on known hosts and always targets the normalised known host. | Tested | `TestAllowCertificate`, `TestRedirectToHTTPS` |
| T-07 | **Tampering.** A removed or disabled app keeps being served. | Snapshot swap replaces the whole table atomically. | Tested | `TestPublishServeAndUnpublish` |
| T-08 | **Spoofing.** Client sends *conventional* identity or address headers (`X-Forwarded-User`, `X-Remote-User`, `X-Auth-Request-*`, `X-Real-IP`, `True-Client-IP`, ...), which an origin may trust because "a proxy sets them". | `StripSpoofableHeaders` drops the `X-Zt-`, `X-Forwarded-`, `X-Auth-Request-`, `X-Authenticated-`, `X-Webauth-`, `X-Remote-` and `Remote-` families plus a list of exact client-IP and user headers, canonicalising each key first. Credentials a client legitimately sends (`Authorization`, `Cookie`, `X-Api-Key`, `X-Auth-Token`) pass through. If the edge is ever put behind another proxy, add an explicit trusted-proxy allowlist first. | Tested | `TestSpoofableHeadersAreStripped`, `TestStripSpoofableHeadersCanonicalises` |
| T-09 | **Tampering.** HTTP request smuggling or desync. | No custom HTTP parsing: relies on Go's `net/http` and `httputil.ReverseProxy`; `govulncheck` in CI catches known stdlib issues. | Accepted | Inherited risk; keep the Go toolchain current. |

### B2: Edge <-> control plane

| ID | Threat (STRIDE) | Mitigation | Status | Evidence |
|---|---|---|---|---|
| T-10 | **Tampering.** Forged or modified config from a fake control plane, or an attacker on the path. | Snapshots are Ed25519-signed over the exact payload bytes; edges verify against pinned public key(s). | Tested | `TestRejectsTamperedPayload`, `TestRejectsWrongSigningKey`, `TestEdgeIgnoresConfigSignedByUntrustedKey` |
| T-11 | **Tampering.** Replay or rollback: an older, validly signed snapshot re-enables a removed app or revoked tunnel. | Edge rejects any version `<=` the applied one. | Tested | `TestRejectsRollbackAndReplay`, `TestEdgeRejectsOlderSignedSnapshot` |
| T-12 | **Tampering.** Attacker edits the edge's saved snapshot on disk. | The signed envelope is stored and re-verified on load, like any snapshot. | Tested | `TestSavedSnapshotIsReverified` |
| T-13 | **DoS.** Control-plane outage takes the data plane down. | Last-known-good is persisted atomically; the request path never calls the control plane. | Tested | `TestLastKnownGoodSurvivesRestart`, `TestEdgeServesFromSavedConfigWhenControlPlaneIsDown` |
| T-14 | **Spoofing.** A stolen edge token is used to pull config or impersonate the edge. | 256-bit random token, only its SHA-256 stored, revocable; revocation is re-checked when a held long-poll wakes, so it takes effect immediately. Config contains topology, no secrets. | Tested | `TestRevokedEdgeStopsReceivingConfig`, `TestEdgeLifecycleAndHeartbeat` (store). Residual: bearer token over plain HTTP, acceptable only because both ends share a host (see G-6). |
| T-15 | **Tampering.** An attacker replays the *current* valid snapshot indefinitely, hiding later changes. | Version monotonicity only; `issued_at` is not checked. | **Gap** | See G-3. |
| T-16 | **Repudiation / availability.** A revoked edge keeps serving its last config. | Revocation stops *new* config only. | Accepted | Asserted as intended behaviour in `TestRevokedEdgeStopsReceivingConfig`. Record as an ADR; the alternative is fail-closed on repeated 401s. |
| T-17 | **Tampering.** An edge records a version newer than its contents and never fetches the missing change. | Version and apps are read in one repeatable-read transaction; versions are bumped under a row lock. | Tested | `TestConcurrentCreatesSerialiseVersions`. The snapshot-consistency property is by design and has no direct test. |

### B3: Operator <-> control plane

| ID | Threat (STRIDE) | Mitigation | Status | Evidence |
|---|---|---|---|---|
| T-18 | **Spoofing.** Admin API key theft or guessing. | 256-bit random key, hashed at rest, shown once, revocable by name, `ztk_` prefix for secret scanning, API bound to loopback and reached over an SSH tunnel. | Tested | `TestAPIKeyLifecycle`, `TestAdminAPIRejectsBadRequests`. Failed authentication is logged (`TestAuthFailureIsLoggedWithoutSecret`). **Gaps:** no key expiry or scopes, no throttling (G-2). |
| T-19 | **Elevation.** An edge token is used on the admin API, or the reverse. | Separate credential types, separate tables, separate middleware. | Tested | `TestAdminAPIRejectsBadRequests` |
| T-19b | **Repudiation / availability.** A database outage is reported as a flood of failed logins, hiding the real fault and misleading responders. | Only `store.ErrNotFound` yields 401; any other backend error yields 500 with a generic body and a logged cause. | Tested | `TestBackendErrorIsNotReportedAsBadCredentials` |
| T-20 | **Tampering / SSRF.** `origin_url` points at cloud metadata, loopback or credentials-in-URL. | Validation at creation: scheme, host, no userinfo, blocks loopback, link-local (including the metadata IP), unspecified, multicast. | Tested | `TestValidateOrigin`, `TestAdminAPIRejectsBadRequests` |
| T-21 | **Tampering / SSRF.** DNS rebinding: a hostname validated at creation later resolves to an internal address. | The edge transport's dial hook checks the *resolved* IP on every connection. | Tested | `TestDialGuardBlocksLoopbackOrigin`, `TestDefaultGuard`. **Residual:** private ranges are intentionally allowed, so an admin can point an app at any internal service the edge can reach. |
| T-22 | **Tampering.** Malformed, oversized or unexpected API input. | 1 MiB body cap, unknown JSON fields rejected, strict hostname regex, parameterised SQL. | Tested | `TestAdminAPIRejectsBadRequests`, `TestValidateHostname`, `TestMalformedIDIsNotFound` |
| T-23 | **Repudiation.** Config changes cannot be attributed. | The audit row is written in the same transaction as the change; the actor is the API key's name. | Tested | `TestCreateBumpsVersionAndWritesAudit`, `TestPublishServeAndUnpublish` (audit sequence). Failed logins are logged but not written to the audit table, and edge actions are not audited (G-2). |
| T-24 | **Tampering.** Audit log rewritten after the fact. | A database trigger rejects UPDATE and DELETE. | Tested | `TestAuditLogIsAppendOnly`. **Residual:** the control plane's DB role owns the table and could drop the trigger. This protects against bugs and casual tampering, not a compromised control plane (G-7). |
| T-25 | **Elevation.** The control plane host or signing key is compromised. | Edges trust the signing key by design, so this is the core trust assumption. Bounds: key lives in a 0600 file readable only by `zt`, never in Terraform, state or cloud-init; the verifier accepts several public keys, which is what makes rotation possible. | Accepted | **Gap:** key is held in a process environment variable; rotation procedure has no test (G-8). |

### B5: Control plane <-> database

| ID | Threat (STRIDE) | Mitigation | Status | Evidence |
|---|---|---|---|---|
| T-26 | **Info disclosure.** Database credential theft. | No password exists: unix socket with peer auth, role `zt` reachable only by OS user `zt`; Postgres listens on localhost only. | Implemented | Cloud-init; verify with the checks in section 8. |
| T-27 | **Tampering.** Concurrent writers corrupt version ordering. | Row lock on the single `config_state` row serialises mutations in one transaction with the audit write. | Tested | `TestConcurrentCreatesSerialiseVersions`, `TestDuplicateHostnameConflicts` |
| T-28 | **Tampering.** SQL injection. | Every value is a bound parameter; the only string concatenation is a constant column list. | Implemented | Review. Malformed ids map to not-found (`TestMalformedIDIsNotFound`). |

### B4: Edge <-> origin

| ID | Threat (STRIDE) | Mitigation | Status | Evidence |
|---|---|---|---|---|
| T-29 | **Elevation.** Attacker bypasses the edge and hits the origin directly. | Operator firewalls the origin to the edge IP only; Phase 2 removes the need for any inbound port. | Implemented | Manual: step 5 of `phase1-demo.md`. |
| T-30 | **Info disclosure / tampering.** `http://` origins send traffic in clear between edge and origin. | `https://` origins are verified by default; plaintext is allowed on purpose for private networks. | Accepted | Record as an ADR; consider rejecting `http://` for non-private addresses. |

### B6: Build, CI and deploy path

| ID | Threat (STRIDE) | Mitigation | Status | Evidence |
|---|---|---|---|---|
| T-31 | **Tampering.** Vulnerable or malicious dependency. | `govulncheck`, Trivy (vuln, secret, misconfig) on the tree and on built images, `go.sum` verification. | Implemented | `.github/workflows/ci.yml` (not yet run). Actions are pinned to commit SHAs (Dependabot keeps them current); the March 2026 `trivy-action` tag hijack is the attack this prevents. **Gaps:** `govulncheck@latest` unpinned; no SBOM or provenance (G-9). |
| T-32 | **Info disclosure.** Secret committed to the repo. | gitleaks over full history; tokens carry `ztk_` / `zte_` prefixes. | Implemented | CI job. The custom prefix rule is not added yet. |
| T-33 | **Tampering.** A tampered binary reaches the server. | `deploy.sh` builds locally and prints checksums; nothing is signed or verified remotely. | **Gap** | G-9: build in CI, sign, verify on the host. |

### B7: Host and infrastructure

| ID | Threat (STRIDE) | Mitigation | Status | Evidence |
|---|---|---|---|---|
| T-34 | **Elevation.** SSH brute force or exposure. | Cloud firewall allows SSH from `admin_cidrs` only (`0.0.0.0/0` rejected by validation); key-only auth, no root login, `AllowUsers`, fail2ban. | Implemented | `variables.tf`, `cloud-init.yaml.tftpl`; `terraform validate` in CI checks syntax only. |
| T-35 | **Elevation.** Compromised edge process moves laterally. | Dedicated unprivileged user; systemd sandbox (`ProtectSystem=strict`, `NoNewPrivileges`, syscall and address-family filters); only `CAP_NET_BIND_SERVICE`; cannot read the control plane's key or database role. | Implemented | Verify with `systemd-analyze security` (section 8). **Residual:** outbound traffic is unrestricted, so a compromised edge can reach anything the host can (G-10). |
| T-36 | **Info disclosure.** Secrets in IaC, state or instance metadata. | None are created by Terraform: keys and tokens are generated on the box. `user_data` is readable via the metadata service, so it holds none. | Implemented | Manual: grep state and user data (section 8). |
| T-37 | **Tampering.** Unpatched OS. | `unattended-upgrades` for security updates. | Implemented | **Residual:** no automatic reboot, so kernel fixes wait for a manual reboot. |
| T-38 | **DoS.** Accidental rebuild loses Postgres data and issued certificates. | `ignore_changes` on `user_data`; optional delete and rebuild protection; optional backups. | Implemented | `main.tf` |

## 6. Known gaps and residual risks

Ordered by value for effort. Each one gets an ADR when you decide.

| ID | Gap | Proposed fix | Effort | Phase |
|---|---|---|---|---|
| G-2 | No per-IP throttling of failed authentication; edge actions are not audited in the database (T-18, T-23). Failed authentication itself is now logged. | Per-IP throttle with backoff; audit edge enrolment and revocation. | S | 5 |
| G-3 | `issued_at` is never checked (T-15). | Edge rejects snapshots older than a configured maximum age; the control plane re-signs periodically so a healthy edge never trips it. | M | 4 |
| G-4 | No body timeouts, rate limits or connection caps (T-05). | `ReadTimeout` or per-handler body deadlines, per-IP limits, max concurrent connections. | M | 5 |
| G-6 | Edge token and admin key travel as bearer tokens over plain HTTP (T-14, T-18). | mTLS between edge and control plane; TLS for the admin API before it leaves loopback. | M | 4 |
| G-7 | Audit trigger can be dropped by the table owner (T-24). | Ship audit rows to an external write-once sink; separate DB roles for write and DDL. | M | 5 |
| G-8 | Signing key in an environment variable; rotation untested (T-25). | Load from a secrets manager or KMS; add a test that an edge with both old and new public keys accepts either signer. | M | 5 |
| G-9 | Unsigned local builds, actions pinned by tag, no SBOM (T-31, T-33). | Pin actions to SHAs; build in CI; cosign keyless signing and SBOM; verify on the host before install. | M | 5 |
| G-10 | Unrestricted egress from the edge host (T-21, T-35). | Cloud firewall outbound allow-list (DNS, NTP, apt, ACME, origin ports); network segmentation for origins. | M | 5 |
| G-11 | The operator account can act as both service users (cloud-init sudoers). | Acceptable for one trusted admin; a team needs an audited access path. | n/a | accepted |

### Resolved since the first draft

| Was | Fix | Evidence |
|---|---|---|
| G-1: conventional identity headers were forwarded to origins | `StripSpoofableHeaders` (T-08) | `TestSpoofableHeadersAreStripped` |
| G-5: ACME gate and port-80 redirect had no tests | Moved into `proxy.Router` and tested (T-06) | `TestAllowCertificate`, `TestRedirectToHTTPS` |
| G-12: database failures returned 401 | `deny()` separates 401 from 500 (T-19b) | `TestBackendErrorIsNotReportedAsBadCredentials` |
| G-2 (logging half): failed auth was silent | Logged with endpoint, reason, source and token kind, never the token (T-18) | `TestAuthFailureIsLoggedWithoutSecret` |

## 7. Planned threats (not built yet)

| ID | Phase | Threat | Intended mitigation | Intended test |
|---|---|---|---|---|
| P2-1 | 2 | Stolen agent credential enrols an attacker's agent. | Single-use, short-expiry enrollment token whose secret is never transmitted (the agent signs its CSR with a key derived from it); short-lived client certificate; private key generated on the agent host and never transmitted. | Reused or expired token is rejected; expired certificate cannot connect. |
| P2-2 | 2 | A rogue agent claims another tunnel's hostname. | Certificate subject binds `tunnel_id`; the edge routes only hostnames assigned to that tunnel. | Agent for tunnel A receives no traffic for tunnel B's hostname. |
| P2-3 | 2 | The agent becomes an open proxy or SSRF pivot (`localhost:22`, metadata IP). | Ingress rules are centrally managed; the agent rejects any hostname not in them; deny by default. | Unlisted hostname and unlisted port refused by the agent. |
| P2-4 | 2 | Tunnel revocation does not drop live sessions. | Revoked-tunnel list in the signed snapshot; the edge closes matching sessions. | Live session ends within N seconds of revocation. |
| P2-5 | 2 | Stream or session flood from one tunnel. | Per-tunnel stream, idle and total time limits; backpressure. | Limit exceeded returns an error without affecting other tunnels. |
| P2-6 | 2 | A rogue or impersonated edge captures agent traffic or credentials. | The agent pins the internal CA (never system roots), verifies the edge's name, and requires TLS 1.3. | Agent refuses an edge outside its pinned CA. |
| P2-7 | 2 | Connection or handshake flood exhausts the tunnel listener. | 10s handshake timeout, 256 pending-handshake cap, 8 sessions per tunnel, per-session stream cap on the agent. | Ninth session for one tunnel is refused; the cap is per tunnel. |
| P2-8 | 2 | A compromised or malicious edge relaying enrollment substitutes its own key, replays a captured request, or steals the enrollment secret (worse once several edges trust the same CA). | The secret never crosses the wire: the agent signs its CSR hash with a key derived from the token; the control plane stores only the matching public key; the token is single-use and expires in minutes; the agent verifies the returned certificate against its own key, the pinned CA fingerprint and the expected identity. | A request with a substituted CSR is rejected; a replay after use is rejected; a certificate for a different key is rejected by the agent. |
| P2-9 | 2 | The enrollment port (7444) is a pre-authentication surface on the edge: floods, oversized bodies, token-id probing. | Separate port so 7443 keeps requiring client certificates; 8 KiB body and 10 s limits; one generic failure for unknown, used and expired tokens; per-IP rate limiting before exposure (depends on G-2, G-4). | Limits enforced; responses indistinguishable across failure causes. |
| P3-1 | 3 | Unauthenticated access to a protected app. | Deny-by-default policy; OIDC at the edge; every decision logged. | Allowed and denied users on the same URL; both logged. |
| P3-2 | 3 | Session theft or fixation. | Short-lived sessions, `Secure`, `HttpOnly`, `SameSite`, rotation on login. | Cookie attributes asserted. |
| P3-3 | 3 | Policy bypass through path or Host normalisation tricks. | Authorise on the normalised request, same normalisation as routing. | Table of encoded-path and case variants. |
| P3-4 | 3 | Mis-mapped groups from the identity provider. | Policy on verified claims only; fail closed on missing claims. | Token without the group claim is denied. |
| P4-1 | 4 | Cache poisoning or cache deception (unkeyed headers, Host in cache key). | Explicit cache key; never cache authenticated responses; purge API behind admin auth. | Poisoning attempt via unkeyed header does not alter cached content. |
| P4-2 | 4 | Config divergence between regions. | Version reporting per edge; alert on lag; signed, monotonic distribution. | Lagging edge is visible in `list-edges`. |
| P5-1 | 5 | Application-layer attacks and abuse. | WAF rules, per-IP and per-token rate limits, bot challenge. | Rule and limit tests, plus a load test. |

### Phase 2 prototype coverage

The transport and identity layers exist and have tests; the rows above stay "Planned" until the
whole feature is built. Design: `docs/tunnel-protocol.md`.

| Row | Covered so far by | Still missing |
|---|---|---|
| P2-1 | `TestTunnelRejectsUnacceptableClients` (untrusted CA, expired, no certificate, server cert as client cert, wrong ALPN), `TestCSRIdentityIsAssignedByCA`, `TestTamperedCSRIsRejected`, `TestMaxClientValidityIsEnforced` | Enrollment token flow and replay test |
| P2-2 | `TestTunnelIdentityComesFromCertificate`, `TestTunnelIDFromCertIsStrict`, `TestInvalidTunnelIDsAreRejected` | Binding hostnames to tunnels in routing |
| P2-3 | `TestForwarderRefusesUnknownHostname`, `TestForwarderRefusesBadHeaders` (including a header that names a target), `TestAgentRefusesHostnameNotInItsRules` | Rules managed centrally over the control stream |
| P2-4 | `TestRevokeClosesLiveSessionsAndAgentReconnects`, `TestRevokeClosesEverySession` | Revoked-tunnel list in the signed snapshot |
| P2-6 | `TestAgentRefusesUnpinnedEdge` | none |
| P2-7 | `TestSessionsPerTunnelAreCapped` | A handshake-flood test |

## 8. Verification

Automated:

```sh
go vet ./... && go test -race -count=1 ./...                 # unit, proxy, syncer, e2e
TEST_DATABASE_URL='postgres://...zt_test...' go test ./internal/controlplane/pgstore/...   # needs Postgres; DROPS the schema
```

Manual checks on a deployed host (record the date and result in the table at the top):

| Check | Command | Expected |
|---|---|---|
| Only intended ports listen | `ss -tlnp` | Public: 22, 80, 443. Local only: 127.0.0.1:8080, Postgres on localhost and its socket. |
| Firewall from outside | `nmap -Pn -p 1-1024,5432,8080 <edge-ip>` (from a non-admin IP) | Only 80 and 443 open. |
| Origin not reachable directly | `curl --max-time 5 http://<origin-ip>:8080/` | Times out. |
| Service sandboxing | `systemd-analyze security zt-edge zt-controlplane` | Low exposure score; review each flagged item. |
| Edge cannot read control-plane secrets | `sudo -u zt-edge cat /etc/zt-edge/controlplane.env` | Permission denied. |
| No database password path | `psql -h 127.0.0.1 -U zt zt` | Authentication fails (peer auth only). |
| SSH hardening | `ssh root@<ip>`, `ssh -o PubkeyAuthentication=no deploy@<ip>` | Both refused. |
| No secrets in IaC | `grep -riE 'ztk_\|zte_\|BEGIN .*PRIVATE' infra/ terraform.tfstate` | No matches. |
| Unknown host gets no certificate | `openssl s_client -connect <ip>:443 -servername unknown.example.com` | Handshake fails; nothing new in the certificate store. |

## 9. Maintenance

- Re-run this review when a phase ships or a trust boundary changes.
- Every new mitigation lands with a test, and the test name goes in the Evidence column in the same change.
- Any "Gap" that is accepted instead of fixed becomes an ADR, so the risk is recorded as a decision.

| Date | Change |
|---|---|
| 2026-12-10 | Initial Phase 1 model. |
| 2026-12-10 | Closed G-1, G-5, G-12 and the logging half of G-2; added T-19b. |
