# Deploying the Phase 1 edge on Hetzner (Terraform)

This provisions ONE hardened VPS that runs Postgres, the control plane and the edge.
Replaces the manual host setup in `phase1-demo.md`; steps 4 to 6 of that doc still apply.

## What Terraform builds
| Piece | Detail |
|---|---|
| Firewall | Inbound 22 (your CIDRs only), 80, 443 (+ICMP). Applied at server creation, so there is no exposed window. |
| Server | Ubuntu 24.04, key-only SSH, root login off, `AllowUsers` the admin user, fail2ban, unattended security upgrades. |
| Service users | `zt` (control plane + DB role) and `zt-edge` (internet-facing edge) are separate, unprivileged, no shell. |
| Postgres | Local only, unix socket + peer auth: **no database password exists**. |
| systemd units | Sandboxed (`ProtectSystem=strict`, no new privileges, syscall filter, address-family limits). The edge's only capability is `CAP_NET_BIND_SERVICE`. |
| Secrets | **None in Terraform, state or cloud-init.** You create them on the box (below). |

## 1. Provision
```sh
export HCLOUD_TOKEN=...                          # Read & Write token for a dedicated Hetzner project
cd infra/terraform/edge
cp terraform.tfvars.example terraform.tfvars     # set admin_cidrs to your IP
hcloud server-type list                          # confirm server_type is orderable (default cx23)
terraform init && terraform plan && terraform apply
```
Create the DNS record shown in the `next_steps` output, then wait for first boot:
```sh
ssh deploy@<ip> 'cloud-init status --wait'
```
If you lock yourself out (wrong `admin_cidrs`), fix the firewall rule in Terraform and re-apply. The
Hetzner console is the fallback.

## 2. Upload binaries (services are enabled but not started)
```sh
scripts/deploy.sh <ip>                            # GOARCH=arm64 for cax* server types
```

## 3. Initialise the database
```sh
ssh deploy@<ip>
for f in /opt/zt-edge/migrations/*.up.sql; do
  sudo -u zt psql zt -v ON_ERROR_STOP=1 -f "$f"
done
```

## 4. Create secrets ON the server (they never touch Terraform or your laptop's disk)
```sh
export DATABASE_URL='postgres:///zt?host=/var/run/postgresql'

# Signing keypair: private key -> control plane env, public key -> edge env.
KEYS=$(mktemp)                                                # mktemp creates the file with mode 0600
/opt/zt-edge/bin/ztadmin gen-signing-key > "$KEYS"            # prints both lines
sudo -u zt tee /etc/zt-edge/controlplane.env >/dev/null < <(grep '^CP_SIGNING_KEY_B64=' "$KEYS")

EDGE_TOKEN=$(sudo -u zt env DATABASE_URL="$DATABASE_URL" /opt/zt-edge/bin/ztadmin create-edge -name edge-1 -region eu-central)
{ grep '^EDGE_SIGNING_PUBKEYS_B64=' "$KEYS"
  echo "EDGE_TOKEN=$EDGE_TOKEN"
  echo "EDGE_ACME_EMAIL=you@example.com"; } | sudo -u zt-edge tee /etc/zt-edge/edge.env >/dev/null
shred -u "$KEYS"; unset KEYS EDGE_TOKEN

ZT_API_KEY=$(sudo -u zt env DATABASE_URL="$DATABASE_URL" /opt/zt-edge/bin/ztadmin create-api-key -name my-laptop)
echo "$ZT_API_KEY"      # copy to your password manager NOW; it is shown once
unset ZT_API_KEY
```

## 5. Start and verify
```sh
sudo systemctl start zt-controlplane && sudo systemctl start zt-edge
systemctl is-active zt-controlplane zt-edge
journalctl -u zt-edge -n 30 --no-pager
```
Reach the admin API through an SSH tunnel (it binds to loopback only):
```sh
ssh -L 8080:127.0.0.1:8080 deploy@<ip>
curl -sS -X POST http://127.0.0.1:8080/v1/apps -H "Authorization: Bearer $ZT_API_KEY" \
  -H 'Content-Type: application/json' \
  -d '{"hostname":"app.example.com","origin_url":"http://10.0.0.5:8080"}'
```
Then continue with step 5 ("Prove it") in `phase1-demo.md`. The edge starts on Let's Encrypt
**staging**; set `EDGE_ACME_CA=production` in `edge.env` and restart once it works.

## Trade-offs to record as ADRs
1. **One box for all three components** is a demo shape. Multi-region (Phase 4) splits the control plane out and needs TLS/mTLS on the edge-to-control-plane link.
2. **The operator can act as `zt` and `zt-edge`** (needed to run `ztadmin`). That is acceptable for a single trusted admin, not for a team; a team needs an audited access path.
3. **`ignore_changes = [user_data, ...]`** protects the stateful server from accidental replacement, at the cost that cloud-init edits do not re-apply. Rebuild deliberately, or move config to a configuration-management step.
4. **The IP is tied to the server.** Replacing the server changes it; add a Hetzner primary or floating IP before you rely on DNS stability.
5. **Outbound traffic is unrestricted.** Egress filtering is a Phase 5 hardening item.
