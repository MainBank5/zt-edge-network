#!/usr/bin/env bash
# Build static binaries and upload them (atomically) plus the SQL migrations.
#   scripts/deploy.sh <host-or-ip> [ssh-user]
# Env: GOARCH=amd64|arm64 (default amd64; use arm64 for Hetzner cax* types)
#      RESTART=1          restart the services after upload (leave unset on the very first deploy)
set -euo pipefail

HOST="${1:?usage: deploy.sh <host-or-ip> [ssh-user]}"
SSH_USER="${2:-deploy}"
GOARCH="${GOARCH:-amd64}"
REMOTE="$SSH_USER@$HOST"

OUT="$(mktemp -d)"
trap 'rm -rf "$OUT"' EXIT

echo "==> building linux/$GOARCH"
for bin in controlplane edge ztadmin; do
  CGO_ENABLED=0 GOOS=linux GOARCH="$GOARCH" \
    go build -trimpath -ldflags='-s -w' -o "$OUT/$bin" "./cmd/$bin"
done
( cd "$OUT" && sha256sum controlplane edge ztadmin )

echo "==> uploading"
for bin in controlplane edge ztadmin; do
  # Upload under a temp name, then rename: replacing a running binary in place fails
  # with "text file busy", while rename(2) over it is atomic and safe.
  scp -q "$OUT/$bin" "$REMOTE:/opt/zt-edge/bin/$bin.new"
  ssh "$REMOTE" "mv -f /opt/zt-edge/bin/$bin.new /opt/zt-edge/bin/$bin"
done
scp -q migrations/*.up.sql "$REMOTE:/opt/zt-edge/migrations/"

if [ "${RESTART:-}" = "1" ]; then
  echo "==> restarting services"
  # sudoers allows exact commands only, so one service per call.
  ssh "$REMOTE" "sudo systemctl restart zt-controlplane"
  ssh "$REMOTE" "sudo systemctl restart zt-edge"
else
  echo "==> uploaded. Not restarting (set RESTART=1 once the env files are populated)."
fi
