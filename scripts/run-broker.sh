#!/usr/bin/env bash
# Start the sandbox broker container (cmd/docker-broker, shipped in the veritysec image).
# The broker is the ONLY container that gets docker.sock when the app runs with BROKER=1
# (scripts/run-container.sh). See docs/security/docker-control-plane.md.
#
# This script does NOT stop or remove an existing container; stop/rm it yourself first.
# It creates $BROKER_DIR (token, socket dir, audit log dir) on first use. The token is never printed.
#
# Env overrides:
#   IMAGE (veritysec)  NAME (veritysec-broker)  BROKER_DIR ($ROOT/.broker)  APP_UID/APP_GID (host user)
#   DOCKER_SOCK (/var/run/docker.sock)  RESTART (no)
#   ALLOW_ROOTS    colon separated HOST dirs tool containers may bind-mount (default "$ROOT/data:$ROOT/tmp");
#                  each is mounted into the broker at the SAME path
#   PATH_MAPS      space separated APP=HOST translations; default maps the app container's /app/data and
#                  /app/tmp to the host dirs scripts/run-container.sh mounts there
#   TOOLS_IMAGES   comma list of allowed images (default veritysec-tools:latest; use the digest for pinning)
#   ALLOW_CAPS     comma list of cap_add values (default NET_RAW, matches tool_execution.cap_add)
#   ALLOW_HOST_NETWORK=1  permit network=host (needed when tool_execution.network is "host", the default)
#   BRIDGE_NETWORKS comma list (default veritysec-tools)   MAX_MEMORY (4g) MAX_PIDS (1024) MAX_TIMEOUT (7200)
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
IMAGE="${IMAGE:-veritysec}"
NAME="${NAME:-veritysec-broker}"
BROKER_DIR="${BROKER_DIR:-$ROOT/.broker}"
APP_UID="${APP_UID:-$(id -u)}"
APP_GID="${APP_GID:-$(id -g)}"
DOCKER_SOCK="${DOCKER_SOCK:-/var/run/docker.sock}"
RESTART="${RESTART:-no}"
ALLOW_ROOTS="${ALLOW_ROOTS:-$ROOT/data:$ROOT/tmp}"
PATH_MAPS="${PATH_MAPS:-/app/data=$ROOT/data /app/tmp=$ROOT/tmp}"
TOOLS_IMAGES="${TOOLS_IMAGES:-veritysec-tools:latest}"
ALLOW_CAPS="${ALLOW_CAPS:-NET_RAW}"
ALLOW_HOST_NETWORK="${ALLOW_HOST_NETWORK:-0}"
BRIDGE_NETWORKS="${BRIDGE_NETWORKS:-veritysec-tools}"
MAX_MEMORY="${MAX_MEMORY:-4g}"
MAX_PIDS="${MAX_PIDS:-1024}"
MAX_TIMEOUT="${MAX_TIMEOUT:-7200}"

SOCK_GID="$(stat -c %g "$DOCKER_SOCK")"

umask 077
mkdir -p "$BROKER_DIR/run" "$BROKER_DIR/audit"
chmod 700 "$BROKER_DIR"
chmod 750 "$BROKER_DIR/run"          # the app (same uid/gid) traverses this to reach broker.sock
if [ ! -s "$BROKER_DIR/token" ]; then
  head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n' > "$BROKER_DIR/token"
  echo "created broker token $BROKER_DIR/token (mode 600)" >&2
fi
chmod 600 "$BROKER_DIR/token"

ROOT_ARGS=()
ALLOW_ARGS=()
IFS=':' read -r -a ROOTS <<< "$ALLOW_ROOTS"
for r in "${ROOTS[@]}"; do
  [ -d "$r" ] || { echo "ALLOW_ROOTS entry $r does not exist" >&2; exit 1; }
  ROOT_ARGS+=(-v "$r:$r")
  ALLOW_ARGS+=(-allow-root "$r")
done
MAP_ARGS=()
for m in $PATH_MAPS; do MAP_ARGS+=(-path-map "$m"); done
NET_ARGS=()
[ "$ALLOW_HOST_NETWORK" = "1" ] && NET_ARGS+=(-allow-host-network)

# The broker holds docker.sock, so it is the sensitive piece: no network, read-only rootfs, no caps.
exec docker run -d \
  --name "$NAME" \
  --restart "$RESTART" \
  --user "${APP_UID}:${APP_GID}" \
  --group-add "$SOCK_GID" \
  --network none \
  --read-only --tmpfs /tmp \
  --cap-drop ALL --security-opt no-new-privileges \
  --memory 256m --pids-limit 256 \
  --label veritysec.broker.daemon=1 \
  -e HOME=/tmp \
  -v "$DOCKER_SOCK:/var/run/docker.sock" \
  "${ROOT_ARGS[@]}" \
  -v "$BROKER_DIR/token:/run/secrets/veritysec-broker-token:ro" \
  -v "$BROKER_DIR/run:/run/veritysec-broker" \
  -v "$BROKER_DIR/audit:/var/log/veritysec-broker" \
  --health-cmd "docker-broker healthcheck --token-file /run/secrets/veritysec-broker-token" \
  --health-interval 30s \
  "$IMAGE" docker-broker serve \
    -socket /run/veritysec-broker/broker.sock -socket-mode 0660 -socket-group "$APP_GID" \
    -token-file /run/secrets/veritysec-broker-token \
    -audit-log /var/log/veritysec-broker/audit.jsonl \
    -allow-image "$TOOLS_IMAGES" -allow-cap "$ALLOW_CAPS" -allow-bridge-network "$BRIDGE_NETWORKS" \
    -max-memory "$MAX_MEMORY" -max-pids "$MAX_PIDS" -max-timeout "$MAX_TIMEOUT" \
    -uid "$APP_UID" -gid "$APP_GID" \
    "${ALLOW_ARGS[@]}" ${MAP_ARGS[@]+"${MAP_ARGS[@]}"} ${NET_ARGS[@]+"${NET_ARGS[@]}"}
