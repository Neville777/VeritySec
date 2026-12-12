#!/usr/bin/env bash
# Run the veritysec container with the CORRECTED uid mapping and a loopback-only
# port. Reproduces the configuration of the container that was running when this
# was written (docker inspect veritysec): same image, mounts, env, network.
#
# This script does NOT stop or remove an existing container; stop/rm it yourself first.
# Env overrides: IMAGE, NAME, BIND (default 127.0.0.1), PORT (8765), APP_UID, APP_GID,
#                DOCKER_SOCK, EXTRA_ENV_FILE, RESTART (default "no" = current policy)
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
IMAGE="${IMAGE:-veritysec}"
NAME="${NAME:-veritysec}"
BIND="${BIND:-127.0.0.1}"       # was 0.0.0.0; set BIND=0.0.0.0 to expose on the LAN
PORT="${PORT:-8765}"
APP_UID="${APP_UID:-$(id -u)}"  # must own the bind-mounted dirs (host user, uid 1000 on this box)
APP_GID="${APP_GID:-$(id -g)}"
DOCKER_SOCK="${DOCKER_SOCK:-/var/run/docker.sock}"
RESTART="${RESTART:-no}"

# Group that grants access to the socket (root:docker 660 here, gid 144). We pass
# it explicitly with --group-add so --user UID:GID (which drops the image's
# supplementary groups) still reaches the socket.
SOCK_GID="$(stat -c %g "$DOCKER_SOCK")"

# SECURITY: mounting docker.sock gives this container root-equivalent control of the
# HOST (it can start a privileged container bind-mounting /). It is required today
# because the app launches sandbox/tool containers via the host daemon. See
# docs/security/docker-control-plane.md. Do not expose the port beyond loopback
# without authentication in front.
#
# NOTE: SILK_API_KEY was set via `docker run -e` on the current container; supply it
# through an env file (chmod 600) instead of the command line:
#   EXTRA_ENV_FILE=/path/to/veritysec.env  (contains SILK_API_KEY=...)
ENV_FILE_ARGS=()
[ -n "${EXTRA_ENV_FILE:-}" ] && ENV_FILE_ARGS=(--env-file "$EXTRA_ENV_FILE")

exec docker run -d \
  --name "$NAME" \
  --restart "$RESTART" \
  --user "${APP_UID}:${APP_GID}" \
  --group-add "$SOCK_GID" \
  -p "${BIND}:${PORT}:8765" \
  -e TLS_ENABLED=false -e GIN_MODE=release -e HOST=0.0.0.0 -e PORT=8765 \
  "${ENV_FILE_ARGS[@]}" \
  -v "$ROOT/agents:/app/agents" \
  -v "$ROOT/chat_uploads:/app/chat_uploads" \
  -v "$ROOT/tmp:/app/tmp" \
  -v "$ROOT/data:/app/data" \
  -v "$ROOT/log:/app/log" \
  -v "$ROOT/skills:/app/skills" \
  -v "$ROOT/config.yaml:/app/config.yaml:ro" \
  -v "$DOCKER_SOCK:/var/run/docker.sock" \
  "$IMAGE" ./veritysec --http
