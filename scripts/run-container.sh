#!/usr/bin/env bash
# Run the veritysec container with the CORRECTED uid mapping and a loopback-only
# port. Reproduces the configuration of the container that was running when this
# was written (docker inspect veritysec): same image, mounts, env, network.
#
# This script does NOT stop or remove an existing container; stop/rm it yourself first.
# Env overrides: IMAGE, NAME, BIND (default 127.0.0.1), PORT (8765), APP_UID, APP_GID,
#                DOCKER_SOCK, EXTRA_ENV_FILE, RESTART (default "no" = current policy)
#                BROKER=1  opt-in: no docker.sock and no docker group in the app container; tool containers
#                          are started by the sandbox broker (scripts/run-broker.sh must be running).
#                          BROKER_DIR (default $ROOT/.broker). Default (unset/0) behaviour is unchanged.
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

# Group that grants access to the socket (root:docker 660 here, gid 144; skipped with BROKER=1). We pass
# it explicitly with --group-add so --user UID:GID (which drops the image's
# supplementary groups) still reaches the socket.
BROKER="${BROKER:-0}"
BROKER_DIR="${BROKER_DIR:-$ROOT/.broker}"
SOCK_ARGS=(--group-add "$(stat -c %g "$DOCKER_SOCK")" -v "$DOCKER_SOCK:/var/run/docker.sock")
CONFIG_SRC="$ROOT/config.yaml"
# The app persists settings (including the storage cleanup policy) by writing
# config.yaml, so the direct-mode mount must stay read-write. The broker-derived
# copy is regenerated from config.yaml on every start, so it stays read-only.
CONFIG_MOUNT="${CONFIG_SRC}:/app/config.yaml:rw"
BROKER_ARGS=()
if [ "$BROKER" = "1" ]; then
  # No docker.sock, no docker group: the app can only ask the broker to run allowlisted sandbox containers.
  # Other call sites (managed containers, tool installs, egress probe, C2) still need the socket and will
  # fail in this mode; see docs/security/docker-callsites.md.
  SOCK_ARGS=()
  [ -s "$BROKER_DIR/token" ] || { echo "BROKER=1 but $BROKER_DIR/token is missing: run scripts/run-broker.sh first" >&2; exit 1; }
  [ -S "$BROKER_DIR/run/broker.sock" ] || { echo "BROKER=1 but $BROKER_DIR/run/broker.sock is missing: is the broker running?" >&2; exit 1; }
  # config.yaml is mounted read-only and not edited in place: build a derived copy with sandbox.broker enabled.
  if grep -qE '^sandbox:' "$ROOT/config.yaml"; then
    echo "config.yaml already has a top-level sandbox: key; add under it:  broker: {enabled: true, socket: /run/veritysec-broker/broker.sock, token_file: /run/secrets/veritysec-broker-token}  and re-run" >&2
    exit 1
  fi
  umask 077
  CONFIG_SRC="$BROKER_DIR/config.broker.yaml"
  CONFIG_MOUNT="${CONFIG_SRC}:/app/config.yaml:ro"
  { cat "$ROOT/config.yaml"; printf '\n# appended by run-container.sh BROKER=1\nsandbox:\n  broker:\n    enabled: true\n    socket: /run/veritysec-broker/broker.sock\n    token_file: /run/secrets/veritysec-broker-token\n    fallback_to_direct: false\n'; } > "$CONFIG_SRC"
  BROKER_ARGS=(-v "$BROKER_DIR/run:/run/veritysec-broker:ro" -v "$BROKER_DIR/token:/run/secrets/veritysec-broker-token:ro")
fi

# SECURITY: mounting docker.sock gives this container root-equivalent control of the
# HOST (it can start a privileged container bind-mounting /). It is required today
# because the app launches sandbox/tool containers via the host daemon. See
# docs/security/docker-control-plane.md. Do not expose the port beyond loopback
# without authentication in front.
#
# NOTE: SILK_API_KEY was set via `docker run -e` on the current container; supply it
# through an env file (chmod 600) instead of the command line:
#   EXTRA_ENV_FILE=/path/to/veritysec.env  (contains SILK_API_KEY=...)
# If EXTRA_ENV_FILE is unset, $ROOT/.env.veritysec is used automatically when present.
ENV_FILE_ARGS=()
if [ -z "${EXTRA_ENV_FILE:-}" ] && [ -f "$ROOT/.env.veritysec" ]; then
  EXTRA_ENV_FILE="$ROOT/.env.veritysec"
fi
if [ -n "${EXTRA_ENV_FILE:-}" ]; then
  [ -r "$EXTRA_ENV_FILE" ] || { echo "EXTRA_ENV_FILE not readable: $EXTRA_ENV_FILE" >&2; exit 1; }
  ENV_FILE_ARGS=(--env-file "$EXTRA_ENV_FILE")
fi

exec docker run -d \
  --name "$NAME" \
  --restart "$RESTART" \
  --user "${APP_UID}:${APP_GID}" \
  ${SOCK_ARGS[@]+"${SOCK_ARGS[@]}"} \
  ${BROKER_ARGS[@]+"${BROKER_ARGS[@]}"} \
  -p "${BIND}:${PORT}:8765" \
  -e TLS_ENABLED=false -e GIN_MODE=release -e HOST=0.0.0.0 -e PORT=8765 \
  -e "VERITYSEC_HOST_PATH_MAP=/app/data=$ROOT/data /app/tmp=$ROOT/tmp" \
  "${ENV_FILE_ARGS[@]}" \
  -v "$ROOT/agents:/app/agents" \
  -v "$ROOT/chat_uploads:/app/chat_uploads" \
  -v "$ROOT/tmp:/app/tmp" \
  -v "$ROOT/data:/app/data" \
  -v "$ROOT/log:/app/log" \
  -v "$ROOT/skills:/app/skills" \
  -v "$CONFIG_MOUNT" \
  "$IMAGE" ./veritysec --http
