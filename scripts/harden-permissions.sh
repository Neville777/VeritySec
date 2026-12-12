#!/usr/bin/env bash
# Tighten host permissions of the bind-mounted directories/files used by the
# veritysec container. Idempotent. Default is a DRY RUN; pass --apply to change.
#
# PREREQUISITE: the container must run as the SAME uid/gid as the owner of these
# paths (Dockerfile APP_UID/APP_GID, or `docker run --user`). See
# scripts/run-container.sh. Applying this while the OLD container (uid != 1000)
# is still running removes its write access. Recreate the container first
# (or immediately after), see docs/security/docker-control-plane.md.
#
# Target modes (dirs / files; 'X' keeps existing exec bits on files):
#   config.yaml                      0600
#   agents/ skills/ tmp/ chat_uploads/   dirs 0750, files u+rw,g+r (0640/0750 if exec)
#   data/ log/                       dirs 0700, files 0600 (0700 if exec)
#
# Usage: scripts/harden-permissions.sh [--apply] [--root DIR] [--owner UID:GID]
set -euo pipefail

APPLY=0
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OWNER="$(id -u):$(id -g)"
while [ $# -gt 0 ]; do
  case "$1" in
    --apply) APPLY=1 ;;
    --root) ROOT="$2"; shift ;;
    --owner) OWNER="$2"; shift ;;
    -h|--help) sed -n 2,18p "$0"; exit 0 ;;
    *) echo "unknown arg: $1" >&2; exit 2 ;;
  esac
  shift
done
WANT_UID="${OWNER%%:*}"

run() { if [ "$APPLY" = 1 ]; then echo "+ $*"; "$@"; else echo "[dry-run] $*"; fi; }

# harden_tree PATH SYMBOLIC_MODE  (applied recursively)
harden_tree() {
  local p="$ROOT/$1" mode="$2"
  [ -e "$p" ] || { echo "skip (missing): $p"; return 0; }
  local foreign
  foreign=$(find "$p" ! -uid "$WANT_UID" 2>/dev/null | head -n 3 || true)
  if [ -n "$foreign" ]; then
    echo "WARNING: entries under $p not owned by uid $WANT_UID (chmod may not apply / app may lose access):" >&2
    echo "$foreign" | sed 's/^/    /' >&2
    echo "    fix: sudo chown -R $OWNER '$p'" >&2
  fi
  echo "current: $(stat -c '%a %U:%G' "$p")  ->  $1 ($mode)"
  run chmod -R "$mode" "$p"
}

harden_tree agents        'u=rwX,g=rX,o='
harden_tree skills        'u=rwX,g=rX,o='
harden_tree chat_uploads  'u=rwX,g=rX,o='
harden_tree tmp           'u=rwX,g=rX,o='
harden_tree data          'u=rwX,go='
harden_tree log           'u=rwX,go='

if [ -e "$ROOT/config.yaml" ]; then
  echo "current: $(stat -c '%a %U:%G' "$ROOT/config.yaml")  ->  config.yaml (0600)"
  run chmod 0600 "$ROOT/config.yaml"
fi

[ "$APPLY" = 1 ] || echo "Dry run only. Re-run with --apply to change modes."
