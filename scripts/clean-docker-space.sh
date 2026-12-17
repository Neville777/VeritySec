#!/usr/bin/env bash
# Reclaim disk space left behind by repeated VeritySec image rebuilds.
#
# Safe by default: removes only dangling (untagged, unreferenced) images and
# build cache older than 24h. Pass --all to drop the entire build cache (next
# build will be slower). Running containers and tagged images are untouched.
set -euo pipefail

CACHE_FILTER=(--filter until=24h)
if [ "${1:-}" = "--all" ]; then
  CACHE_FILTER=()
fi

echo "Before:"
df -h / | tail -1

docker image prune -f
docker builder prune -f "${CACHE_FILTER[@]}"

echo "After:"
df -h / | tail -1
