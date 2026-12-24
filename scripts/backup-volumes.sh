#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")/.."

DOCKER="${DOCKER:-docker}"
PROJECT="${COMPOSE_PROJECT_NAME:-helio-scan}"

if ! command -v "$DOCKER" >/dev/null 2>&1; then
  echo "Docker CLI not found: $DOCKER" >&2
  exit 1
fi

mkdir -p backups
STAMP="$(date +%Y%m%d-%H%M%S)"
OUT_DIR="backups/volumes-${STAMP}"
mkdir -p "$OUT_DIR"

volumes=(
  "${PROJECT}_postgres_data"
  "${PROJECT}_review_data"
  "${PROJECT}_review_workspaces"
  "${PROJECT}_android_avd"
)

for volume in "${volumes[@]}"; do
  if ! "$DOCKER" volume inspect "$volume" >/dev/null 2>&1; then
    echo "Skipping missing volume: $volume" >&2
    continue
  fi
  archive="$OUT_DIR/${volume}.tar.gz"
  echo "Backing up $volume -> $archive"
  "$DOCKER" run --rm \
    -v "${volume}:/volume:ro" \
    -v "$(pwd)/${OUT_DIR}:/backup" \
    alpine:3.20 \
    tar -czf "/backup/$(basename "$archive")" -C /volume .
done

echo "Volume backups written under $OUT_DIR"
echo "Also run scripts/backup-postgres.sh for a logical SQL dump."
