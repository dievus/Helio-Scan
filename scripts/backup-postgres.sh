#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")/.."

DOCKER="${DOCKER:-docker}"
export POSTGRES_USER="${POSTGRES_USER:-helioscan}"
export POSTGRES_DB="${POSTGRES_DB:-helioscan}"

if ! command -v "$DOCKER" >/dev/null 2>&1; then
  echo "Docker CLI not found: $DOCKER" >&2
  echo "Set DOCKER to the CLI binary, for example DOCKER='/mnt/c/Program Files/Docker/Docker/resources/bin/docker.exe'." >&2
  exit 1
fi

mkdir -p backups
STAMP="$(date +%Y%m%d-%H%M%S)"
OUT="backups/helio-scan-${STAMP}.sql.gz"

"$DOCKER" compose exec -T postgres \
  pg_dump -U "$POSTGRES_USER" -d "$POSTGRES_DB" --no-owner --clean --if-exists \
  | gzip > "$OUT"

echo "Backup written to $OUT"
