#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")/.."

if [ $# -ne 1 ]; then
  echo "Usage: $0 <backup.sql|backup.sql.gz>" >&2
  exit 1
fi

FILE="$1"
if [ ! -f "$FILE" ]; then
  echo "Backup file not found: $FILE" >&2
  exit 1
fi

DOCKER="${DOCKER:-docker}"
export POSTGRES_USER="${POSTGRES_USER:-helioscan}"
export POSTGRES_DB="${POSTGRES_DB:-helioscan}"

if ! command -v "$DOCKER" >/dev/null 2>&1; then
  echo "Docker CLI not found: $DOCKER" >&2
  exit 1
fi

echo "Restoring $FILE into PostgreSQL ($POSTGRES_DB). This replaces current data."
case "$FILE" in
  *.gz) gzip -dc "$FILE" ;;
  *) cat "$FILE" ;;
esac | "$DOCKER" compose exec -T postgres \
  psql -U "$POSTGRES_USER" -d "$POSTGRES_DB" -v ON_ERROR_STOP=1

echo "Restore complete."
