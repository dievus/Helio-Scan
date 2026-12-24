#!/usr/bin/env sh
set -eu
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
DIR="$ROOT/certs"
mkdir -p "$DIR"
if [ "${REGENERATE_CERTS:-0}" != "1" ] && [ -s "$DIR/server.crt" ] && [ -s "$DIR/server.key" ]; then
  exit 0
fi
if [ -z "${PUBLIC_HOST:-}" ] && [ -f "$ROOT/.env" ]; then
  PUBLIC_HOST="$(sed -n 's/^PUBLIC_HOST=//p' "$ROOT/.env" | tail -1)"
fi
HOST="${PUBLIC_HOST:-}"
SAN="DNS:localhost,IP:127.0.0.1,IP:::1"
if [ -n "$HOST" ]; then
  case "$HOST" in
    *[!0-9.]*) SAN="$SAN,DNS:$HOST" ;;
    *) SAN="$SAN,IP:$HOST" ;;
  esac
fi
if ! command -v openssl >/dev/null 2>&1; then
  echo "openssl is required to generate the self-signed certificate." >&2
  exit 1
fi
openssl req -x509 -nodes -newkey rsa:2048 -days 825 \
  -keyout "$DIR/server.key" \
  -out "$DIR/server.crt" \
  -subj "/CN=localhost" \
  -addext "subjectAltName=$SAN" \
  -addext "keyUsage=digitalSignature,keyEncipherment" \
  -addext "extendedKeyUsage=serverAuth" >/dev/null 2>&1
chmod 600 "$DIR/server.key"
echo "Generated self-signed TLS certificate in certs/."
