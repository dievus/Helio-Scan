#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."

REPO="${1:-https://github.com/dievus/Helio-Scan.wiki.git}"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

echo "Publishing wiki from ./wiki to $REPO"
if ! git clone "$REPO" "$TMP" 2>/dev/null; then
  cat >&2 <<'MSG'
The wiki repository is not available yet.

GitHub does not create <repo>.wiki.git until the first wiki page exists.
Open https://github.com/dievus/Helio-Scan/wiki, create a first page (for
example, "Home"), then rerun this script.
MSG
  exit 1
fi

rm -rf "$TMP"/*
cp -a wiki/. "$TMP"/
cd "$TMP"
git add -A
if git diff --cached --quiet; then
  echo "No wiki changes to publish."
  exit 0
fi
git -c user.name="HelioScan Wiki" -c user.email="wiki@localhost" commit -m "Publish HelioScan wiki"
git push origin HEAD:master 2>/dev/null || git push origin HEAD:main
echo "Wiki published."
