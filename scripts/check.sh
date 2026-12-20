#!/usr/bin/env bash
# Runs the same steps as .github/workflows/ci.yml: gofmt, go vet, go test -race.
# Usage: scripts/check.sh
# Tests run with HOME set to a temporary folder, so they never touch real settings.
set -euo pipefail

cd "$(dirname "$0")/.."

# Keep the real Go caches, because HOME is replaced below.
GOCACHE="$(go env GOCACHE)"
GOMODCACHE="$(go env GOMODCACHE)"
export GOCACHE GOMODCACHE

echo "== gofmt"
unformatted=$(gofmt -l .)
if [ -n "$unformatted" ]; then
  echo "These files need gofmt:"
  echo "$unformatted"
  exit 1
fi

echo "== vet"
go vet ./...

echo "== test"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
unset CLAUDE_CONFIG_DIR CODEX_HOME GRANTS_STATE_DIR XDG_STATE_HOME
HOME="$tmp" go test -race ./...
