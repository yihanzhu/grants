#!/usr/bin/env bash
# Fails unless a commit is on main: it must be an ancestor of origin/main.
# Usage: scripts/check-on-main.sh [COMMIT]   (default: HEAD)
# Used by scripts/release.sh and by .github/workflows/release.yml.
set -euo pipefail

CDPATH= cd "$(dirname "$0")/.."

commit="${1:-HEAD}"
if ! git rev-parse --verify --quiet "$commit^{commit}" >/dev/null; then
  echo "check-on-main: $commit is not a commit" >&2
  exit 2
fi
if ! git rev-parse --verify --quiet refs/remotes/origin/main >/dev/null; then
  echo "check-on-main: origin/main is missing; fetch it first" >&2
  exit 2
fi
if ! git merge-base --is-ancestor "$commit" refs/remotes/origin/main; then
  echo "check-on-main: $(git rev-parse --short "$commit") is not on origin/main, so it must not be released" >&2
  exit 1
fi
