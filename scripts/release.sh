#!/usr/bin/env bash
# Creates and pushes a release tag. Only the owner runs this script.
# Usage: scripts/release.sh vX.Y.Z
#
# A pushed v* tag starts .github/workflows/release.yml, which publishes the binaries,
# and it becomes what `go install ...@latest` resolves, for good. So this script first
# checks that HEAD is on main and that the tests pass, then asks before it pushes.
set -euo pipefail

CDPATH= cd "$(dirname "$0")/.."

version="${1:-}"
if ! [[ "$version" =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
  echo "Usage: scripts/release.sh vX.Y.Z" >&2
  exit 2
fi
if [ -n "$(git status --porcelain)" ]; then
  echo "release: the working tree has uncommitted changes" >&2
  exit 1
fi

git fetch --quiet origin main --tags
if git rev-parse --verify --quiet "refs/tags/$version" >/dev/null; then
  echo "release: tag $version already exists" >&2
  exit 1
fi

scripts/check-on-main.sh HEAD
scripts/check.sh

echo
echo "About to tag $(git rev-parse --short HEAD) ($(git log -1 --format=%s)) as $version and push the tag."
read -r -p "Push $version to origin? [y/N] " answer
case "$answer" in
  y | Y | yes | YES) ;;
  *) echo "Cancelled."; exit 1 ;;
esac

git tag -a "$version" -m "$version"
git push origin "refs/tags/$version"
