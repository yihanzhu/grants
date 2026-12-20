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
dirty=$(git status --porcelain)
if [ -n "$dirty" ]; then
  echo "release: the working tree has uncommitted changes" >&2
  exit 1
fi

git fetch --quiet origin "+refs/heads/main:refs/remotes/origin/main" --tags
if git rev-parse --verify --quiet "refs/tags/$version" >/dev/null; then
  echo "release: tag $version already exists" >&2
  exit 1
fi

# Check and tag one commit, even if the checkout changes while the question is open.
commit=$(git rev-parse --verify HEAD)
scripts/check-on-main.sh "$commit"
scripts/check.sh

echo
echo "About to tag ${commit:0:7} ($(git log -1 --format=%s "$commit")) as $version and push the tag."
read -r -p "Push $version to origin? [y/N] " answer
case "$answer" in
  y | Y | yes | YES) ;;
  *) echo "Cancelled."; exit 1 ;;
esac

git tag -a "$version" -m "$version" "$commit"
git push origin "refs/tags/$version"
