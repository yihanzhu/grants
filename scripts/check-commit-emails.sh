#!/usr/bin/env bash
# Fails when a commit has an author or committer email that is not a GitHub noreply
# address. Public commits must not show a private email address.
# Usage: scripts/check-commit-emails.sh REV...    (arguments for git rev-list, for
# example origin/main..HEAD, or SHA^! for one commit)
# Allowed: <id>+<name>@users.noreply.github.com, <name>@users.noreply.github.com, and
# noreply@github.com (the committer GitHub sets on merges made in the web interface).
# The message names the commit and the role only, so a CI log never shows the address.
set -euo pipefail

CDPATH= cd "$(dirname "$0")/.."

if [ "$#" -lt 1 ]; then
  echo "Usage: scripts/check-commit-emails.sh REV..." >&2
  exit 2
fi

# A failing git command stops the script here (set -e), so it cannot pass by mistake.
commits=$(git rev-list "$@")

bad=0
check() {
  case "$3" in
    *@*@*) echo "commit $1 has the $2 email with more than one @; use a GitHub noreply address" >&2; bad=1 ;;
    *[[:space:]]*) echo "commit $1 has a $2 email with whitespace; use a GitHub noreply address" >&2; bad=1 ;;
    *@users.noreply.github.com | noreply@github.com) ;;
    *) echo "commit $1 has a $2 email that is not a GitHub noreply address" >&2; bad=1 ;;
  esac
}

for commit in $commits; do
  author=$(git log -1 --format=%ae "$commit")
  committer=$(git log -1 --format=%ce "$commit")
  check "${commit:0:12}" author "$author"
  check "${commit:0:12}" committer "$committer"
done
exit "$bad"
