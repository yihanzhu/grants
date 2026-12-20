#!/usr/bin/env bash
# Fails when a commit in a range has an author or committer email that is not a GitHub
# noreply address. Public commits must not show a private email address.
# Usage: scripts/check-commit-emails.sh RANGE      (for example origin/main..HEAD)
# Allowed: <id>+<name>@users.noreply.github.com, <name>@users.noreply.github.com, and
# noreply@github.com (the committer GitHub sets on merges made in the web interface).
set -euo pipefail

CDPATH= cd "$(dirname "$0")/.."

if [ "$#" -ne 1 ]; then
  echo "Usage: scripts/check-commit-emails.sh RANGE" >&2
  exit 2
fi

bad=0
while read -r hash author committer; do
  for email in "$author" "$committer"; do
    case "$email" in
      *@users.noreply.github.com | noreply@github.com) ;;
      *)
        echo "commit $hash has the email $email; use a GitHub noreply address" >&2
        bad=1
        ;;
    esac
  done
done < <(git log --format='%h %ae %ce' "$1")
exit "$bad"
