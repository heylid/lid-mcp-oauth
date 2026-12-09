#!/usr/bin/env bash
# Checks that wit/0.2.0/ is identical to lid-credentials' wit/0.2.0/: lid-credentials owns the
# interface and this repository vendors it unchanged (contract §2, §4).
#
#   scripts/check-wit.sh [ref]
#
# `ref` (or $WIT_REF) is the lid-credentials branch to compare with. Without one, it is the
# branch of the same name as the one given in $GITHUB_HEAD_REF or checked out here when
# lid-credentials has it (an epic's branch: epic-109-mcp-oauth), else `main`. Once the epic has
# merged, `main` has wit/0.2.0/; until then the epic's branch does. lid-credentials is private,
# so this needs `gh` with read access to it (in CI: GH_TOKEN). A README.md in wit/ is this
# repository's own note and is not compared; wit/ holds one directory per version.
set -euo pipefail

root=$(cd "$(dirname "$0")/.." && pwd)
repo=${WIT_REPO:-heylid/lid-credentials}
version=0.2.0
branch=${1:-${WIT_REF:-${GITHUB_HEAD_REF:-$(git -C "$root" branch --show-current 2>/dev/null || true)}}}
ref=main
if [ -n "$branch" ] && [ "$branch" != main ] && gh api "repos/$repo/branches/$branch" --silent 2>/dev/null; then
  ref=$branch
fi
echo "comparing wit/$version/ with $repo@$ref"

remote=$(mktemp -d)
trap 'rm -rf "$remote"' EXIT
mkdir -p "$remote/$version"
gh api "repos/$repo/contents/wit/$version?ref=$ref" --jq '.[] | select(.type == "file") | .name' >"$remote/names"
while read -r name; do
  case $name in
    */* | .* | '') echo "error: unexpected file name in $repo's wit/$version/" >&2; exit 1 ;;
  esac
  gh api -H "Accept: application/vnd.github.raw" "repos/$repo/contents/wit/$version/$name?ref=$ref" >"$remote/$version/$name"
done <"$remote/names"

if ! diff -ru "$remote/$version" "$root/wit/$version"; then
  echo "error: wit/$version/ differs from $repo@$ref's; copy it again (and update wit/README.md)" >&2
  exit 1
fi
echo "wit/$version/ is identical"
