#!/usr/bin/env bash
# The reproducibility check (contract §4): builds the components twice, from two copies of the
# source at different paths, each with its own target directory and nothing cached, and fails
# unless the two dist/SHA256SUMS are identical.
#
#   scripts/repro.sh   (work dir: $REPRO_DIR, default target/repro)
set -euo pipefail

root=$(cd "$(dirname "$0")/.." && pwd)
work=${REPRO_DIR:-$root/target/repro}
rm -rf "$work"
for copy in one two-at-another-path; do
  mkdir -p "$work/$copy/src"
  (cd "$root" && git ls-files -co --exclude-standard -z | tar --null -cf - -T -) | tar -xf - -C "$work/$copy/src"
  CARGO_TARGET_DIR="$work/$copy/target" "$work/$copy/src/scripts/build.sh" "$@" >/dev/null
done
if ! diff -u "$work/one/src/dist/SHA256SUMS" "$work/two-at-another-path/src/dist/SHA256SUMS"; then
  echo "error: two builds of the same source differ" >&2
  exit 1
fi
cat "$work/one/src/dist/SHA256SUMS"
