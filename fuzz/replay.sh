#!/bin/bash
# Runs every committed seed once through its target, with limits on size, time and memory.
# Build the targets first.
set -euo pipefail
cd "$(dirname "$0")"
binaries=${CARGO_TARGET_DIR:-target}/$(rustc --print host-tuple)/debug

size=$(find seeds -type f -printf '%s\n' | awk '{ sum += $1 } END { print sum + 0 }')
if [ "$size" -gt 200000 ]; then
  echo "error: seeds take $size bytes, more than 200000" >&2
  exit 1
fi

for source in fuzz_targets/*.rs; do
  name=$(basename "$source" .rs)
  # An unmatched pattern stays literal, and libFuzzer fails on the missing file.
  seeds=(seeds/"$name"/*)
  echo "$name: ${#seeds[@]} seeds"
  timeout --kill-after=5s 60s "$binaries/$name" -timeout=10 -rss_limit_mb=1024 "${seeds[@]}"
done
