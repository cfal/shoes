#!/bin/bash
# Runs every committed seed once through its target, with limits on size, time and memory.
# Build the targets first.
set -euo pipefail
cd "$(dirname "$0")"
binaries=${CARGO_TARGET_DIR:-target}/$(rustc --print host-tuple)/debug

python3 -I <<'PY'
from pathlib import Path
import sys
import tomllib

sources = {path.stem for path in Path("fuzz_targets").glob("*.rs")}
with Path("Cargo.toml").open("rb") as manifest:
    binaries = {target["name"] for target in tomllib.load(manifest).get("bin", [])}
seed_root = Path("seeds")
directories = {path.name for path in seed_root.iterdir() if path.is_dir()}
empty = sorted(
    name
    for name in directories
    if not any(path.is_file() for path in (seed_root / name).iterdir())
)
if empty:
    sys.exit(f"error: empty fuzz seed directories: {', '.join(empty)}")
if sources != binaries or sources != directories:
    for label, names in [
        ("sources", sources),
        ("manifest binaries", binaries),
        ("seed directories", directories),
    ]:
        print(f"error: {label}: {', '.join(sorted(names))}", file=sys.stderr)
    sys.exit("error: fuzz sources, manifest binaries and seed directories differ")
PY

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
