#!/usr/bin/env python3
"""Checks the embedding project's patch tables and locked versions against root."""

import argparse
import difflib
import json
from pathlib import Path
import sys
import tomllib

ROOT = Path(__file__).resolve().parents[1]


def patch_tables(manifest_text: str) -> dict:
    """Returns every [patch] source table from a manifest as parsed TOML."""
    data = tomllib.loads(manifest_text)
    return data.get("patch", {})


def check(root_manifest: Path, embedding_manifest: Path) -> None:
    expected = patch_tables(root_manifest.read_text(encoding="utf-8"))
    actual = patch_tables(embedding_manifest.read_text(encoding="utf-8"))
    if not expected or not any(expected.values()):
        raise ValueError(f"{root_manifest} has no [patch] entries")
    if actual != expected:
        diff = "\n".join(
            difflib.unified_diff(
                json.dumps(expected, indent=2, sort_keys=True).splitlines(),
                json.dumps(actual, indent=2, sort_keys=True).splitlines(),
                fromfile=str(root_manifest),
                tofile=str(embedding_manifest),
                lineterm="",
            )
        )
        changed = sorted(
            source
            for source in set(expected) | set(actual)
            if expected.get(source) != actual.get(source)
        )
        names = ", ".join(f"patch.{source}" for source in changed)
        raise ValueError(
            f"patch tables differ from the root Cargo.toml ({names}); "
            f"copy them into {embedding_manifest}:\n{diff}"
        )


def locked_packages(lockfile: Path) -> dict[tuple[str, str, str | None], dict]:
    data = tomllib.loads(lockfile.read_text(encoding="utf-8"))
    return {
        (pkg["name"], pkg["version"], pkg.get("source")): pkg
        for pkg in data.get("package", [])
    }


def dev_only_packages(manifest: Path) -> set[str]:
    data = tomllib.loads(manifest.read_text(encoding="utf-8"))
    dev = set()
    required = set()
    for scope in [data, *data.get("target", {}).values()]:
        for table in ("dependencies", "build-dependencies", "dev-dependencies"):
            names = dev if table == "dev-dependencies" else required
            for alias, spec in scope.get(table, {}).items():
                names.add(spec.get("package", alias) if isinstance(spec, dict) else alias)
    return dev - required


def check_lock(root_lock: Path, embedding_lock: Path) -> None:
    """Allows adding only the local embedding package to the root lockfile."""
    root_packages = locked_packages(root_lock)
    embedding_packages = locked_packages(embedding_lock)
    if not any(name == "shoes" for name, _, _ in embedding_packages):
        raise ValueError(f"{embedding_lock} has no shoes package entry")
    unexpected = sorted(
        entry
        for entry in embedding_packages.keys() - root_packages.keys()
        if entry[0] != "shoes-embedding"
    )
    if unexpected:
        raise ValueError(
            f"{embedding_lock} changes package versions or sources relative to "
            f"{root_lock}: {unexpected}"
        )
    changed = []
    for entry in sorted(embedding_packages.keys() & root_packages.keys()):
        root_deps = set(root_packages[entry].get("dependencies", []))
        embedding_deps = set(embedding_packages[entry].get("dependencies", []))
        missing = root_deps - embedding_deps
        extra = embedding_deps - root_deps
        if entry[0] == "shoes" and missing:
            # Path dependencies resolve without the workspace's dev-dependencies.
            dev = dev_only_packages(root_lock.with_name("Cargo.toml"))
            missing = {dep for dep in missing if dep.split()[0] not in dev}
        for dep in sorted(missing | extra):
            changed.append(f"{entry[0]} -> {dep}")
    if changed:
        raise ValueError(
            f"{embedding_lock} changes dependency edges relative to {root_lock}: "
            f"{', '.join(changed)}"
        )


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--lock",
        action="store_true",
        help="compare Cargo.lock package versions instead of [patch] tables",
    )
    parser.add_argument("--root", type=Path)
    parser.add_argument("--embedding", type=Path)
    args = parser.parse_args()
    root_path = args.root or (
        ROOT / "Cargo.lock" if args.lock else ROOT / "Cargo.toml"
    )
    embedding_path = args.embedding or (
        ROOT / "tests/embedding/Cargo.lock"
        if args.lock
        else ROOT / "tests/embedding/Cargo.toml"
    )
    try:
        if args.lock:
            check_lock(root_path, embedding_path)
        else:
            check(root_path, embedding_path)
    except (OSError, ValueError) as error:
        print(f"error: {error}", file=sys.stderr)
        raise SystemExit(1) from error
    if args.lock:
        print("Embedding lockfile versions match root Cargo.lock.")
    else:
        print("Embedding [patch] tables match root Cargo.toml.")


if __name__ == "__main__":
    main()
