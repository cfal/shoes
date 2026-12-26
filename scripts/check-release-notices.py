#!/usr/bin/env python3
"""Checks that release artifacts reproduce the repository's dependency notices."""

import argparse
from pathlib import Path
import tarfile
import zipfile

ROOT = Path(__file__).resolve().parents[1]
RELEASE_RUST_VERSION = "1.100.1"


def expected_notices():
    names = (
        "LICENSE", "THIRD_PARTY_NOTICES.md", "licenses/dependencies.txt",
        "licenses/MPL-2.0.txt", "licenses/gotatun-CLOUDFLARE.txt",
        "licenses/musl-1.2.5.txt",
        f"licenses/rust-{RELEASE_RUST_VERSION}-COPYRIGHT-library.html",
        f"licenses/rust-{RELEASE_RUST_VERSION}-compiler-builtins.txt",
        f"licenses/rust-{RELEASE_RUST_VERSION}-sysroot-supplement.txt",
    )
    return {name: (ROOT / name).read_bytes() for name in names}


def check(artifact):
    expected = expected_notices()
    if artifact.suffix == ".zip":
        with zipfile.ZipFile(artifact) as archive:
            actual = {name: archive.read(name) for name in expected}
    else:
        with tarfile.open(artifact) as archive:
            actual = {name: archive.extractfile(name).read() for name in expected}
    for name, contents in expected.items():
        if actual[name] != contents:
            raise ValueError(f"{artifact}: incorrect {name}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("artifact", type=Path, help="release archive")
    check(parser.parse_args().artifact)
