#!/usr/bin/env python3
"""Checks a packaged CLI, optionally through a cross-target runner."""

import argparse
from pathlib import Path
import subprocess
import tarfile
import tempfile
import zipfile

from build_version import check_version

ROOT = Path(__file__).resolve().parents[1]


def smoke(command):
    check_version(command)
    subprocess.run(
        [*command, "check", "--threads", "1", "examples/socks_basic.yaml"],
        cwd=ROOT, check=True, timeout=60,
    )
    # Key generation exercises the target's native crypto implementation, not just CLI parsing.
    subprocess.run(
        [*command, "generate-reality-keypair"],
        cwd=ROOT, check=True, timeout=60, stdout=subprocess.DEVNULL,
    )
    print("Packaged binary smoke passed")


def smoke_archive(artifact, runner):
    if artifact.name.endswith(".tar.gz"):
        binary_name = "shoes"
        with tarfile.open(artifact, "r:gz") as archive:
            member = archive.getmember(binary_name)
            if not member.mode & 0o100:
                raise ValueError(f"{artifact}: {binary_name} is not executable")
            contents = archive.extractfile(member).read()
    elif artifact.suffix == ".zip":
        binary_name = "shoes.exe"
        with zipfile.ZipFile(artifact) as archive:
            contents = archive.read(binary_name)
    else:
        raise ValueError(f"{artifact}: expected a .tar.gz or .zip release archive")
    with tempfile.TemporaryDirectory(prefix=".smoke-release-", dir=ROOT) as directory:
        binary = Path(directory) / binary_name
        binary.write_bytes(contents)
        if binary_name == "shoes":
            binary.chmod(member.mode & 0o777)
        smoke([*runner, str(binary.relative_to(ROOT))])


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("artifact", type=Path, help="release .tar.gz or .zip archive")
    parser.add_argument("command", nargs=argparse.REMAINDER, help="optional cross-target runner")
    args = parser.parse_args()
    smoke_archive(args.artifact, args.command)
