#!/usr/bin/env python3
"""Exercises the embedding patch and lockfile consistency checks."""

import importlib.util
from pathlib import Path
import subprocess
import sys
import tempfile
import tomllib
import unittest

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = Path(__file__).with_name("check-embedding-patches.py")

SPEC = importlib.util.spec_from_file_location("check_embedding_patches", SCRIPT)
CHECKER = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(CHECKER)

ROOT_TEXT = (ROOT / "Cargo.toml").read_text(encoding="utf-8")
ROOT_LOCK_TEXT = (ROOT / "Cargo.lock").read_text(encoding="utf-8")
EDGE_LOCK_TEXT = """\
[[package]]
name = "shoes"
version = "0.1.0"
dependencies = [
 "alpha",
 "beta 1.0.0",
 "dev-tool",
]

[[package]]
name = "alpha"
version = "1.0.0"
dependencies = [
 "beta 1.0.0",
]

[[package]]
name = "beta"
version = "1.0.0"

[[package]]
name = "beta"
version = "2.0.0"

[[package]]
name = "dev-tool"
version = "1.0.0"

[[package]]
name = "gamma"
version = "1.0.0"
dependencies = [
 "beta 2.0.0",
]
"""


class PatchTableTests(unittest.TestCase):
    def check_texts(self, root_text: str, embedding_text: str) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root_manifest = Path(tmp) / "root.toml"
            embedding_manifest = Path(tmp) / "embedding.toml"
            root_manifest.write_text(root_text, encoding="utf-8")
            embedding_manifest.write_text(embedding_text, encoding="utf-8")
            CHECKER.check(root_manifest, embedding_manifest)

    def test_repository_embedding_manifest_matches_root(self):
        CHECKER.check(
            ROOT / "Cargo.toml", ROOT / "tests/embedding/Cargo.toml"
        )

    def test_changed_rev_fails(self):
        marker = 'rev = "'
        start = ROOT_TEXT.index(marker) + len(marker)
        replacement = "0" if ROOT_TEXT[start] != "0" else "1"
        mutated = ROOT_TEXT[:start] + replacement + ROOT_TEXT[start + 1 :]
        with self.assertRaisesRegex(ValueError, "patch\\.crates-io"):
            self.check_texts(ROOT_TEXT, mutated)

    def test_removed_entry_fails(self):
        lines = [
            line
            for line in ROOT_TEXT.splitlines(keepends=True)
            if not line.startswith("smoltcp = ")
        ]
        with self.assertRaisesRegex(ValueError, "smoltcp"):
            self.check_texts(ROOT_TEXT, "".join(lines))

    def test_added_entry_fails(self):
        marker = "[patch.crates-io]\n"
        mutated = ROOT_TEXT.replace(
            marker,
            marker + 'extra-crate = { version = "1" }\n',
            1,
        )
        with self.assertRaisesRegex(ValueError, "extra-crate"):
            self.check_texts(ROOT_TEXT, mutated)

    def test_sub_table_only_in_root_fails(self):
        sub_table = (
            "\n[patch.crates-io.extra_root_patch]\n"
            'git = "https://example.invalid/patch"\n'
            'rev = "0123456789abcdef"\n'
        )
        with self.assertRaisesRegex(ValueError, "extra_root_patch"):
            self.check_texts(ROOT_TEXT + sub_table, ROOT_TEXT)

    def test_sub_table_only_in_embedding_fails(self):
        sub_table = (
            "\n[patch.crates-io.extra_embed_patch]\n"
            'git = "https://example.invalid/patch"\n'
            'rev = "0123456789abcdef"\n'
        )
        with self.assertRaisesRegex(ValueError, "extra_embed_patch"):
            self.check_texts(ROOT_TEXT, ROOT_TEXT + sub_table)

    def test_sub_table_matches_inline_table(self):
        spec = tomllib.loads(ROOT_TEXT)["patch"]["crates-io"]["blake3"]
        lines = [
            line
            for line in ROOT_TEXT.splitlines(keepends=True)
            if not line.startswith("blake3 = ")
        ]
        sub_table = (
            "\n[patch.crates-io.blake3]\n"
            f'git = "{spec["git"]}"\n'
            f'rev = "{spec["rev"]}"\n'
        )
        self.check_texts(ROOT_TEXT, "".join(lines) + sub_table)

    def test_other_patch_source_only_in_root_fails(self):
        source = (
            '\n[patch."https://github.com/example/other"]\n'
            'extra = { git = "https://example.invalid/other", rev = "0123456789abcdef" }\n'
        )
        with self.assertRaisesRegex(ValueError, "example/other"):
            self.check_texts(ROOT_TEXT + source, ROOT_TEXT)

    def test_other_patch_source_only_in_embedding_fails(self):
        source = (
            '\n[patch."https://github.com/example/other"]\n'
            'extra = { git = "https://example.invalid/other", rev = "0123456789abcdef" }\n'
        )
        with self.assertRaisesRegex(ValueError, "example/other"):
            self.check_texts(ROOT_TEXT, ROOT_TEXT + source)

    def test_other_patch_source_matches(self):
        source = (
            '\n[patch."https://github.com/example/other"]\n'
            'extra = { git = "https://example.invalid/other", rev = "0123456789abcdef" }\n'
        )
        self.check_texts(ROOT_TEXT + source, ROOT_TEXT + source)

    def test_formatting_and_comments_are_ignored(self):
        marker = "[patch.crates-io]\n"
        mutated = ROOT_TEXT.replace(
            marker, marker + "\n# Local explanatory note\n", 1
        )
        self.check_texts(ROOT_TEXT, mutated)

    def test_comment_after_table_header_is_ignored(self):
        marker = "[patch.crates-io]\n"
        mutated = ROOT_TEXT.replace(
            marker, marker + "# Local explanatory note\n", 1
        )
        self.check_texts(ROOT_TEXT, mutated)

    def test_comment_on_patch_line_is_ignored(self):
        marker = "blake3 = "
        start = ROOT_TEXT.index(marker)
        end = ROOT_TEXT.index("\n", start)
        mutated = ROOT_TEXT[:end] + " # pinned fork" + ROOT_TEXT[end:]
        self.check_texts(ROOT_TEXT, mutated)

    def test_missing_patch_table_fails(self):
        with self.assertRaisesRegex(ValueError, "patch\\.crates-io"):
            self.check_texts(ROOT_TEXT, '[package]\nname = "x"\n')

    def test_empty_root_patch_table_fails(self):
        lines = []
        in_patch = False
        for line in ROOT_TEXT.splitlines(keepends=True):
            stripped = line.strip()
            if stripped.startswith("[") and stripped.endswith("]"):
                in_patch = stripped == "[patch.crates-io]"
            elif in_patch and stripped and not stripped.startswith("#"):
                continue
            lines.append(line)
        with self.assertRaisesRegex(ValueError, "no \\[patch\\]"):
            self.check_texts("".join(lines), ROOT_TEXT)

    def test_cli_exit_codes(self):
        with tempfile.TemporaryDirectory() as tmp:
            root_manifest = Path(tmp) / "root.toml"
            embedding_manifest = Path(tmp) / "embedding.toml"
            root_manifest.write_text(ROOT_TEXT, encoding="utf-8")
            embedding_manifest.write_text(ROOT_TEXT, encoding="utf-8")
            base = [
                sys.executable,
                "-B",
                str(SCRIPT),
                "--root",
                str(root_manifest),
                "--embedding",
                str(embedding_manifest),
            ]
            ok = subprocess.run(base, capture_output=True, text=True)
            self.assertEqual(ok.returncode, 0, ok.stderr)

            embedding_manifest.write_text(
                "".join(
                    line
                    for line in ROOT_TEXT.splitlines(keepends=True)
                    if not line.startswith("blake3 = ")
                ),
                encoding="utf-8",
            )
            mismatch = subprocess.run(base, capture_output=True, text=True)
            self.assertNotEqual(mismatch.returncode, 0)
            self.assertIn("error:", mismatch.stderr)


class LockVersionTests(unittest.TestCase):
    def check_texts(self, root_text: str, embedding_text: str) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root_lock = Path(tmp) / "root.lock"
            embedding_lock = Path(tmp) / "embedding.lock"
            root_lock.write_text(root_text, encoding="utf-8")
            embedding_lock.write_text(embedding_text, encoding="utf-8")
            CHECKER.check_lock(root_lock, embedding_lock)

    def mutate_package(self, text: str, header: str, old: str, new: str) -> str:
        start = text.index(header)
        end = text.find("\n[[package]]", start)
        if end == -1:
            end = len(text)
        block = text[start:end]
        self.assertIn(old, block)
        return text[:start] + block.replace(old, new, 1) + text[end:]

    def test_matching_lock_with_embedding_package_passes(self):
        embedding = (
            ROOT_LOCK_TEXT
            + '\n[[package]]\nname = "shoes-embedding"\nversion = "0.0.0"\n'
        )
        self.check_texts(ROOT_LOCK_TEXT, embedding)

    def test_changed_dependency_version_fails(self):
        package = next(
            p
            for p in tomllib.loads(ROOT_LOCK_TEXT)["package"]
            if p["name"] == "anyhow"
        )
        marker = f'version = "{package["version"]}"'
        self.assertIn(marker, ROOT_LOCK_TEXT)
        mutated = ROOT_LOCK_TEXT.replace(marker, 'version = "999.0.0"', 1)
        with self.assertRaisesRegex(ValueError, "anyhow"):
            self.check_texts(ROOT_LOCK_TEXT, mutated)

    def test_changed_dependency_edge_fails(self):
        mutated = self.mutate_package(
            EDGE_LOCK_TEXT,
            'name = "alpha"\nversion = "1.0.0"',
            '"beta 1.0.0"',
            '"beta 2.0.0"',
        )
        with self.assertRaisesRegex(ValueError, "alpha.*beta 2\\.0\\.0"):
            self.check_texts(EDGE_LOCK_TEXT, mutated)

    def test_shoes_missing_dev_dependency_passes(self):
        embedding = self.mutate_package(
            EDGE_LOCK_TEXT,
            'name = "shoes"\nversion = "0.1.0"',
            ' "dev-tool",\n',
            "",
        )
        self.check_texts(EDGE_LOCK_TEXT, embedding)

    def test_shoes_extra_dependency_fails(self):
        embedding = self.mutate_package(
            EDGE_LOCK_TEXT,
            'name = "shoes"\nversion = "0.1.0"',
            ' "alpha",\n',
            ' "alpha",\n "gamma",\n',
        )
        with self.assertRaisesRegex(ValueError, "shoes.*gamma"):
            self.check_texts(EDGE_LOCK_TEXT, embedding)

    def test_new_dependency_version_fails(self):
        embedding = (
            ROOT_LOCK_TEXT
            + '\n[[package]]\nname = "new-extra-dep"\nversion = "1.0.0"\n'
        )
        with self.assertRaisesRegex(ValueError, "new-extra-dep"):
            self.check_texts(ROOT_LOCK_TEXT, embedding)

    def test_missing_shoes_fails(self):
        with self.assertRaisesRegex(ValueError, "shoes"):
            self.check_texts(ROOT_LOCK_TEXT, "")

    def test_cli_lock_mode(self):
        with tempfile.TemporaryDirectory() as tmp:
            root_lock = Path(tmp) / "root.lock"
            embedding_lock = Path(tmp) / "embedding.lock"
            root_lock.write_text(ROOT_LOCK_TEXT, encoding="utf-8")
            embedding_lock.write_text(ROOT_LOCK_TEXT, encoding="utf-8")
            base = [
                sys.executable,
                "-B",
                str(SCRIPT),
                "--lock",
                "--root",
                str(root_lock),
                "--embedding",
                str(embedding_lock),
            ]
            ok = subprocess.run(base, capture_output=True, text=True)
            self.assertEqual(ok.returncode, 0, ok.stderr)

            embedding_lock.write_text(
                ROOT_LOCK_TEXT + '\n[[package]]\nname = "z"\nversion = "9"\n',
                encoding="utf-8",
            )
            mismatch = subprocess.run(base, capture_output=True, text=True)
            self.assertNotEqual(mismatch.returncode, 0)
            self.assertIn("error:", mismatch.stderr)


if __name__ == "__main__":
    unittest.main()
