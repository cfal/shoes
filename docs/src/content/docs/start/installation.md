---
title: Installation
description: Install shoes and check which version your configuration targets.
---

## Release binaries

Download the archive for your operating system and architecture from
[GitHub Releases](https://github.com/cfal/shoes/releases). Unix archives contain
`shoes`. The Windows `shoes-x86_64-pc-windows-msvc.zip` archive contains
`shoes.exe`. Extract the archive and put the executable on your `PATH`, or invoke
it directly from the extraction directory. Read that release's notes for
supported platforms, checksums, and installation requirements.

For 32-bit MIPS routers, releases also provide `mips-unknown-linux-musl`
(big-endian, since v0.3.7) and `mipsel-unknown-linux-musl` (little-endian,
for routers such as MediaTek MT7621 and MT7628). Both are static MIPS32r2, o32,
soft-float CLI executables; they do not support MIPS64, pre-R2 or R6 CPUs and
require 4 KiB kernel pages. Each executable is approximately 32 MiB, so check
available storage. Validation uses QEMU user mode with a 24Kc CPU, not physical
routers or an OpenWrt kernel; MIPS TUN and independent-peer WireGuard operation
have not been validated. No MIPS shared library or container image is provided.
The Tier 3 build uses Rust 1.100.1 with matching `rust-src`, `RUSTC_BOOTSTRAP=1`
and `-Z build-std`, plus pinned OpenWrt 25.12.7 GCC 14.3.0/musl 1.2.5 toolchains
(`ath79/generic` and `ramips/mt7621`) and the GCC unwinder adapter in the
[release workflow](https://github.com/cfal/shoes/blob/master/.github/workflows/build.yml).

```sh
shoes --version
```

On Windows, PowerShell can extract and run the binary without installing it
system-wide.

```powershell
Expand-Archive .\shoes-x86_64-pc-windows-msvc.zip -DestinationPath .\shoes
.\shoes\shoes.exe --version
```

Windows builds do not support TUN, WireGuard, Unix-domain sockets (including
`path` listeners and `clash_api_path`), remote rule updates or `rule_cache_dir`,
or binding sockets to an interface with `bind_interface`. Configurations that
require these features are rejected. Local file-based rule sources remain
available.

This site's header identifies the documented source revision.
Development documentation can describe features absent from the latest release.
For an older release, use the documentation included at its Git tag rather than
assuming every field on this site is supported.

## Build from source

The current source requires Rust 1.99.1 or newer. Build the revision you intend
to run, using its committed dependency lockfile:

```sh
git clone https://github.com/cfal/shoes.git
cd shoes
# Select the release tag or source commit you intend to run before building.
cargo build --release --locked
./target/release/shoes --version
```

Use `CARGO_BUILD_JOBS=1` on memory-constrained machines. The resulting binary
is `target/release/shoes`. Unix WireGuard builds include MPL-2.0-covered GotaTun
code; distributors must retain the repository's dependency notices and
corresponding source information.

Put the built executable on your `PATH`, or replace `shoes` in the following
guides with `./target/release/shoes` when running from the repository root.

Android native libraries require API level 24 or newer. Use `-P 24` with
`cargo ndk` and set the consuming app's `minSdk` to at least 24.

### Build metadata

Local builds include their commit hash even when built with `--release` or from
a release tag. Official release workflows explicitly set `SHOES_RELEASE_TAG` to
`v` followed by the package version; mismatches and known dirty checkouts fail
the build. This is a build label, not proof of artifact provenance.

Git-less builds, including Docker build contexts and source archives, can supply
`SHOES_BUILD_REVISION` as a 12-64 digit hexadecimal Git revision, optionally
followed by `.dirty`. Without Git or an explicit revision, non-release builds
show `+unknown`. Both inputs are build-time environment variables, also forwarded
by the repository's `Cross.toml`; setting them when running Shoes has no effect.
Docker builds accept the same names as `--build-arg` values.

After adding or removing Git metadata from an existing source tree, or restoring
a deleted tracked file without Git, run `cargo clean -p shoes` before rebuilding.
Local smoke checks require any explicit
revision to include `.dirty` when the binary was built from tracked changes;
omit the revision input to accept either local development form.

## Use as a Rust library

Shoes is not published on crates.io. Depend on it through Git; Cargo pins the commit in `Cargo.lock`:

```toml
[dependencies]
shoes = { git = "https://github.com/cfal/shoes" }
tokio = { version = "1", features = ["macros", "rt-multi-thread", "signal", "sync"] }
```

Cargo ignores a dependency's `[patch.crates-io]` table without warning, and Shoes does not compile without
its nine fork patches. Copy every `[patch]` table (currently `[patch.crates-io]`) from the root `Cargo.toml`
of the exact revision you depend on (the commit in `Cargo.lock`) into your own root `Cargo.toml`, not from
master, and keep them in sync when updating. See [`tests/embedding/Cargo.toml`](https://github.com/cfal/shoes/blob/master/tests/embedding/Cargo.toml),
checked by `python3 scripts/check-embedding-patches.py`.

On Unix, a host runs a TUN service with `config::load_configs`, `config::compile_configs`,
`dns::build_dns_registry`, and `tun::run_tun_from_config`. See
[`tests/embedding/src/main.rs`](https://github.com/cfal/shoes/blob/master/tests/embedding/src/main.rs)
for a complete program that CI builds on Linux. This entry point only runs unmanaged TUN devices:
`auto_route: true` is not supported and fails, so leave `auto_route` at its default `false`.

Public Rust modules may change between releases, with a changelog entry for each change in
[`CHANGELOG.md`](https://github.com/cfal/shoes/blob/master/CHANGELOG.md). Git dependencies stay on the
pinned commit until updated, so review it before updating Shoes.

Continue with [your first configuration](/start/first-config/).
