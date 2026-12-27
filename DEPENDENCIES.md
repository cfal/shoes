# Dependency Maintenance

Refresh registry dependencies and maintained build tools without changing peer
fixtures. Change supported Rust/platform floors only when explicitly requested.
Use targeted Cargo updates and inspect source changes as well as versions.
Existing wildcard requirements are intentional; narrower requirements must be
reconsidered when upstream advances.
Regenerate [dependency notices](THIRD_PARTY_NOTICES.md) after lockfile changes.

## Protected Sources

The workspace patches in `Cargo.toml` are required by checkout/release builds:

- `cfal/rustls`: REALITY/TLS integration; retain the matching exact rustls
  requirements in both workspace manifests.
- `cfal/BLAKE3`: binary-context derivation for VLESS Encryption.
- `cfal/h3`: empty-DATA handling, a 64 KiB default decoded-header limit and
  per-stream rejection of oversized HEADERS. Shoes and Hickory share both
  h3 and h3-quinn.
- `cfal/hickory-dns`: connection-close recovery, healthy-upstream failover and
  bounded TCP/DoT receive progress.
- `cfal/smoltcp`: TUN/WireGuard TCP retransmission ACK sequencing.
- `cfal/gotatun`: releases `handle_incoming` locks before I/O, keeps persistent
  keepalive restarting handshakes after expiry, preserves handshake confirmation
  and monotonic session ordering, and treats cookie reply send errors as
  non-fatal.

Preserve each repository and full revision unless explicitly updating that fork.
Check every resolved consumer, especially Quinn, tokio-rustls, hyper-rustls,
rustls-platform-verifier, Hickory and Shoes; absence of unused-patch warnings is
not sufficient. Keep `publish = false` while workspace patches remain.

### H3

Shoes and Hickory share [h3 0.0.9](https://github.com/hyperium/h3/releases/tag/h3-v0.0.9)
and [h3-quinn 0.0.12](https://github.com/hyperium/h3/releases/tag/h3-quinn-v0.0.12),
the stable releases from December 10, 2026. Upstream
[`059daa9`](https://github.com/hyperium/h3/commit/059daa9706a43fed7d2d940b5c64403d0a19eb03)
matches both tagged crate trees. The unreleased changes are the fork patches
on [`shoes/h3-20261214-b761`](https://github.com/cfal/h3/tree/0499e8647bf4d95d2658370feadeeea900638502).
This series rebases `shoes/h3-20261204-c7b2` at
[`0044d8a`](https://github.com/cfal/h3/tree/0044d8a618c6e85c6dc300fec0ddfaa655ac1bb7)
from upstream `8485672`. The fork default branch lacks the full series.
Preserve annotated `shoes-h3-<short SHA>` tags for deployed pins.

Upstream now rejects [truncated DATA](https://github.com/hyperium/h3/pull/397)
with H3_FRAME_ERROR, drains buffered DATA before polling QUIC, caches buffer
lengths and handles header-map capacity errors. Its
[frame decoder](https://github.com/hyperium/h3/pull/398) supersedes the
incremental skip and length checks from [#366](https://github.com/hyperium/h3/pull/366).
It checks SETTINGS first on the control stream, caps SETTINGS at 64 KiB and
PUSH_PROMISE at 1 MiB, and limits ignored frames across the connection to
4096 frames and 16 MiB of declared payload per one-second window. Empty DATA
does not consume that budget. Upstream also rejects short fields in complete
frames and tracks DATA lengths as `u64`. Keep the fork regressions for both.

The fork still skips [empty DATA](https://github.com/hyperium/h3/pull/373)
on body and direct trailer reads in either direction. These probes count
toward the decoder’s 64 steps per poll, so a long run yields and resumes
without signaling EOF. DATA after trailers is invalid. The local decoded
limit defaults to 64 KiB to bound
[QPACK expansion](https://github.com/hyperium/h3/issues/379). Omitted peer
limits remain unlimited. The encoded HEADERS ceiling is the larger of 1 MiB
and the local field limit, subject to addressable buffer size. This preserves
larger XHTTP settings. Oversized HEADERS reject the affected request without
closing sibling streams. Control and post-trailer violations remain fatal.

Hickory 0.26.3 previously required h3 0.0.8 and h3-quinn 0.0.10, excluding
both new versions. [`cfal/hickory-dns`](https://github.com/cfal/hickory-dns/tree/1d80934f6b203f6e620cabe3378a6923ad059973)
on `shoes/h3-20261214-b761` updates just those requirements and the lockfile
over `shoes-doh-recovery` at `93435e5`. Keep all three Hickory pins together.
Check both inverse Cargo trees for a single fork source shared by Shoes and
hickory-net. The new http 1.1 minimum is satisfied by 1.6.0. Backend traits,
features, Rust 1.74 crate minimums, platform support and Quinn versions
(0.11.12, quinn-proto 0.11.19, quinn-udp 0.5.16) are unchanged from the old pin.

XHTTP resets unfinished frames rather than sending FIN, and drops pending
receives to cancel an idle stream without waiting for traffic or closing its
carrier. Empty DATA is a probe, not EOF, in either direction. The Quinn backend
still flushes pending writes before FIN and copies from the frame into Quinn's
send buffer. [#368](https://github.com/hyperium/h3/pull/368) would instead
retain the original `Bytes`, and with it Shoes' shared byte permits, until QUIC
acknowledgement or discard. Reassess future zero-copy changes against stalled
uploads and concurrent downloads before changing this ownership boundary.

### BLAKE3

As of December 5, 2026, upstream `master` and the latest non-yanked stable
release, [1.8.9](https://github.com/BLAKE3-team/BLAKE3/releases/tag/1.8.9),
are the same commit, `3d2992d47ca48a023da9f20dd458d1dadc3ab895`. Shoes pins
[`965662a46e25fbc2adaffe9891989c08e3d4930d`](https://github.com/cfal/BLAKE3/tree/965662a46e25fbc2adaffe9891989c08e3d4930d)
on `derive-key-bytes-upstream-20261205-1796428800026000`. The previous 1.8.7
pin, `5bd8a7ef060bac222502a449bb89b7bdcdb8ec09`, is retained on
`derive-key-bytes-upstream-20261115-1794700800046000` and was based on
`657284b1fa4c4378aa7422b4450dcb5c2c9052fc`. Both custom patches (byte-context
API and allocation-free regression tests) rebased unchanged. A third, test-only
patch checks Go-derived keys across material block, chunk and subtree boundaries.
Discover the published series before updating; the fork's default `master`
does not carry the API.

1.8.9 fixes [overreads in AVX2 and AVX-512 assembly](https://github.com/BLAKE3-team/BLAKE3/pull/610)
on Unix and Windows. The discarded bytes did not affect hashes, but reading an
unmapped page could crash. The hidden `Platform::hash_many` API now rejects
zero or non-block-multiple input lengths. [1.8.8](https://github.com/BLAKE3-team/BLAKE3/releases/tag/1.8.8)
released the alignment and AVX-512 zero-output fixes already in the old pin and
further hardened hexadecimal encoding and decoding. Invalid hex errors no
longer identify the offending byte; constant-time execution is not guaranteed.

BLAKE3's public features, native build script, supported targets, SIMD dispatch
and zeroization are unchanged. Hash equality now uses `constant_time_eq` 0.6.2,
whose build script detects inline assembly support for the compiler and target;
other locked consumers still need 0.4.2. The new guard-page regression uses
`libc` and Windows memory APIs only in the fork's tests. No change to Shoes'
Rust 1.99.1 minimum or protocol implementations.

[Upstream PR #596](https://github.com/BLAKE3-team/BLAKE3/pull/596) remains unmerged.
Retain the patch until a non-yanked registry release provides equivalent
raw-byte derivation that passes these vectors.
VLESS Encryption requires raw-byte contexts, including NUL and invalid UTF-8:
`DERIVE_KEY_CONTEXT` hashes the context, then `DERIVE_KEY_MATERIAL` hashes the
material using that context key. Text, hex, base64, lossy conversion and ordinary
keyed hashing are not substitutes. Preserve equivalence with `derive_key` for
valid UTF-8 and every Go-derived binary vector, including empty and multi-chunk
contexts. No Shoes API adaptation or wire-format change is needed. Check all
callers, including ordinary hashes in VLESS, NaiveProxy and rule updates, plus
Shadowsocks' textual KDF and XOF-derived subkeys.

Future updates must inspect the complete upstream delta and `range-diff`, then
run the fork's current CI matrix, official vectors and binary-context regression
in native/intrinsics/pure debug and release builds, including `no_std` and public
features. Confirm actual SIMD support: this refresh's local x86_64 Linux tests
executed SSE2, SSE4.1 and AVX2, but not AVX-512 or other architectures. Passing
early-return tests are not hardware coverage. In Shoes, use the current pinned
peer workflow, `binary_context_kdfs_match_go`, the VLESS Encryption fixtures,
Shadowsocks and NaiveProxy tests. Verify the final published full SHA with
`--locked`, inspect every resolved consumer, and regenerate dependency notices.

### GotaTun

Shoes patches GotaTun 0.10.3 via `cfal/gotatun` branch `main` pinned at
[`9e8358258197662ff328854369b881b0dd3c35ef`](https://github.com/cfal/gotatun/tree/9e8358258197662ff328854369b881b0dd3c35ef),
based on upstream `main` commit
[`3b14873e2c20ffa895312dc96b740488dd2c7950`](https://github.com/mullvad/gotatun/tree/3b14873e2c20ffa895312dc96b740488dd2c7950).
Upstream `main` splits out workspace crates `gotatun-crypto` and
`gotatun-packet` (re-exported through `gotatun`), hardens preshared keys via
zeroizing `PresharedKey`, and advances `aead`/`blake2`/`chacha20poly1305`/`hmac`.
The fork patch releases device and peer locks before async I/O in
`handle_incoming`, keeps `persistent_keepalive` restarting handshakes after
expiry, tracks per-session confirmation and monotonic generation ordering while
preserving concurrent `InitSent` retransmissions, and treats `CookieReply` send
errors as non-fatal. Both session and cookie counters retain
[#221](https://github.com/mullvad/gotatun/pull/221)'s conditional
portable-atomic fallback. Shoes' packet, transport and X25519 APIs, AWS-LC and
device features, and conditional atomic imports remain compatible.

The TAI64N base changes from `2^62 + 37` to wireguard-go's `2^62 + 10`.
The same-key handoff regression keeps a reference responder alive across Shoes
and wireguard-go initiators and requires success before the old 27-second
timestamp lead could expire. Existing both-role/rekey tests alone cannot detect
this difference. A recent old-version initiation can temporarily delay a fast
upgrade against retained responder replay state.

The published archive omits its repository-root license files. Corresponding
source URLs use its VCS metadata; offline notice tests pin the verified upstream
MPL and Cloudflare license hashes. Retain both bundled texts.

### Hickory

The current pin, [`aac633e`](https://github.com/cfal/hickory-dns/commit/aac633ef37aeb44643664928f8a1b64e36229c64)
on `shoes/shared-cache-20261226`, adds `ResolverBuilder::with_cache` over
`1d80934`. Shoes uses it to replace connections while keeping a pool's
cached answers. The supplied cache determines capacity and TTL limits.

The stable base remains [v0.26.3](https://github.com/hickory-dns/hickory-dns/releases/tag/v0.26.3),
[`bd37cafbdd86112a6da32878f8c9bab22e14377e`](https://github.com/hickory-dns/hickory-dns/commit/bd37cafbdd86112a6da32878f8c9bab22e14377e).
As of November 7, 2026, this is the latest non-yanked stable release of
`hickory-net`, `hickory-proto` and `hickory-resolver`; all three published crate
archives identify that exact source commit. The release branch has newer,
unreleased commits despite still declaring 0.26.3; main is 0.27.0-alpha.1.
Neither is a published stable upgrade.

The [current H3 pin](#h3) builds on the DoH recovery changes in
[`93435e5`](https://github.com/cfal/hickory-dns/commit/93435e55f102ee637eadca89126be85931a804f3)
and the earlier multiplexer fix in
[`14df4ec4d6c501e23d7815cecd7f556b1cece4a1`](https://github.com/cfal/hickory-dns/commit/14df4ec4d6c501e23d7815cecd7f556b1cece4a1)
on `shoes/0.26.3-multiplexer-wakeup-20261107-1794067200053000`.
It retains both original commits from `fix/0.26-closed-transport-failover`,
including the previous Shoes pin
[`3fa0a0e3ebd9df778256f18e9264f70d284d31c0`](https://github.com/cfal/hickory-dns/commit/3fa0a0e3ebd9df778256f18e9264f70d284d31c0)
as an ancestor. Existing published branches and tags remain intact. The fork's
default branch does not carry the complete series; discover published refs
before choosing a maintenance source.

The additional patch backports upstream
[`a14d6027eca8a1cdcc3ef1d5d2deeafed21175b0`](https://github.com/hickory-dns/hickory-dns/commit/a14d6027eca8a1cdcc3ef1d5d2deeafed21175b0):
count received messages rather than their zero-based index, so consuming the
100-message receive budget schedules another poll. The budget itself is
unchanged. Shoes retains the 32-request per-connection limit, so this is not a
normal high-concurrency lookup failure. A buffered burst of unsolicited or stale
responses can nevertheless hide a valid answer behind that limit. Local,
certificate-verified DoT regressions reproduce timeouts in both hostname lookup
and raw exchange with 100 unsolicited responses, while 0 and 99 are controls.
The backport lets both paths finish without another query, reconnect or retry.

The original series backports upstream #3861's typed `ConnectionClosed` design
and adds narrowly scoped H3 recovery. Disconnected exchange channels are not
`Busy`; genuine queue pressure still is. H3 body errors retain their type,
remote whole-connection `ApplicationClose` is recognized alongside existing
clean-close handling, and stream-level `H3_REQUEST_CANCELLED` remains distinct.
The pool preserves healthy pending siblings and meaningful exhausted-pool
errors. The existing reused/fresh/repeated-close reconnect budgets remain
unchanged. Upstream merging #3861 does not supersede the complete H3 additions.
Neither this work nor external DNS successes establish the cause of Cloudflare's
original application close.

The multiplexer backport leaves package versions, public APIs, features,
Rust 1.88 minimum, platform support, server scoring and negative-response policy
unchanged. In particular, the
unreleased SERVFAIL retry change and connection-setup SRTT changes are not
included. Keep the resolver/net/proto pins together and verify tendns also uses
the fork proto, with no split registry/git types. Preserve the shared rustls and
h3/h3-quinn fork graph and the publishing guard.

Future refreshes must retain the closed-exchange, H3 body/classification,
pool-failover, error-precedence and exact reconnect-count regressions. Run the
standalone production check `cargo check -p hickory-net --locked --features
h3-aws-lc-rs` as well as tests: H3's test-only backend feature can hide production
compilation errors. Test Shoes' high-level hostname resolver and separate raw
exchange path, including buffered-response progress, deadlines, configured
routing and H3 socket-memory teardown.

### smoltcp

The maintained TCP recovery series originates on published `cfal/smoltcp` main
(`a80fa50dce926117669ef061f55f4d6bdad0904a`), based on upstream
`72a0d7892d696620541b1147c7cac471d421e554`, not the older release-based
`fix/tcp-ack-sequence` branch. The October refresh added regression coverage and
rebased it onto `24bda3b4f982625d8453d4360172557d24921c76`, producing the previous
pin [`042e568bfa39d0f111a23a4718ec257e474fd1e7`](https://github.com/cfal/smoltcp/commit/042e568bfa39d0f111a23a4718ec257e474fd1e7).

The November 7 refresh retained all three October commits on upstream
[`8b0e5c8598647fe92e2a1b87932d1932354fee0b`](https://github.com/smoltcp-rs/smoltcp/commit/8b0e5c8598647fe92e2a1b87932d1932354fee0b).
That series remains on `shoes/tcp-recovery-20261107-000034` at
[`7ef43e497f575cb0340a43e4f414f0f0b8760bf6`](https://github.com/cfal/smoltcp/commit/7ef43e497f575cb0340a43e4f414f0f0b8760bf6);
existing branches, tags and old pins remain intact.

The upstream changes in that refresh are unreleased: [#1242](https://github.com/smoltcp-rs/smoltcp/pull/1242)
cancels an armed idle keepalive deadline when `set_keep_alive(None)` is called,
without cancelling retransmission, persist or closing timers. Shoes uses this
when draining orphaned connections. [#1238](https://github.com/smoltcp-rs/smoltcp/pull/1238)
ends SLAAC polling after router solicitations are exhausted, and
[#1240](https://github.com/smoltcp-rs/smoltcp/pull/1240) adds `Interface::reset_slaac()`.
SLAAC remains disabled in Shoes. Features, dependencies, Rust minimum and
platform requirements are unchanged; no Shoes adapter changes are required.
Earlier RTO bounds, zero-window timer recovery, failed-fast-retransmission retry,
no-std CUBIC and full-window FIN clamping fixes remain included.

The November 7 series also fixes upstream's optional-deadline combination: an exhausted
SLAAC timer must not erase a pending socket deadline, and an idle socket set must
not erase a pending solicitation. An interface regression exercises exhaustion,
a pending TCP SYN, restarted solicitation scheduling and competing deadlines.
The keepalive sequence regression adds an open-window case that distinguishes
SND.UNA from the frontier, alongside the existing closed-window case. Both check
that probes leave the retransmission cursor and send frontier unchanged.

The November 27 pin is
[`8b79b32f2f054b0b584cb5b1712f28cd295ec4f8`](https://github.com/cfal/smoltcp/commit/8b79b32f2f054b0b584cb5b1712f28cd295ec4f8),
on `shoes/tcp-recovery-20261127-1795737600039000`. All six November 7 patches
are unchanged on upstream main
[`7de37764f793ad70c44096d746f9f8715496709b`](https://github.com/smoltcp-rs/smoltcp/commit/7de37764f793ad70c44096d746f9f8715496709b).
The package still declares **0.14.0**, also the latest stable registry release.
The only new runtime change, [#1255](https://github.com/smoltcp-rs/smoltcp/pull/1255),
resets an empty payload ring before reserving contiguous space in
`PacketBuffer::enqueue_with_infallible`. Previously, after dequeueing 15 bytes
from a 16-byte ring, reserving all 16 could incorrectly return `Full`.
This affects the closure-based datagram send APIs, not TCP's stream buffers
or Shoes' own TUN and WireGuard packet queues. No API, feature, dependency,
Rust minimum, offload or polling changes are needed in Shoes.

Preserve the complete recovery patch, not only its persistent send frontier:

- Pure ACKs use the non-rewound frontier; a zero peer window with queued stream
  data uses SND.UNA, while FIN-only flight retains the frontier.
- RSTs retain the baseline retransmission cursor. Fast retransmit cannot extend
  the frontier with unsent data. Keepalive probes use SND.UNA minus one.
- Probes and empty emissions do not advance the retransmission cursor; failed
  emission does not advance the send frontier. Socket reuse resets it.
- Relaxed receive acceptance applies only to empty None/PSH segments, bounded
  by scaling slack, physical receive capacity and the one-byte lost-FIN allowance.

The exact lost-FIN allowance, FIN-only ACK frontier and RST cursor are retained
fork policies, not universal RFC or OS behavior. Keepalive sequence placement
does not establish timer reachability with outstanding data.
Upstream [#1253](https://github.com/smoltcp-rs/smoltcp/pull/1253) concerns a
different case: a data-bearing FIN whose payload crosses the receive window.
It is not part of the November 27 target or the empty-segment allowance.

Shoes retains explicit CUBIC, IPv4/IPv6, medium-IP and 32-segment assembly.
Linux TUN transmit offload remains IPv4-only: the interface still does not
forward IPv6 segmentation metadata. TUN supplies partial TCP checksums when
offload is enabled; WireGuard's queue device uses software checksums and MTU-sized
packets without segmentation capabilities. Do not enable new offload paths
without checking `Device`, tokens, `PacketMeta`, ownership and poll wakeups.

For future refreshes, discover and compare published fork branches before
rebasing, inspect the complete upstream delta and `range-diff`, and pin the
tested full SHA in both manifest and lockfile. Run the fork's `ci.sh` matrix,
`socket::tcp::test::` with Reno/CUBIC, and library tests with the exact Shoes
feature set. Use separate target directories for baseline comparisons.
The oversized-frame offload fixture selects no congestion control; a separate
CUBIC regression checks its real flight limit. This avoids mistaking the old
fixture's 65 KB expectation under a 2,048-byte CUBIC window for a runtime bug.
Require deterministic loss/window/FIN/reset regressions as well as Shoes'
rootless TUN, shared IP-stack, WireGuard, kernel and macOS rootless-TUN checks.
Neither those tests nor the original [Shoes #197](https://github.com/cfal/shoes/pull/197)
establish the historical macOS stall's cause or comprehensive Linux/BSD/XNU interoperability.

### nix

The former `nix-rust/nix` patch was upstream, not a maintained fork.
[0.31.4](https://github.com/nix-rust/nix/tree/e9cde51b62589b375c4db3d2c706d2bcb0147472)
contains [#2821](https://github.com/nix-rust/nix/pull/2821)'s macOS-only gates
on `KextControl` and `UtunIfname`. With libc 0.2.191, GotaTun's resolved
`fs,net,socket,time,uio,user` features compile for `aarch64-apple-ios` with
0.31.4 and the former git pin; registry 0.31.3 fails on `SYSPROTO_CONTROL` and
`UTUN_OPT_IFNAME`. GotaTun and Linux rtnetlink require 0.31; tun 0.8.15
requires 0.32 with `ioctl`. Both are now registry dependencies.

## October 2026 Refresh

Registry updates include notify 8.2.1, Web PKI roots/root-certs 1.0.11, ICU 2.4,
ctutils 0.4.6, der 0.8.3, cc 1.10.0, openssl-probe 0.2.2, smallvec 1.16.4,
tinystr 0.8.5, uuid 1.29.0, yoke 0.8.4, zerovec 0.11.9/derive 0.11.7 and
rustix 1.1.6 through the test-only tempfile dependency.
ctutils fixes RUSTSEC-2026-0385; the root set removes two more eMudhra anchors.
ICU updates Unicode/IDNA data, and der tightens malformed DER handling.
Notify changes the macOS FSEvents bindings; stream-wide restart errors must not
be swallowed as optional per-path failures. See the changelog for user effects.

`parking_lot` stays on 0.12.5 (core 0.9.12). Version 0.13/core 0.10 probes
`futex_time64` before the legacy syscall for 32-bit waits and wakes, falling back
only on `ENOSYS`. Android API 26-29 app seccomp instead traps syscall 422 with
`SIGSYS`; API 30 and later explicitly allow it. There is no published fixed
successor. A global 0.12 constraint preserves the API 21 floor without adding
platform-specific lock types or rewriting synchronization. Reconsider when an
Android-safe stable release exists, including 0.13's removed eventual fairness
and the public `DynamicFileLogWriter::new` mutex-type compatibility.
See the [upstream probe](https://github.com/Amanieu/parking_lot/blob/85827ffa2ffb0b60d416e2e2a091f36b0e8e5a91/core/src/thread_parker/linux.rs#L42)
and [Android 8 ARM policy](https://android.googlesource.com/platform/bionic/+/f711b078b9656f7dbb52a046a7f992a450e8fa13/libc/seccomp/arm_policy.cpp#121).

The other non-excluded direct dependencies were already at their latest
non-yanked stable releases, including AWS-LC, Quinn, GotaTun, tun, rcgen,
instant-acme, Tokio and ML-KEM. Prereleases (including notify 9) and unreleased
git commits are not stable upgrades.

Newer incompatible transitive families remain constrained by their parents:
GotaTun retains its older RustCrypto/rand/x25519/thiserror families; Hickory
retains prefix-trie 0.8 and system-configuration 0.7; Quinn retains quinn-udp 0.5;
DashMap retains hashbrown 0.14; prost-derive caps itertools at 0.14; ASN.1
parsers retain nom 7 and num-bigint 0.4. Platform parents likewise constrain
older Windows/JNI/WASI families. Do not force these through patches, extra direct
dependencies, or fork-manifest edits. The deprecated serde_yaml dependency still
pulls unmaintained unsafe-libyaml; replacing the configuration parser is a
separate compatibility change, not an available version bump.

Build tools use cargo-about 0.9.3, cargo-ndk 4.1.2, cross 0.2.5, Node 26 and
the Rust 1.99.1 Docker builder. The Rust minimum is now 1.99.1, checked separately
in CI, and the Docker runtime remains Bookworm. Go 1.27.3, cbindgen 0.29.4 and
cargo-llvm-cov 0.9.1 were already current. Keep peer hashes, frozen Shoes
baselines, fixture-generation provenance and historical benchmark evidence
unchanged when refreshing tooling.

## November 2026 Refresh

The November 6 inventory checks direct, development and transitive dependencies
against non-yanked stable releases. The refresh advances Shoes' BLAKE2 requirement
to 0.11 and rtnetlink to 0.24, and takes ML-KEM 0.3.4, log 0.4.35, mime 0.3.18, cc 1.11.0,
crc32fast 1.5.4, ctutils 0.4.8, module-lattice 0.2.4, notify-types 2.2.0,
netlink-packet-route 0.34, netlink-proto 0.14.1, utf8_iter 1.1/utf_types 1.0,
and wasm-bindgen 0.2.130/js-sys 0.3.107. That registry refresh left all protected
cfal repositories and full revisions unchanged, including Hickory; subsequent
fork refreshes are recorded above. The publishing guard remains.

[ML-KEM 0.3.4](https://github.com/RustCrypto/KEMs/releases/tag/ml-kem%2Fv0.3.4)
hardens secret-key formatting, comparisons, reduction and zeroization. Its XOF
sampling optimization must preserve the committed cross-language vectors.
[BLAKE2 0.11](https://github.com/RustCrypto/hashes/blob/blake2-v0.11.0/blake2/CHANGELOG.md)
uses digest 0.11, defaults to `alloc` instead of `std`, and removes its old SIMD
implementation. Salamander still hashes password followed by salt with unkeyed
BLAKE2b-256; full digest vectors cover compression-block boundaries.
GotaTun still requires BLAKE2 0.10 and the older RustCrypto families, so both
BLAKE2 versions are intentional. Its crypto-common 0.1.7 requires exactly
generic-array 0.14.7, blocking even the newer 0.14.9 patch release.

[rtnetlink 0.24](https://github.com/rust-netlink/rtnetlink/releases/tag/v0.24.0)
updates route/link parsing and netlink error handling. Strict kernel checking
remains opt-in; Shoes retains its existing connection construction, request
timeouts and reconciliation. Its nix 0.31 requirement removes the older 0.30
registry copy: Linux rtnetlink now selects the existing upstream git pin too,
enabling its `mount,process,sched,signal` features in the Linux cross-build matrix.
Published nix 0.31.3 still fails the actual iOS feature set with
libc 0.2.191; the unchanged upstream git pin passes that isolated compile check.
Parking_lot 0.13 remains blocked by the Android seccomp issue described above.
The rtnetlink and netlink-proto licenses now use standard MIT text with contributor
attribution instead of their previous modified-MIT bug-reporting condition;
the checksummed clarifications and generated notices retain the new originals.

AWS-LC, Quinn, Tokio, rcgen, instant-acme, GotaTun, tun, tendns and the remaining
eligible direct Rust dependencies were already current. Newer incompatible
transitive families remain constrained by their parents, not forced through
patches or fork edits. Prereleases are not stable upgrade candidates.

Documentation uses Astro 7.4.7, Starlight 0.42.9 and linkedom 0.18.15, with
compatible transitive updates and Node 26 LTS, matching the other Node jobs.
Vite retains rolldown 1.2 while Astro also accepts 1.3; Starlight retains satteri
0.10 while Astro requires 0.11. These parent constraints explain the duplicate
families and their platform-specific native/WASM packages.
Sitemap retains `@types/node` 24 despite the Node 26 build runtime; the shared
type package also satisfies Vite and `@types/sax` without another major copy.
Stable rolldown 1.3.0 requires optional WASM emnapi 2.0.0-beta.2 exactly; that
upstream transitive pin is not a direct prerelease upgrade or a forced override.
Pinned Actions advance Docker login to 4.8.0, release creation to 3.0.4 and build
provenance to 4.2.2. File-subject attestation keeps the existing permissions;
registry storage-record permissions are unnecessary. Artifact names, inputs,
architectures, credentials policy and peer baselines are unchanged.
Rust 1.99.1, Go 1.27.3, cargo-about 0.9.3, cargo-ndk 4.1.2, cbindgen 0.29.4,
cargo-llvm-cov 0.9.1 and cross 0.2.5 remain current.

## November 16, 2026 Refresh

All maintained cfal repositories, full revisions and matching rustls constraints
remain unchanged. `Cargo.toml` is authoritative; earlier dated fork sections
record historical maintenance evidence, not instructions to restore old pins.
The graph must retain one intended rustls fork and the shared Shoes/Hickory
h3/h3-quinn forks, alongside BLAKE3 and smoltcp.

The lockfile advances GotaTun to published 0.10.3, rustls-pki-types to 1.16.0,
rustls-webpki to 0.103.17, both Web PKI root packages to 1.0.12, notify to 8.2.2,
notify-types to 2.3.1, prost/prost-derive to 0.14.6 and their newly permitted
itertools to 0.15.0. Compatible updates also cover bumpalo, cc, const-oid,
crc32fast, errno, flate2, itoa, libloading, mio, rand 0.10, smallvec, syn 3 and
uuid. Existing wildcard and narrower version conventions are retained, except
both workspace rand requirements and Shoes' rand_core requirement now specify
0.10. The code requires `RngExt`; targeted resolution otherwise reassigned
wildcard consumers to the separately required older families. Inspect consumer
edges, not just package versions: bounded multi-major getrandom/windows-sys
requirements also need their existing newest selections retained.

Consequential changes and coverage:

- TLS DNS names normalize a trailing dot and reject hexadecimal numeric final
  labels. Captured-SNI handshakes retain certificate verification, disabled SNI,
  nested TLS and XHTTP behavior; HTTP/TLS sniff tests preserve original bytes.
- WebPKI rejects malformed/duplicate SCT extension wrappers, including in
  signature verification when chain verification is disabled. No automatic CT
  verification is enabled. Tests exercise server loading and verified,
  fingerprint-only and unverified client handshakes. Root-removal tests retain
  the prior emSign exclusions and cover all six newly removed anchors.
- flate2 changes streaming flush/finalization and pending-output handling.
  Shoes retains its low-level bounded decoder; regressions cover output-buffer
  boundaries, sync flushes, truncation, concatenated streams and trailing data.
- crc32fast adds runtime-detected AArch64 PMULL acceleration; cross-compilation
  alone does not exercise it. Mio/notify primarily fix Windows I/O completion
  and cancellation lifetimes; Windows runtime coverage remains unavailable.
- bumpalo 3.20.4 fixes concurrent zero-sized-allocation undefined behavior
  ([GHSA-j7wg-xg3h-2pr6](https://github.com/fitzgen/bumpalo/security/advisories/GHSA-j7wg-xg3h-2pr6)).
  A RustSec snapshot predating that advisory is not evidence of its absence.

Published nix 0.32.0 contains #2821, but GotaTun, tun and rtnetlink still require
0.31. The unchanged git pin and registry 0.32.0 pass isolated iOS checks using
Shoes' actual socket/net/fs/ioctl/time/uio/user features; registry 0.31.3 fails
with missing Apple-only symbols. Retain the patch rather than editing parents,
adding a second major, or substituting the broken registry 0.31.3. Parking_lot
0.13/core 0.10 still probes futex_time64 before falling back on ENOSYS, which
does not handle Android 26-29 seccomp traps; retain 0.12.5 and the API 21 floor.
Other parent-constrained RustCrypto/rand/windows families and prereleases are
not forcibly upgraded. Crypto-common 0.1.7 requires generic-array exactly 0.14.7;
the newer unyanked 0.14.9 cannot replace it without changing that parent.
AWS-LC, Quinn, Tokio, rcgen, instant-acme, tun, tendns,
ML-KEM and the other eligible direct Rust dependencies are already current.

Release builds advance to Rust 1.100.0, with matching sysroot notices; the
separate MSRV check remains 1.99.1. Docker retains Bookworm in both stages.
OpenWrt 25.12.6 supplies GCC 14.3.0 and unchanged musl 1.2.5, big-endian MIPS32r2
o32 soft-float ABI and static libraries. Preserve the existing GCC unwinder shim,
ELF static-link assertions and 24Kc QEMU smoke check. Its Linux 6.12 headers do
not establish a Shoes runtime minimum. Go advances to 1.27.4 for active peer
builds, not frozen fixture provenance. Node 26 resolves to 26.13.1. Cargo-about
0.9.3, cargo-ndk 4.1.2, cbindgen 0.29.4, cargo-llvm-cov 0.9.1 and cross 0.2.5
remain latest stable. Release Actions are already current; the rust-toolchain
SHA advances without runtime implementation changes. Permissions, action
inputs, caches, artifact contracts and pinned interoperability peers are retained.

Documentation advances to Astro 7.4.12 and Starlight 0.43.1. Explicit
`scopedStyleStrategy: 'where'` preserves the previous CSS specificity after
Starlight stops forcing that strategy. Compatible transitive updates and
their parent constraints are checked separately from direct dependency pins.
The language-icon check follows Starlight's new wrapper element and additionally
checks selected locales and theme choices; mobile icon styling remains intact.
Sitemap 10 retains Astro's stream API; checks require complete canonical URL
coverage, locale alternates and exclusion of error pages. Astro and its extracted
Vite plugin now require rolldown `~1.2.16`, while Vite requires `~1.2.18`:
the single 1.2.19 copy replaces root 1.3.0 plus nested 1.2.16 intentionally.
Its exact oxc-types 0.156 requirement explains that apparent downgrade too.
Starlight retains satteri 0.10.5 alongside Astro's 0.11.7; newer incompatible
transitives are not forced through overrides. i18next 27's changed defaults are
mediated by Starlight's explicit fallback locale and filtered dictionaries.

## November 26, 2026 Refresh

All five maintained fork repositories and their consumers remain unchanged.
Hickory's [0.26.4 security release](https://github.com/hickory-dns/hickory-dns/releases/tag/v0.26.4)
is not part of the pinned fork. Prioritize its question parser allocation
(GHSA-jwf5-j4q9-4jj8), UDP response handling (GHSA-pp6j-x65x-5wq5) and EDNS
cache fixes (GHSA-926f-jw6j-vrhh) in a separate fork refresh. A registry-only
audit does not clear the git sources. Check tendns' proto and all TLS/QUIC
consumers after re-resolution.

- [h2 0.4.21](https://github.com/hyperium/h2/blob/v0.4.21/CHANGELOG.md)
  corrects sensitive-header indexing, SETTINGS window reductions, empty DATA
  handling and reset eviction. Shoes' own H2 transports retain at most 50
  recently reset streams for one second. Hickory DoH and Hyper's Naive server
  use the upstream retention policy instead; neither exposes both controls.
  This tracking is separate from live-stream admission. Hyper 1.13 also fixes
  HTTP/1 shutdown and conflicting length metadata, and HTTP/2 CONNECT handling.
- Notify stays on 8.2.2. [Notify 9](https://github.com/notify-rs/notify/blob/notify-9.0.0/docs/UPGRADING_V8_TO_V9.md)
  limits FSEvents stream roots across the process: the old watch set can
  prevent its replacement from registering, leaving new inputs unwatched.
  A separate migration must cover this handoff and distinguish unrelated
  kqueue directory writes from changes to missing or symlinked inputs.
- Etherparse 0.21.1 and URL 2.5.9 fix [RUSTSEC-2026-0596](https://rustsec.org/advisories/RUSTSEC-2026-0596.html)
  and [RUSTSEC-2026-0592](https://rustsec.org/advisories/RUSTSEC-2026-0592.html).
  URL also percent-encodes literal carets in paths. Heapless 0.9.4 fixes
  upstream memory-safety issues and still satisfies smoltcp. These advisories
  do not establish reachability in Shoes. Chrono and unsafe-libyaml retain
  unmaintained notices; replacing either is not a version bump.
- Other updates include bytes (vectored order and truncation), regex (bounded
  matching and match offsets), zeroize, zerocopy, crc32fast, lru, cc and
  yaml-rust2. YAML's optional encoding feature remains off. Parking_lot 0.13
  is still incompatible with supported 32-bit Android; older RustCrypto,
  generic-array, prefix-trie, quinn-udp and OS bindings remain constrained by
  their parents. AWS-LC, Quinn, Tokio, GotaTun, ML-KEM, instant-acme and rcgen
  are already current. No peer or fixture pins changed.
- Astro 7.4.13 requires rolldown 1.3; its Vite plugin and Vite still require
  1.2. Both compatible native binding families are retained, with no override.
  Starlight, linkedom and mdast-util-from-markdown are current. Coverage uses
  cargo-llvm-cov 0.9.2 with the same Rust 1.99.1 compiler and LLVM tools.
  Release toolchains, Action refs and mobile floors were already current or
  deliberately pinned.

## December 6, 2026 Refresh

- [http 1.6](https://github.com/hyperium/http/blob/v1.6.0/CHANGELOG.md)
  tightens header-name validation and distinguishes ASCII strings from opaque
  field values. Hysteria2 clients and configured XHTTP/WebSocket headers retain
  their existing UTF-8 bytes. Byte validation still rejects CR, LF and NUL;
  it does not relax header-name, Host or framing rules.
- rcgen 0.14.11 and instant-acme 0.8.6 change default key generation from
  P-256 to P-384. Shoes supplies its own CSR and explicitly selects P-256 for
  the ACME account (ES256), certificate orders and TLS-ALPN-01 challenges.
  Existing keys need no conversion. REALITY already selects Ed25519 explicitly;
  its TLS camouflage fixtures retain P-256. A P-384 CertificateVerify does not
  fit the template's existing 128-byte record.
- arrayvec fixes undefined behavior in iteration and panic cleanup. cc 1.13
  honors CPPFLAGS and only inherits Rust flags for the Cargo target; validate
  native crypto on the release and mobile matrices. tun 0.8.16 changes Windows
  Wintun DLL lookup to search ancestor directories, not the Unix device code.
  Shoes' TUN module is Unix-only. Wintun and tun account for the additional
  windows-sys/link 0.101 family; async-task's cancellation and memory-safety
  fixes are also on that Windows dependency path, not Shoes' Tokio scheduler.
- All six cfal source revisions and consumer sets are unchanged. No nix patch
  remains. Notify 9 and parking_lot 0.13 retain the macOS watcher and 32-bit
  Android blockers described above. Other incompatible transitive families
  remain parent-constrained. In particular, GotaTun requires x25519-dalek 2,
  which requires curve25519-dalek 4. RustSec reports
  [RUSTSEC-2026-0620](https://rustsec.org/advisories/RUSTSEC-2026-0620.html)
  on both lockfiles; the advisory excludes the x-only operation used by this
  graph. This is not an upgrade to the fixed 5.1 family. Chrono and
  unsafe-libyaml retain their unmaintained notices.
- Release builds use Rust 1.100.1 with corresponding sysroot notices; the
  library minimum stays at 1.99.1. The docs and release actions advance to
  setup-node 7.2.0 and action-gh-release 3.0.5 without permission changes.
  Draft release reruns explicitly retain the existing body instead of replacing
  manual edits with generated notes. Coverage uses cargo-llvm-cov 0.9.3.
  Go 1.27.4, cross, Bookworm,
  the OpenWrt toolchain, Android API 21 and pinned test peers are unchanged.
- Astro 7.4.14, Starlight 0.43.2 and Vite 8.4.1 now share one rolldown 1.3.4
  and its native bindings. The docs check verifies both locales, copyable
  examples, link targets and the sitemap.

## December 16, 2026 Refresh

- [AWS-LC RS 1.20](https://github.com/aws/aws-lc-rs/releases/tag/v1.20.0)
  bundles AWS-LC 5.16, fixes AES key schedule setup and reduces unwiped key
  copies. Its native build now follows cc-rs toolchain precedence.
  [ML-KEM 0.3.8](https://github.com/RustCrypto/KEMs/blob/9bcd024f0d18641e967ce1e05e86acad31b4ddaf/ml-kem/CHANGELOG.md)
  changes polynomial arithmetic and key decoding. Shoes uses RustCrypto for
  seed expansion and public-key validation, then AWS-LC for encapsulation.
  Disabling the default `alloc` feature avoids computing and caching a 4.5 KiB
  matrix on each ML-KEM-768 public-key import. Keep `zeroize` enabled.
- [Hyper 1.13.1](https://github.com/hyperium/hyper/releases/tag/v1.13.1)
  fixes HTTP/1 upgrade cancellation and response ordering, and reports an
  HTTP/2 NO_ERROR reset during an incomplete body as an error. XHTTP uses
  h2 directly for HTTP/2. Tokio 1.54.2 hardens task cleanup after panics.
  Shoes uses synchronous tun devices with its own readiness loop, so tun
  0.8.17's async read changes do not replace that loop.
- Serde 1.0.230 replaces the yanked 1.0.229 release. serde_json 1.0.157
  addresses RUSTSEC-2026-0649, RUSTSEC-2026-0650 and RUSTSEC-2026-0659.
  The resolved graph does not enable `raw_value`. No change to JSON ordering
  or YAML flags. [jemalloc 5.4](https://github.com/tikv/jemallocator/releases/tag/0.8.0)
  adapts thread caches to demand. Shoes sets none of the retired controls.
- All 11 packages from the six protected repositories retain their revisions
  and consumers. Registry rustls 0.23.49, Hickory 0.26.4 and GotaTun 0.11
  require separate fork updates. Review [rustls 0.23.47's early-data fixes](https://github.com/rustls/rustls/releases/tag/v/0.23.47)
  and subsequent key-share changes at the next rebase. The macOS Notify,
  Android parking_lot and curve25519-dalek constraints above still apply.
  JNI 0.22.5 requires windows-link 0.100 while ipconfig requires 0.101.
- Go 1.27.5 builds the existing peers with new binary cache keys. Coverage
  uses cargo-llvm-cov 0.9.4. The Rust toolchain action and action-gh-release
  3.0.6 retain their inputs and permissions. Rust, Node, mobile and release
  platform floors are unchanged.
- Astro 7.5.2 and Vite 8.4.4 require rolldown 1.5 while Astro's Vite plugin
  requires 1.4. Starlight 0.43.3 retains satteri 0.10 alongside Astro's 0.11.
  SVGO 4.1.0 and its css-select dependency require css-what 7, excluding
  [8.1.0](https://github.com/advisories/GHSA-4x64-245j-54h4). Recheck the
  docs audit when SVGO updates. Do not force a cross-major override.

## December 26, 2026 Refresh

- [Tokio 1.55](https://github.com/tokio-rs/tokio/releases/tag/tokio-1.55.0)
  fixes lost wakeups, permit accounting during semaphore closure and short
  reads on pipes. Windows now uses generated bindings via windows-link.
  Leave Tokio's optional parking_lot feature off. It would pull in 0.13 on
  32-bit Android. Notify 9.0.1 still counts both live FSEvents watch sets
  against the process limit during reload.
- [etherparse 0.21.2](https://rustsec.org/advisories/RUSTSEC-2026-0720.html)
  initializes ARP read buffers and [gaps between IP fragments](https://rustsec.org/advisories/RUSTSEC-2026-0721.html).
  Shoes uses the packet builder and does not call either affected API.
  The UUID parser is unchanged in 1.30. The cipher update reaches GotaTun's
  XChaCha20-Poly1305 cookie handling. Keccak's software backend feeds ML-KEM and SHAKE.
  All 11 packages from the six protected repositories retain their revisions
  and consumers. GotaTun still requires x25519-dalek 2 and thus curve25519-dalek 4.
- cc 1.16 inherits x86 target features on MSVC and clang-cl. OpenWrt 25.12.7
  keeps GCC 14.3.0 and musl 1.2.5 with a [regcomp overflow fix](https://github.com/openwrt/openwrt/commit/1684a761a3bb99f11bb87eb02f62894563e119c6) for
  both MIPS toolchains (`ath79/generic` and `ramips/mt7621`).
  [action-gh-release 3.1.1](https://github.com/softprops/action-gh-release/releases/tag/v3.1.1)
  checks uploaded assets and rejects ambiguous replacements. Keep the release
  compiler and sysroot notices on 1.100.1 until the official Rust 1.101.0
  Bookworm image is available for both amd64 and arm64.
- Astro 7.5.3 and its Vite plugin require rolldown 1.5, while Vite 8.4.6
  requires 1.6. Starlight 0.43.4 still uses satteri 0.10 alongside Astro's
  0.11. SVGO still requires css-what 7 and pulls in domutils 3 via css-select.
  Linkedom also pulls in domutils 3 via htmlparser2. Recheck the npm advisories
  when these parents support css-what 8.1 and domutils 4.1.

## Android compatibility

The Android native libraries now require API level 24 for reentrant group name
lookups with `getgrnam_r`. Earlier refresh notes record the minimum supported
at the time. The 32-bit Android API 26–29 restriction on `parking_lot` still
applies.

## Validation

Use [the test guide](tests/README.md) and current workflows for exact commands.
In addition to formatting, strict clippy, unit/process and license checks, run
the pinned REALITY/Vision, VLESS Encryption, XHTTP/H3, Shadowsocks, DNS and
WireGuard suites. Preserve binary-context vectors, H3 empty-DATA/idle-stream
cancellation, TLS authentication and TUN/WireGuard loss-recovery regressions.
Require nonzero test counts and verify that requested peers actually execute.

Hosted macOS watcher/rootless-TUN tests, desktop builds, Android arm64/armv7 and
iOS device/simulator builds remain required. Cross-compilation is not device
runtime coverage; Windows and mobile-device execution are not covered by these
workflows. Do not claim those platforms passed runtime tests.
