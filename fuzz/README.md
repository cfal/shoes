# Fuzz targets

| Target | Parser | Checked beyond panics |
| --- | --- | --- |
| `client_hello` | TLS ClientHello reader for TLS, REALITY and ShadowTLS | Read sizes do not matter, no input byte is lost, split records join into one that parses the same, size limit |
| `xudp` | XUDP frames | Exact frame boundaries, incomplete frames stay buffered, metadata round trip |
| `uot` | UDP-over-TCP and `packet_addr` addresses | Byte-exact round trip, exact length |
| `tuic` | TUIC UDP messages, command lengths and addresses | Client and server agree, whole and fragmented round trip |
| `hysteria2` | Hysteria2 UDP messages, TCP requests and responses | Client and server agree, whole and fragmented round trip, response size limit |
| `srs` | sing-box binary rule sets | Truncated and extended files fail, heap stays within the compilation budget |
| `mrs` | Mihomo binary rule sets | Same as `srs` |

There is no rule-set encoder, so those two targets have no round trip. The checks live in
`src/fuzzing.rs` behind the `fuzzing` feature, which no release build enables.

## Running

The targets need a C++ compiler for libFuzzer and build on stable Rust. `.cargo/config.toml` adds
the coverage counters, which are stable compiler options. `cargo fuzz` is not used because it
defaults to AddressSanitizer, which needs nightly.

```sh
cd fuzz
cp ../Cargo.lock .
cargo build
./replay.sh
```

This replays the seeds, as CI does. To search for new inputs, give libFuzzer a scratch directory
before the seeds. It writes what it finds to the first directory:

```sh
target=xudp
mkdir -p "corpus/$target" artifacts
"target/$(rustc --print host-tuple)/debug/$target" "corpus/$target" "seeds/$target" \
  -max_total_time=60 -timeout=10 -rss_limit_mb=2048 -artifact_prefix=artifacts/
```

Pass a crash file as the only argument to run it again.

## Seeds

`seeds/` holds under 200 KB of small inputs. They repeat the wire vectors and fixtures of the unit
tests, except for the `openssl` ClientHellos, which OpenSSL 3.5 produced for the name
`camouflage.example`. Rule-set seeds named `payload_*` are uncompressed: the target wraps them in
the container format, so that mutations reach the decoder instead of failing a checksum. The first
byte of an SRS payload seed is the format version. Add a minimized input here once its bug is fixed.
