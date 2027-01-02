# Changelog

## Unreleased

- Switched to the [Shoes Hickory 0.27.0-alpha.1 fork](https://github.com/cfal/hickory-dns/commit/9104a1ce84438b819a55b92f82d3ae7599e0edaa) and a [matching tendns revision](https://github.com/cfal/tendns/commit/4d66119f161d2a695e5b68650d17780fcde703b1). The DNS changes bound allocations when parsing questions, keep UDP clients listening after malformed replies and remove EDNS options from cached responses. HTTP/2 and HTTP/3 DNS requests still use POST.
- Pooled hostname lookups can try another configured server after DNS errors such as SERVFAIL or REFUSED within the original deadline. Raw DNS forwarding still passes these replies through.
- Fixed a duplicate TCP query after a truncated UDP response when both transports were listed separately for the same endpoint. This could delay the partial reply until the overall deadline. No configuration changes are required.
- Fixed `mixed` listeners dropping HTTP requests with a header or request line longer than 400 bytes, such as a long `Authorization` header or URL. They now use the same 32 KiB line buffer as `http` listeners. No configuration changes are required.

## v0.4.0

### Breaking configuration changes

Run `shoes check config.yaml` with the **v0.4.0 binary** before restarting. For a split configuration, pass all files together, for example `shoes check groups.yaml listeners.yaml`. Unknown fields now fail validation, including misspelled or misplaced options in nested protocols, transports and client certificates. Check the reported file and zero-based `config[N]` index. Errors inside `tendns` omit field names to protect keys.

| v0.3.8 configuration | What to use in v0.4.0 |
| --- | --- |
| `global_limits` | Rename the top-level key to `global_settings`. Keep its fields directly under that key. |
| `client_proxy: a` | Use `client_chain: a` for a single proxy. |
| `client_proxies: [a, b]` in a rule or ShadowTLS remote handshake | Use `client_chain: {pool: [a, b]}` to choose one proxy per connection. |
| `client_proxies: [a, b]` in a client group | Use `client_chains: [{chain: [a]}, {chain: [b]}]` to keep two separately selectable members. |
| TLS client with `type: tls` and `shadowtls_password` | Use `type: shadowtls` with `password`, the inner `protocol` and optional `sni_hostname`. To preserve v0.3.8’s outer TLS layer, keep `type: tls` and its TLS options outside, remove `shadowtls_password` and put the ShadowTLS block under its `protocol`. |
| VMess `aead` or `force_aead` | Delete the field, even when set to `true`. VMess always uses AEAD. |
| TLS server `sni_targets` or `targets` | Rename to `tls_targets` and keep the mapping. |
| TLS server `default_target` | Rename to `default_tls_target` and keep the target. |

**Do not just rename a proxy list.** Both removed spellings (`client_proxy` and `client_proxies`) could hold alternatives. The valid configuration `client_chain: [a, b]` sends traffic through **both** proxies in sequence. See [single-hop alternatives](https://shoes-rs.github.io/routing/rules/#single-hop-alternatives).

- **H2MUX clients** now share connections and enforce limits that previously had no effect. `max_connections: 0` is rejected. Choose either connection limits (defaults `max_connections: 4`, `min_streams: 4`) or a positive per-connection stream limit such as `h2mux: {max_streams: 8}`. With a positive `max_streams`, remove both other limits. `max_streams: 0` means unset. `h2mux: true` and `h2mux: {}` enable defaults with padding off. Omission, `false` and a blank value disable it. See [H2MUX](https://shoes-rs.github.io/protocols/h2mux/).
- **WireGuard clients and servers outside iOS** now default to `tcp_buffer_size: 131072` and `tcp_memory_bytes: 134217728` under `resource_limits`. Four buffers cost 512 KiB per flow. A fixed 32 MiB budget now admits 64 flows instead of 256, and budgets below 524288 bytes fail validation at the new buffer size. To keep the v0.3.8 defaults on a memory-constrained device, set `resource_limits: {tcp_buffer_size: 32768, tcp_memory_bytes: 33554432}`. iOS keeps those defaults. TUN defaults are unchanged.
- **Fake DNS on Unix** requires the `state_file` and its `.lock` file to be regular files owned by the account running Shoes. Replace symlinks and remove all group and other permissions from both files (for example, use mode `0600`) before startup.

### Routing and operational changes

- **VLESS and VMess servers** now route [XUDP](https://shoes-rs.github.io/protocols/xudp/) hostnames before lookup. Review hostname rules that were previously skipped. Remove `no_resolve: true` from IP rules that need to start a lookup. Local lookups use the listener’s `dns` or inherited `default_dns`. An upstream proxy now resolves ordinary names itself. Route names known only through local `hosts` or `/etc/hosts` directly, or make them resolvable at the proxy. Shoes resolves tendns private names locally even when proxying.
- [WireGuard](https://shoes-rs.github.io/protocols/wireguard/) prioritizes interactive traffic during bulk transfers, retries stale peer hostname lookups in direct mode and reports TCP outcomes and packet drops. Direct UDP sockets request a 4 MiB receive buffer by default. Adjust `global_settings.wireguard_socket_buffer` from 65536 to 16777216 bytes. Automatic reloads can keep unchanged direct outbound devices and their flows. Use SIGHUP to restart all devices.
- [Unix listeners](https://shoes-rs.github.io/config/server/#unix-socket-permissions) retain queued connections and permissions across reloads. Set `path_permissions` beside `path` for new sockets. Restart Shoes to change an existing listener’s owner, group or mode. Reloads that change those permissions are rejected.
- XHTTP clients now rotate pooled connections after a sampled request count (`pool.rotate_after_requests: 600-900`) or age (`pool.rotate_after_secs: 1800-3000`). The upper endpoints are exclusive. `rotate_after_sessions` defaults to unlimited. Set the first two limits to `-1` to disable both triggers, or `0` to select the defaults. Running requests finish on the old connection. See [XHTTP connection pool](https://shoes-rs.github.io/protocols/xhttp/#connection-pool).

### Distribution and embedding

- Added Windows x86-64 builds with a static C runtime. TUN, WireGuard, Unix sockets, remote rule updates and binding to an interface are not available there. See [Installation](https://shoes-rs.github.io/start/installation/).
- Added a static `mipsel-unknown-linux-musl` CLI release archive for little-endian MIPS32r2, o32, soft-float routers (such as MediaTek MT7621 and MT7628), built with OpenWrt 25.12.7's `ramips/mt7621` toolchain. Like the big-endian MIPS build, it requires 4 KiB kernel pages and is checked with QEMU user mode, not on physical routers.
- Android native builds now require API level 24 (previously 21). Pass `-P 24` to `cargo ndk` and set the app’s `minSdk` to at least 24. Android and iOS libraries are build-checked and remain source builds.
- The GitHub release contains ten Unix archives, one Windows ZIP and `SHA256SUMS`. Keep `LICENSE`, `THIRD_PARTY_NOTICES.md` and `licenses/` with redistributed binaries. GHCR images cover Linux amd64 and arm64. There is no crates.io release. `cargo install shoes` still installs an older version. For source builds, use the tag and `cargo build --release --locked` with Rust 1.99.1 or newer. MIPS requires the additional Tier 3 tools in the [installation guide](https://shoes-rs.github.io/start/installation/).
- Breaking for users of the Rust library: removed the public `ResolverCache` type (previously used by XUDP's early lookup). `ValidatedConfigs.dns_groups` is now `DnsGroups` instead of `Vec<ExpandedDnsGroup>`; it holds the expanded groups together with the private-name policy, dereferences to the group list and supports the same iteration forms. DNS-registry builders now take `DnsGroups`, so `build_dns_registry(validated.dns_groups)` still compiles and applies the private-name policy.
- Documented how to use Shoes as a Rust library through Git. Public modules may change between releases. In this one, resolved configuration types hold parsed IDs, ciphers and keys, `Direct {}`, `PortForward {}` and `TlsAlpn01 {}` are struct variants, the client variants of `Shadowsocks` have a new `h2mux` field (`None` keeps the previous behavior), Shadowsocks ciphers are created with `.parse()` instead of `.try_into()`, and these unused items are gone: the generic `config::server::RealityServerRecord` (use `config::server::RealityServerConfig`), standalone Serde implementations for `config::RuleActionConfig` and `config::ResolvedRuleActionConfig`, `dns::build_dns_registry_reusing`, `dns::build_dns_registry_with_limits`, `tun::run_tun_server`, `tun::PlatformInterface`, `tun::PlatformCallbacks`, `tun::NoOpPlatformCallbacks`, `resolver::TimeoutResolver::new` and its `DEFAULT_TIMEOUT`, `config::ConfigSelection::unwrap_config_mut`, `config::H2MuxConfig::to_options` (use its `padding` field), `config::ShadowsocksConfig::serialize_fields` and `ffi::stub_warning`.

### Other changes

- Added per-upstream `cache_min_ttl_secs` (0-3600 seconds) to keep successful DNS address answers cached for a configurable minimum time. The default is 0. For `system`, omit this field even when zero and use `native_cache_secs` for memoization. The minimum leaves empty or failed answers, raw forwarded answers, tendns publications and Fake-IP mappings unchanged. It applies to ordinary lookups of public names reached through tendns aliases. Rust library users constructing `DnsServerSpec::WithOptions` or `ExpandedDnsSpec` directly must add `cache_min_ttl_secs: None` or `cache_min_ttl_secs: 0`, respectively, for previous behavior. See [DNS configuration](https://shoes-rs.github.io/dns/configuration/).
- Added [tendns](https://crates.io/crates/tendns) private-name resolution through `global_settings.tendns`, covering encrypted TXT discovery domains and local IPv4 `hex_zones` across all resolvers without running a `tendns` DNS server. It covers local destinations, intercepted DNS, proxied destinations at any hop and XUDP, resolves private names locally to give proxies an address instead of the name, and supports WireGuard peer and ACME directory hostnames. Names inside private domains are fetched only by TXT and never fall back to ordinary DNS records, even when public A/AAAA records exist. Listener `address` hostnames, `clash_api_address` and `global_settings.ntp.server` refuse private names at configuration validation, as detailed in [private names](https://shoes-rs.github.io/dns/tendns/).
- Added macOS `bind_interface` support for outgoing client TCP, UDP, QUIC, DNS and direct WireGuard client sockets. The interface must have a route to the destination. macOS does not filter received packets by interface, so WireGuard servers continue to reject the option.
- Shadowsocks clients now accept `h2mux`, like VLESS, VMess and Trojan clients. UDP then uses H2MUX streams instead of UDP-over-TCP.
- Fixed H2MUX client uploads that could repeat data or stall when the peer's flow-control window was small, and connections to servers that speak first, such as mail servers, which used to hang.
- TUN, WireGuard and Linux desktop capture now send WebSocket keepalives, close the upstream after an error, and no longer let one slow UDP destination block the others on the same socket. See [TUN limits](https://shoes-rs.github.io/config/tun/).
- Fixed Snell UDP sessions that stopped for good in one direction when the peer read slowly, and VMess UDP datagrams that were joined when several arrived in one read.
- On Windows, UDP relays and QUIC connections now survive ICMP reports of closed ports or expired packet lifetimes.
- VMess now reports connections that close in the middle of a frame as errors instead of a normal end. Complete data before the cut is still delivered.
- ShadowTLS and REALITY servers that reach their handshake server through a proxy chain no longer drop data that arrives together with the proxy's reply.
- Fixed the Clash controller reporting an outer carrier such as TLS or WebSocket instead of the inner protocol that accepted a connection when the target inherited the listener's rules.
- DNS resolver logs and debug output now omit credentials and private DNS-over-HTTPS paths from upstream URLs.
- DNS lookups now reuse unexpired answers after an idle connection or transport failure triggers a resolver rebuild.
- Proxy chains now pass bytes that arrive together with an intermediate proxy's reply on to the next hop. They used to be dropped or to fail the connection.
- HTTP/2 CONNECT sessions are now also reused behind ShadowTLS and WebSocket, and after XHTTP, H2MUX, NaiveProxy, AnyTLS, Hysteria2 and TUIC hops. Different routes never share a session.
- NaiveProxy and HTTP/2 CONNECT clients open one connection for concurrent first requests, and a paused tunnel no longer stalls the others. NaiveProxy also keeps its connection when a single destination fails, and replaces one that the server is closing or that stops answering.
- VLESS and AnyTLS fallback now tries every address of the destination.
- SOCKS5 and Hysteria2 clients are no longer told that a rule blocked a connection when the dial was refused for another reason, such as a rejected upstream login or a local firewall.
- Listeners on `0.0.0.0` and on a specific IPv6 address with the same port no longer count as overlapping.
- Removed VLESS user IDs from the Vision debug log, and passwords, user IDs, keys and header values from the debug output of handlers and configuration types.
- `shoes --help` and `-h` print the usage and exit with status 0. Subcommands match only as the first argument after the options, and after `check` and its options every argument is a configuration file.
- The controller reports the inbound types Hysteria2, Tuic, Mixed, NaiveProxy and Tunnel instead of Shoes. Log targets of the TUIC and Hysteria2 servers changed to `shoes::tuic::server` and `shoes::hysteria2::server`; connector and handler setup now logs under `shoes::tcp_factory`, and fallback under `shoes::fallback`.
- Added Xray's XHTTP client request layout settings: query, header and cookie placement of session IDs and sequence numbers, session ID tables, obfuscated padding placement and the `tokenish` padding method, the upload method, and packets in headers or cookies. Clients can reach Xray servers that require these settings; default requests and Shoes servers are unchanged. See [XHTTP request layout](https://shoes-rs.github.io/protocols/xhttp/#request-layout).
- Updated [Tokio](https://github.com/tokio-rs/tokio/releases/tag/tokio-1.55.0) to fix missed wakeups, lost permits during shutdown and short reads that could stall pipes.
- Updated AWS-LC to fix undefined behavior in AES key setup and improve key cleanup. On builds using jemalloc, [version 5.4](https://github.com/tikv/jemallocator/releases/tag/0.8.0) now adjusts thread caches automatically and ignores seven retired cache settings.
- Updated HTTP header validation and ACME dependencies. Configured UTF-8 header values, outbound Hysteria2 password bytes, and the P-256 keys used for ACME accounts, certificates and challenges are unchanged.
- Updated BLAKE3 to 1.8.9 to fix out-of-bounds reads in AVX2 and AVX-512 assembly. Hashes, VLESS Encryption keys and Shadowsocks subkeys are unchanged.
- HTTP/2 fixes cover sensitive headers, flow control and shutdown. Shoes-managed connections keep their reset-stream limits; the Naive HTTP/2 server and DNS-over-HTTPS client now retain resets for up to five seconds. See [connection limits](https://shoes-rs.github.io/config/global-settings/#admission-caps).
- Hyper's HTTP/1.1 parser rejects bare line feeds in chunked trailers and discards Content-Length on responses that also specify Transfer-Encoding. Remote rule downloads now encode literal carets in URL paths as `%5E`.
- Updated packet parsing and embedded collections include upstream memory-safety fixes. The pinned Hickory fork does not yet include [0.26.4's resolver security fixes](https://github.com/hickory-dns/hickory-dns/releases/tag/v0.26.4).

## v0.3.8

- Recover managed Linux TUN forwarding after detected underlay route or source changes without releasing capture ownership, fake-IP mappings, or explicit proxy selections. Complete outages pause forwarding until recovery can proceed; workers rebuild from the accepted configuration, and correcting reloads remain available. A detected change resets all proxy workers in the process, including non-TUN listeners. Existing flows are cancelled and applications must reconnect; this does not migrate sessions or detect every Internet outage. See [managed TUN recovery and limitations](https://shoes-rs.github.io/config/tun/#managed-linux-desktop-capture).
- Retire failed DNS transport generations and lazily rebuild on the next query, sharing reconstruction across concurrent callers while preserving request deadlines. For Hickory-backed resolver groups, the query that encounters a refreshable transport failure now returns its error instead of rebuilding and retrying once as in v0.3.7. Short caller timeouts and cancellation no longer invalidate healthy shared setup. The Hickory fork update also retires failed DoH connections and their background drivers. No implicit direct-DNS fallback or security downgrade is added. See [DNS transport recovery](https://shoes-rs.github.io/dns/configuration/#transport-recovery).
- Detect stalled XHTTP H2 carriers with receive-idle PING checks and release failed sessions promptly so later sessions can reconnect. Healthy idle streams and graceful response draining remain supported; application traffic is not replayed. See [XHTTP transport recovery](https://shoes-rs.github.io/protocols/xhttp/#client).

- Updated GotaTun to published 0.10.3, retaining MIPS32 atomic support and correcting WireGuard initiation timestamps to match wireguard-go. After a rapid upgrade with the same key, a persistent responder may reject initiations for the remainder of a 27-second replay-state window, plus retry scheduling.
- Updated TLS name parsing and bundled roots. Trailing-dot client DNS identities are normalized; hexadecimal numeric final labels are rejected. The root bundle removes DigiCert Trusted Root G4, QuoVadis Root CA 1 G3/3 G3, Buypass Class 2/3 Root CA, and Certigna Root CA; servers relying solely on those anchors need an unaffected certificate chain. Duplicate or malformed SCT extension wrappers now reject, including with fingerprint-only or disabled chain verification; no CT-log policy is enabled.
- Refreshed eligible Rust and documentation dependencies, Go build tooling, and release compilers to Rust 1.100.0 and OpenWrt GCC 14.3.0. The Rust 1.99.1 minimum, Bookworm runtime, mobile platform floors, other maintained forks, and interoperability peer baselines are unchanged.
- Refreshed the BLAKE3 fork to current upstream hexadecimal-formatting hardening while preserving arbitrary-byte VLESS Encryption derivation, hash/KDF/XOF output and wire compatibility. The package version remains 1.8.7; the new upstream change is unreleased.
- Reduced UDP burst loss for TUN and WireGuard inbound forwarding by waiting for space in bounded reply queues. A destination closes after 30 seconds without response-queue capacity. TUN ingress and inbound UDP session/destination upload queues now hold 128 packets and still drop when full; WireGuard stack queues remain at 64.
- Raised the TUN `resource_limits.tcp_buffer_size` default from 32 KiB to 128 KiB, giving each TCP flow 512 KiB of buffer capacity across four buffers. WireGuard retains its 32 KiB default and existing admission budget.
- Upgrade note: TUN configurations that set `tcp_memory_bytes` without `tcp_buffer_size` now have a lower memory-derived connection limit (for example, 32 MiB permits 64 flows instead of 256). Previously valid budgets below 524,288 bytes fail validation with the new default. Configurations without a memory budget can use up to four times more buffer memory per busy TUN TCP flow, including mobile packet tunnels. On memory-constrained hosts, set a memory budget or explicitly set `tcp_buffer_size: 32768` to preserve the previous buffer size and admission calculation.

This release is distributed through GitHub Releases and GHCR, not crates.io; `cargo install shoes` still installs the previously published crates.io version. Building from source requires Rust 1.99.1 or newer, with the additional Tier 3 requirements in the README for MIPS; release builds use Rust 1.100.0. Nine Linux/macOS tarballs include `LICENSE`, `THIRD_PARTY_NOTICES.md` and `licenses/`, which distributors must retain along with the corresponding source information. The MIPS CLI remains big-endian MIPS32r2, o32, soft-float, static musl with 4 KiB kernel pages; validation uses QEMU user mode, not physical routers or an OpenWrt kernel. MIPS TUN and independent-peer WireGuard operation remain unvalidated. Container images support `linux/amd64` and `linux/arm64`; native mobile interfaces remain source-built, with no AAR or XCFramework archives.

## v0.3.7

- Added managed Linux desktop capture with `auto_route`, optional TCP `auto_redirect`, independent DNS interception, and best-effort systemd-resolved integration. Capture supports single-stack or temporarily offline underlays and retains network ownership across reloads; proxy transports and DIRECT traffic still require native connectivity. This is host TCP/UDP capture, not gateway forwarding. Requires network-administration privileges and `nft`; network-topology changes require a restart. See [managed TUN requirements and limitations](https://shoes-rs.github.io/config/tun/#managed-linux-desktop-capture).
- Added routing `network` predicates for TCP/UDP and `protocol` predicates for STUN/DTLS. Classification runs only when a listener's rules use `protocol`, inspects the first inner UDP datagram, and pins the selected route for that flow/destination; fixed-target streams can then wait up to 300 ms. These spoofable hints do not provide complete WebRTC detection, shared NAT mappings, or call-wide exit affinity. See [UDP protocol routing](https://shoes-rs.github.io/routing/rules/).

- `shoes --version` and `shoes version` now report the build target and actual Rust compiler on separate lines; use `shoes -V` for one-line output. Non-official builds include a 12-digit commit hash, with `.dirty` for tracked changes or `+unknown` when no revision is available. Official release versions remain plain. Docker releases use separate `sha-<commit>-release` images instead of reusing development binaries.
- XHTTP H1 packet-up clients without application byte caps now collect one bounded successor POST while waiting for the previous acknowledgement instead of accumulating only an input pipe of data. HTTP/1 pipelining and pacing are unchanged. Explicit byte caps retain the previous ACK gating to avoid staging data into memory needed by a download before its ACK.
- Raised the XHTTP H2 client connection receive-window default to 64 MiB (servers retain 8 MiB), improving headroom for concurrent downloads without changing the 4 MiB stream default. Added opt-in `pool.h2_receive_admission` to limit downloads to the connection/stream window ratio: 16 per carrier with default windows, up to 48 across the default pool. Byte-budget clamps can reduce this to one per carrier. Admission remains disabled by default because lingering packet-up download tails retain slots and can exhaust them during ordinary connection churn. Without it, larger windows mitigate but do not eliminate paused-reader stalls; application-global memory exhaustion can still backpressure sessions.
- XHTTP H1 split-mode clients now establish their two carrier connections concurrently, retaining atomic connection admission and cancellation on setup failure.
- Updated ML-KEM to 0.3.4 for secret-key debug redaction, constant-time equality/reduction hardening, and improved zeroization. Updated AWS-LC-RS to 1.19.0 (bundling AWS-LC 5.12.0), plus the BLAKE2 and Linux netlink dependencies, while retaining protocol formats, maintained forks, and existing Rust/mobile platform requirements.
- Added `conditions` for general-purpose routing expressions, including nested `masks` address leaves. Existing top-level `masks`/`mask` syntax remains supported without warnings. Config serialization keeps plain address expressions under `masks` and emits other expressions under `conditions`; controller rule and connection diagnostics now explicitly wrap address leaves in `masks`. See [rule configuration](https://shoes-rs.github.io/routing/rules/#rule-config).
- Added opt-in `global_settings.ntp` for application-local time correction using unauthenticated NTP. It adjusts protocol timestamps and rustls certificate validation with an offset, never writes the OS clock, and retains samples across unchanged reloads; see [NTP settings and limitations](https://shoes-rs.github.io/config/global-settings/#ntp).
- Added `generate-tendns-txt` for offline encrypted A/AAAA/CNAME publications using a key supplied only through `TENDNS_KEY`. Publishing requires replacing old values and splitting values longer than 255 bytes into strings within one TXT record; see [CLI operations](https://shoes-rs.github.io/operations/cli/#tendns-txt-generation). Tendns resolution in Shoes is not yet active.
- Added `global_settings.default_dns` for listeners, TUN entries, and WireGuard inbounds. Omitted or null `dns` inherits it; explicit `dns` objects replace it completely. Inline fake-IP defaults share one mapping pool. Independent bootstrap and service lookups retain their own DNS configuration.
- Added resolver-scoped static `hosts` mappings in named DNS groups, inline DNS settings, and default DNS. They override upstream and Fake DNS results without changing TLS SNI, certificate identity, or XHTTP Host. Mapped A/AAAA queries with no address in that family return an empty answer rather than falling back upstream; remotely resolved proxy destinations remain remote. Static real addresses do not get Fake DNS hostname restoration. See [static hosts and precedence](https://shoes-rs.github.io/dns/configuration/#static-hosts).
- Added a native Hysteria2 client with shared HTTP/3 authentication, TCP streams, bounded UDP fragmentation and demultiplexing, and connection-owned reconnect lifetimes. Native QUIC clients must be outermost at chain hop 0; existing stream-based proxies can follow them. Brutal and 0-RTT are not supported.
- Added a TUIC v5 client with TCP, native and QUIC-stream UDP relay modes, session-exporter authentication, heartbeats, and bounded association teardown.
- Added optional Salamander obfuscation for Hysteria2 clients, including coalesced UDP receive handling and transport MTU accounting.
- Added connection-owned Hysteria2 port hopping with fixed or randomized intervals, protected sockets, and receive overlap across hops.
- TUIC authentication now buffers bounded pre-auth commands without consuming the stream credit needed for AUTH. Native client connections release closed generations promptly and allow a bounded drain when the last retired flow closes.

- Added `global_settings` for process-wide options, with resource limits and the optional `rule_cache_dir` in one flat block. `global_limits` remains a compatibility alias and logs a warning that it will be deprecated in the next version; rename it to `global_settings`. Only one block is allowed across all config files, including when using the alias.
- Breaking: removed ordered `type: fallback` client groups and `health_check`. These configurations are rejected; supported group types are `round-robin`, `selector`, and `url-test`. Address-level connection fallback and protocol authentication fallbacks are unchanged.
- Breaking: action-free file/source groups now use `rule_source_group`, referenced with `masks: {rule_source_group: name}`. Migrate existing file-backed `rule_group` declarations and `masks: {rule_group: name}` references. `rule_group` now contains policy objects with actions (omitted actions still mean `allow`).
- Added remote rule sources with explicit download routing and process-owned refresh. All runtime sources use retained in-memory rules; an optional `rule_cache_dir` adds best-effort persistence with atomic file replacement and generated filenames when `path` is omitted. Startup creates missing cache directories and their parents; existing directories may be owned by another user and accessed through group permissions or ACLs, but must not be world-writable. Reloads reuse compiled sources. Startup fetches missing or invalid cached content through supported configured bootstrap routes without fallback. Cache-save failures warn without rejecting valid rules; unsuccessful saves may require another download after restart. `check` and `--dry-run` remain offline. Sources can be composed under `masks` or written flat alongside a policy's `action`. See [remote rule sources](https://shoes-rs.github.io/routing/remote-sources/).
- Added opt-in WebSocket early-data sending through path suffixes or headers, including sing-box and Xray interoperability. Default servers automatically accept up to 2048 decoded bytes from `Sec-WebSocket-Protocol`; static subprotocol selectors suppress automatic reception. Other nonempty subprotocol tokens now become decoded bytes or strict errors, not ordinary negotiation. Early-data acceptance is not negotiated: configure matching carriers, since mismatched custom headers or paths can silently lose the prefix despite a successful upgrade. Use sing-box 1.14.3 or newer for client-side early data to avoid losing initial response bytes. WebSocket handshakes now enforce a 32 KiB header-block limit, require `Upgrade`/`Connection` upgrade response tokens, and reject malformed response status codes and duplicate accept/subprotocol response headers, including on plain upgrades. See [WebSocket compatibility and configuration](https://shoes-rs.github.io/protocols/websocket/).
- Added default-on AnyTLS client session reuse for TCP and UDP-over-TCP, with `idle_session_check_interval_secs`, `idle_session_timeout_secs`, `min_idle_session`, and `disable_reuse` controls. Warm requests skip carrier and wrapper handshakes. After a clean peer FIN, late upload bytes are discarded so buffered responses can drain without affecting the next lease. See [AnyTLS client configuration](https://shoes-rs.github.io/protocols/anytls/).
- Added the outermost `sudoku_mask` TCP client/server wrapper with Xray FinalMask interoperability, stacked outer masks, TLS/REALITY, WebSocket, native VLESS encryption/Vision, and XHTTP carriers. Masks inside other protocols are rejected. UDP forwarded inside TCP remains supported; native UDP/QUIC masking is not supported. Sudoku is obfuscation, not transport security; see [configuration and costs](https://shoes-rs.github.io/protocols/sudoku/).
- Any effective manual selector change now clears all URL-test samples and incumbents and schedules fresh checks, including for unrelated idle lazy groups; active rounds finish first and obsolete in-flight results remain fenced.
- Changed automatic health checks to start each member's timeout after probe admission, so rounds can exceed their interval under load. Manual API delay requests retain their request-wide deadlines.
- Client groups now accept `client_chain` and `client_chains` as aliases with the same syntax as routes: `[a, b]` is sequential; `[{chain: [a]}, {chain: [b]}]` declares alternatives. Groups preserve whole-path choices of different lengths across routing, DNS and handshake/carrier chains. Legacy `client_proxy` / `client_proxies` retain alternative-member behavior with deprecation warnings. Round-robin weights immediate alternatives instead of flattened leaves.
- Fixed NaiveProxy session reuse across different selected prefixes. Each handler caches up to 16 per-prefix sessions, pruning closed sessions before least-recently-used eviction without interrupting existing tunnels.
- Breaking: DNS `client_chain: [a, b]` now means sequential hops, matching routes, rather than alternatives. DNS also accepts the `client_chains` alias. Use explicit chain wrappers or a named group for alternatives; no legacy DNS interpretation is retained.

- Fixed lost TLS writer wakeups and Vision framing with small TLS buffers and deferred KeyUpdate replies. Fixed certificate verification for TLS/QUIC hops without SNI, including IP-address hops, to use the configured hop identity instead of a placeholder name. Kept verification identity separate from wire SNI for protocols nested inside XHTTP.
- Hardened protocol frame lengths, padding, WebSocket upgrade validation, and terminal proxy failure responses. Corrected Vision/XUDP handling and per-destination UDP routing, and preserved bounded TUIC traffic pending authentication.
- Bounded HTTP/3 buffered frames and incremental unknown-frame skipping through the maintained h3 fork, including DNS-over-HTTP/3. The fork defaults decoded headers to 64 KiB; XHTTP continues to set its own configured header limit.
- Fixed TCP/DoT DNS queries stalling behind bursts of unsolicited or stale responses through a Hickory receive-wakeup backport. Buffered replies keep progressing without extra retries or longer deadlines.
- Fixed DNS resolver refresh after transport failures, stale macOS config reload notifications, and duplicated group ancestry in Clash connection chains.
- Refreshed the smoltcp TCP recovery fork used by TUN and WireGuard, retaining retransmission ACK sequencing and incorporating upstream timer and FIN recovery fixes.
- Published the configuration documentation site with English and Simplified Chinese references and tracked examples.

- Raised the default `global_settings.quic_socket_buffer` request to 8 MiB and extended the setting from QUIC listeners to outbound QUIC proxies and DNS-over-HTTP/3. Buffer tuning remains best-effort; unsatisfied or unverifiable requests now warn at most once per receive/send direction per process, including SOCKS5 UDP's existing 2 MiB request.
- Added Linux ARMv7 hard-float GNU and static musl release builds, with QEMU smoke checks for the packaged binaries.
- Added a static `mips-unknown-linux-musl` CLI release build for big-endian MIPS32r2, o32, soft-float CPUs with 4 KiB kernel pages. Shoes and the pinned upstream GotaTun revision use portable 64-bit atomics where native support is unavailable. This Tier 3 build uses Rust 1.99.1 `rust-src`/`build-std` and the pinned OpenWrt GCC 13.3.0/musl 1.2.5 toolchain. Validation uses QEMU user mode, not physical routers or an OpenWrt kernel; MIPS TUN and independent-peer WireGuard operation have not been validated. Little-endian MIPS, MIPS64, pre-R2/R6 CPUs, MIPS shared libraries and MIPS container images are not included. The executable is approximately 32 MiB; check available storage.
- Hardened binary releases with pinned build tooling and cross images, native macOS smoke checks, tag/version validation, SHA-256 checksums, and GitHub build-provenance attestations. macOS binaries are not yet Developer ID signed or notarized.
- Reduced release binary dependencies without removing supported protocols. Linux firewall schema validation is test-only, Quinn's unused platform verifier is disabled, and release tracing is capped at info level.

This release is distributed through GitHub Releases and GHCR, not crates.io. Building from source requires Rust 1.99.1 or newer, with the additional Tier 3 build requirements above for MIPS; `cargo install shoes` still installs the previously published crates.io version. Nine Linux/macOS tarballs include `LICENSE`, `THIRD_PARTY_NOTICES.md` and `licenses/`, which distributors must retain along with the corresponding source information. Container images support `linux/amd64` and `linux/arm64`; native mobile interfaces remain source-built, with no AAR or XCFramework archives.

## v0.3.6

- Fixed REALITY connection failures with camouflage targets that use a minimal 28-byte EncryptedExtensions record, including VLESS with Vision. The rustls fork now omits the SNI acknowledgement only for REALITY; ordinary TLS and strict target-record capacity checks are unchanged.
- Building from source now requires Rust 1.99.1 or newer.
- Updated dependencies with security fixes, including ctutils 0.4.6 for constant-time mask/comparison code generation (RUSTSEC-2026-0385). Bundled Web PKI roots 1.0.11 additionally remove `emSign Root CA - C1` and `emSign ECC Root CA - C3`; affected servers need an unaffected certificate chain. ICU 2.4 updates Unicode-domain normalization data to Unicode 18/CLDR 49.
- Updated notify to 8.2.1 and propagated macOS watcher stream-restart failures rather than installing a watcher with no active stream. These failures abort initial config-watcher construction and startup; later failed replacements retain the previous watcher, including when discovering dependencies during startup. `--no-reload` disables automatic config watching but not live certificate rotation; certificate sources retain their reconciliation/retry behavior.

This release is distributed through GitHub Releases and GHCR, not crates.io; `cargo install shoes` still installs the previously published crates.io version. Six Linux/macOS tarballs include `THIRD_PARTY_NOTICES.md` and `licenses/`, which distributors must retain along with the corresponding source information. Container images support `linux/amd64` and `linux/arm64`; native mobile interfaces remain source-built, with no AAR or XCFramework archives.

## v0.3.5

- Breaking: named PEM entries, `tcp_settings`, and DNS server option objects (inline or in DNS groups, including non-system upstreams) now reject unknown fields instead of silently ignoring them. Named PEMs accept only `pem` and exactly one of `path` or `data`; `tcp_settings` accepts only `no_delay`. Remove unsupported or misspelled keys before upgrading, or configuration loading will fail.
- Breaking: client groups now use `type` instead of `strategy`, with no legacy alias. Replace `strategy: selector` with `type: selector` and `strategy: round-robin` with `type: round-robin`; configurations containing `strategy` are rejected.
- Added `type: url-test` client groups with automatic URL-scoped health/delay selection, tolerance, lazy checks, and supervised probes without a controller listener. See [upstream group configuration](https://github.com/cfal/shoes/blob/v0.3.5/CONFIG.md#clash-controller) and the [URL-test example](examples/url_test.yaml).
- Added `type: fallback` groups that choose the first healthy eligible complete path in configuration order, respect manual selectors, and fail closed once no healthy or never-sampled path remains. Checks require the expected HTTP status (default 204) and use bounded, generation-owned scheduling; existing connections are not switched and application payloads are never replayed. Unlike fallback, URL-test selection is best-effort when no fresh healthy result exists and tests immediate members rather than every surrounding chain. Both automatic group types are CLI-only; TCP probes do not establish UDP reachability. Ordered fallback groups were removed after v0.3.6.
- Failed reload activation now restores the previous services instead of terminating, unless rollback also fails. Unchanged fixed-address TCP listeners retain their sockets, with new-generation TCP and Unix connections admitted only after activation completes. Existing TCP flows still obey the reload grace period after rollback; TUN, WireGuard, and QUIC remain stop/start. See [hot reloading](https://github.com/cfal/shoes/blob/v0.3.5/CONFIG.md#hot-reloading).
- Breaking: file-backed inbound TLS/QUIC identities, including legacy `cert`/`key` paths and file-backed named PEMs, now rotate live and require currently valid, leaf-to-issuer certificate chains. Certificate and private-key files larger than 1 MiB are rejected. Expired or misordered bundles can fail startup after upgrade, and expired sources stop serving new handshakes even to clients using fingerprint pinning or disabled verification. Renew certificates, reduce oversized bundles, remove expired cross-signs and certificates outside that chain, and synchronize the system clock before starting Shoes. Child-to-issuer signatures must use TLS-provider-supported algorithms (no SHA-1; RSA issuer keys of at least 2048 bits); reissue certificates with unsupported signatures. Inline-only pairs retain their previous behavior. See [certificate sources](https://github.com/cfal/shoes/blob/v0.3.5/CONFIG.md#certificate-sources).
- Added shared file and ACME certificate sources for TLS/QUIC, including HTTP-01 and TLS-ALPN-01 issuance, renewal, durable account/order state, and live rotation without interrupting existing connections. ACME requires explicit domains, accepted CA terms, persistent storage, and externally reachable challenge ports; DNS-01, wildcard issuance, and external account binding are not supported. On first issuance, listeners can be ready before a certificate exists, so normal handshakes fail until issuance succeeds. CLI and FFI share the certificate manager.
- Full configuration reloads now watch additional referenced PEM dependencies and wait for five seconds of filesystem quiet (previously a fixed three-second delay; continued writes postpone the reload); SIGHUP bypasses the debounce. `--no-reload` disables automatic full reloads, not live inbound certificate rotation or ACME renewal. Embedded instances require a restart for reload-only PEM changes.
- Added Shadowsocks 2022 AES client identity key chains (`server-key:user-key` and longer relay chains). Existing single-key and legacy passwords are unchanged. This does not add server-side multi-user support, ChaCha20 identity chains, or native SS2022 UDP; `udp_enabled` still requires a UDP-over-TCP-capable upstream.
- Shared native DNS cache results across destination ports and coalesced concurrent misses with bounded, cancellation-safe ownership. Added system-only `native_cache_secs` to configure application memoization: omitted listener DNS retains the 60-second default, while explicit `servers: system` remains uncached. This is a result-age window, not DNS record TTL compliance; errors and expired results are not cached or served stale. See [native DNS freshness](https://github.com/cfal/shoes/blob/v0.3.5/CONFIG.md#native-dns-freshness).
- Fixed DNS connection-close recovery and healthy-upstream failover through a pinned Hickory fork, including typed HTTP/3 errors, without widening retry limits.
- Moved file logging to bounded background workers so slow storage does not stall relay threads. Overload drops newest records, oversized records are truncated, and shutdown flushing is bounded; applications requiring lossless audit logging should not treat this sink as durable storage.
- Added default-off `connection_notes` to Clash controllers for bounded setup, routing, and DNS notes on active connections. Notes have no retained history and can expose destination and outbound proxy hostnames/IPs; they contain no payloads or credentials. Enabling notes on any controller exposes them through all controllers and requires a restart.
- Improved configuration errors with input-file, `config[N]`, and rule context while preserving native YAML diagnostics. Released setup-only routing state before TCP relay and expanded retention, reload, parser-property, Linux coverage, and advisory performance checks.

This release is distributed through GitHub Releases and GHCR, not crates.io. Building from source requires Rust 1.95 or newer; `cargo install shoes` still installs the previously published crates.io version. Six Linux/macOS tarballs include `THIRD_PARTY_NOTICES.md` and `licenses/`, which distributors must retain along with the corresponding source information. Container images support `linux/amd64` and `linux/arm64`; native mobile interfaces remain source-built, with no AAR or XCFramework archives.

## v0.3.4

- Added an opt-in Clash API controller over authenticated TCP or Unix sockets, with manual proxy selectors, optional persistent choices, connection inspection/cancellation, traffic/log streams, and delay probes. Existing groups remain round-robin; selection changes affect new flows only. Every controller requires a nonempty secret. TCP listeners serve plain HTTP; bind to loopback or terminate TLS in front. Controller settings require a restart. Browser origins require an explicit allowlist; `cors_origins: ["*"]` permits any origin without disabling authentication. No dashboard hosting or full Mihomo API parity is included; controller/cache entries are not supported through FFI.
- Added multiarchitecture Docker images at `ghcr.io/cfal/shoes` for `linux/amd64` and `linux/arm64`. Use `v0.3.4` for this release, `latest` for the latest stable release, or `master` for current development builds.
- Fixed payload loss after fragmented VLESS response headers, WebSocket framing after nonempty Ping frames, and preread-byte loss in ShadowTLS authentication fallback.
- Fixed WebSocket handling of 125-byte control frames, false EOF with partly filled read buffers, and flushing buffered frames on shutdown. The shared TLS ClientHello parser now reassembles handshakes across records, and message-stream shutdown after EOF is bounded.
- Replaced REALITY's custom TLS state machine and record crypto with a pinned `cfal/rustls` fork. Authentication, ML-DSA policy, transparent forwarding and Vision remain in Shoes. Outbound ClientHello now uses rustls's native fingerprint, not Chrome/uTLS emulation; clients still fail closed on non-REALITY certificates.
- REALITY servers preserve admitted target ServerHello bytes except the key share and follow the target's cipher within the configured allowlist. Every synthetic handshake record must fit its target length. Unsupported layouts, cipher conflicts and insufficient capacity forward transparently before synthetic output; targets that previously worked only because Shoes enlarged records may now fail outbound REALITY authentication. Combined flights with observed trailing records or partial data are not synthesized; separate flights require capacity for rustls's server-name acknowledgement.
- REALITY now reports TCP EOF without TLS `close_notify` as `UnexpectedEof`, matching ordinary rustls TLS connections rather than treating truncation as a clean close.
- Fixed Naive HTTP/2 writes stalling on already available flow-control credit after a pending write is cancelled and retried with a smaller buffer.
- Fixed TUN startup resets for queued TCP connections, rejected SYN admission, and stale passive listeners after handshake resets. TUN and WireGuard now defer inbound routing and hostname sniffing until TCP establishment; half-open TUN connections expire after 30 seconds instead of retaining the established-connection timeout.
- Propagated TUN worker startup and runtime failures, including hard write errors, to the service owner. The daemon now stops with an error rather than silently continuing without TUN. Temporary Linux link-down and Apple utun queue backpressure drop packets without stopping the service. Invalid supplied descriptors are rejected before taking ownership.
- Kept reply-only TUN UDP sessions alive while destination traffic continues.
- Bound each iOS service's socket-protection callback to its own protector so stopping an older service cannot clear a replacement callback.
- Released Fake DNS snapshot locks explicitly on owner teardown so concurrently starting subprocesses cannot delay reopening the state file.
- Updated Rust dependencies, including GotaTun 0.10.2, Tokio 1.54.1, LRU 0.19.0, and ML-KEM 0.3.3, which removes secret-dependent table lookups. Tokio 1.54.1 fixes an `Interval` timer race on multithreaded runtimes that could cause crashes or use-after-free ([GHSA-5wjr-9356-4wc8](https://github.com/advisories/GHSA-5wjr-9356-4wc8)).
- Refreshed the BLAKE3 fork with upstream buffer-alignment and AVX-512 soundness fixes while retaining the binary-context key derivation API.
- Removed the standalone Android Kotlin/Gradle wrapper, AAR and iOS XCFramework packaging, and mobile SDK release artifacts from this repository. Mobile embedding remains supported through the Rust JNI/C interfaces; Android and iOS cross-compilation checks remain in CI. Existing SDK users must build the native libraries and supply their own `com.shoesproxy.ShoesNative` declarations on Android or link `libshoes.a` using `include/shoes.h` on iOS; see the README's Mobile Embedding section.
- Updated Web PKI dependencies for the [eMudhra intermediate CA compromise](https://emudhra.we-have-a-problem.com/) (CVE-2026-111943): removed `emSign ECC Root CA - G3` from bundled roots and blocked the eight compromised intermediate keys, including cross-signed chains, during certificate verification. Affected deployments need certificates with an unaffected CA chain. Existing binaries must be rebuilt or upgraded to receive this protection.
- Added opt-in native VLESS Encryption with X25519 and ML-KEM key chains, session resumption, native Vision, and the `generate-vless-encryption` command. A VLESS-level `vision: true` without native encryption, previously ignored, now fails validation; move it to the TLS/REALITY layer for legacy Vision. Older versions silently ignore native encryption settings, so roll back configuration together with the binary. Native encryption interoperates with supported Xray and Mihomo peers, not sing-box; see the README for configuration and transport limitations.
- Added standard HTTP/2 CONNECT support to HTTP and mixed listeners and opt-in HTTP proxy clients (`http_version: h2`), including concurrent tunnels on eligible shared connections. HTTP/1 remains the client default; explicit H2 over TLS requires matching `h2` ALPN.
- Fixed Vision DIRECT decisions under backpressure and tightened TLS ServerHello parsing.
- Fixed bracketed IPv6 literals in destinations and DNS upstream URLs being treated as hostnames.
- Fixed TCP loss recovery in TUN and WireGuard through a pinned smoltcp fork.
- Fixed XHTTP shutdown handling for complete HTTP/2 responses. Added server `matching_headers` for exact required-header matching, with single values or lists of allowed values for rotation. Requests must send exactly one value per required header. Header/path mismatches return plain 404s on all HTTP versions without affecting H2/H3 sibling streams, subject to request-admission limits. All XHTTP error responses now omit XHTTP padding, caching, and CORS headers; successful responses are unchanged. The development-only `close_on_http1_error` option is not supported and configurations containing it fail to load.
- XHTTP client `headers` now reject names that differ only in case, which previously sent every value and failed exact server matching, and values with leading or trailing whitespace, which receivers strip or reject.
- XHTTP aggregate/session admission and byte caps are now opt-in, and the per-connection request limit defaults to 250 instead of 128. Uncapped workloads can use more memory under overload. Setting only an aggregate byte or request cap derives the previous per-session safeguard (at most 4 MiB or 128 requests); explicit session caps override it. To restore all v0.3.3 XHTTP limits, set `max_sessions: 1024`, `max_pending_sessions: 256`, `max_requests: 4096`, `max_requests_per_session: 128`, `max_requests_per_connection: 128`, `max_buffered_bytes: 67108864`, and `max_session_buffered_bytes: 4194304` under `limits`. Packet sizes, reorder windows, transport windows and timeouts are unchanged.
- Added ordered destination predicates and shared domain/IP indexes, with local SRS, sing-box JSON, Mihomo YAML/text/MRS and Xray GeoSite/GeoIP DAT rule sets. Sources compile before listener replacement and participate in config-file watching; invalid candidates retain the running configuration. IP rules resolve only when needed and pin the judged address; DNS failures stop routing.
- Rule migration: legacy `*.example.com` and `.example.com` masks now reject at startup; use typed `domain_pattern` or `subdomains`. Supplied hostnames must be valid ASCII A-label names, even with catch-all-only rules. Non-`/0` IPv6 masks no longer implicitly match IPv4 addresses through mapped representation; mapped-only legacy prefixes migrate with a warning. Legacy `/0` remains universal; typed CIDRs are family-specific.
- Added opt-in `dns.fake_ip` with shared DNS-group mappings, TCP/UDP port-53 interception, hostname restoration, and optional persistent state. Other DNS records use the configured real upstreams; Android/iOS require explicit `dns.servers` rather than VPN system discovery.
- Added opt-in `sniff: true` for route-only TLS SNI and cleartext HTTP/1 Host matching on logical TCP streams. The sniffed hostname takes precedence over Fake-DNS-restored names for hostname rules without replacing the connection target; explicitly supplied hostnames are not sniffed. Routing is fixed after initial inspection, including across later HTTP requests. HTTP/2 headers and QUIC datagram sniffing are not included.
- Preserved original UDP reply identities across Fake DNS restoration and fixed early-data delivery in AnyTLS, H2MUX, and Naive TCP adapters.
- Added userspace WireGuard client and server protocols using GotaTun 0.10.2. They support inbound TCP/UDP forwarding, outbound proxy chains, IPv4/IPv6, multiple server peers, PSKs, keepalives, and authenticated roaming on Unix. Identical client configurations share devices automatically; conflicting settings for the same endpoint and key pair reject.
- WireGuard clients are supported only at the first chain hop. TCP DNS transports can use them; unsupported UDP/H3 DNS routes and tunnel-dependent bootstrap configurations are rejected instead of bypassing the tunnel.
- Added protocol `peer_client_chain` for proxies before WireGuard, including nested WireGuard clients and optional inner proxy suffixes. Detours use fixed peer destinations, require a UDP-capable final carrier hop, and never fall back to direct UDP. Proxied servers omit their listen address and initiate peer associations using keepalive. Detours do not accept unsolicited public peers or support arbitrary peer roaming.
- WireGuard reloads disconnect existing flows and explicitly release endpoint sockets before rebinding. Initial limitations include no IP fragmentation/reassembly, ICMP forwarding, or OS route management.
- Shared TUN and WireGuard TCP streams complete write-half shutdown after queuing FIN, without waiting for the remote read half to close. Dropping a drained stream allows the FIN exchange to finish, bounded by a 60-second orphan deadline.
- SOCKS5 outbounds now wait for each server reply during negotiation instead of sending the CONNECT request ahead, fixing timeouts with servers that drop early data, such as Cloudflare WARP's local proxy. Setup through a SOCKS5 upstream takes one more round trip, or two with username/password. Servers that select an authentication method the client did not offer are rejected.
- SOCKS5, mixed, and WebSocket inbounds flush each handshake reply, and ShadowTLS sends records without waiting for a flush, so clients that wait for each reply, such as sing-box and now Shoes, no longer stall when these inbounds run inside ShadowTLS. Upgrade Shoes servers running SOCKS or mixed inbounds inside ShadowTLS before or together with clients; updated clients stall against older servers.

This release is distributed through GitHub Releases and GHCR, not crates.io. Crates.io publishing remains disabled while fork patches are required; `cargo install shoes` still installs the previously published release. Building from source requires Rust 1.95 or newer. The six Linux/macOS release tarballs contain `THIRD_PARTY_NOTICES.md` and `licenses/` beside the binary; distributors must retain these notices and corresponding source information. Android AAR and iOS XCFramework archives are no longer provided.

## v0.3.3

- Added XHTTP/SplitHTTP client and server transports with packet-up, stream-up, and stream-one modes over HTTP/1.1, HTTP/2, and HTTP/3. See the README for supported configurations and interoperability limitations.
- Added ordered `key_exchange_groups` allowlists for TLS and QUIC (`quic_settings`), including native hybrid key exchange. Omitting the field preserves current defaults.
- REALITY clients now offer `X25519MLKEM768` first, with X25519 fallback. Servers accept both groups and follow the camouflage target's choice. Upgrade Xray servers to v25.5.16 or newer: v25.4.30 and earlier reject hybrid-selected target handshakes, so hybrid-first clients fail when the target selects that group.
- Added optional pinned ML-DSA-65 REALITY authentication through `mldsa65_seed` (server), `mldsa65_verify` (client), and `generate-reality-mldsa65-keypair`. Configured clients reject missing or invalid signatures; signing requires enough room in the camouflage target's certificate flight.
- Hardened malformed protocol framing, credential comparisons, replay rejection, and secret-safe diagnostics.
- Preserved handshake early data and response ordering in TCP, TUN, Hysteria2, and TUIC forwarding; bounded initial writes and flushes.
- Added `check` and `version` aliases, nonzero validation failures, last-good configuration preparation, and explicit signal handling. SIGHUP reloads even with `--no-reload`; orderly signal shutdown exits with status 0.
- Corrected Snell salts to 16 bytes for all ciphers. ChaCha20 and AES-256 connections to older Shoes versions using 32-byte salts are not wire-compatible; upgrade both ends together.
- Hysteria2 now reports actual connection outcomes, emits bracketed IPv6 addresses, and advertises `Hysteria-CC-RX: auto`. Compatible clients select automatic congestion control (BBR in sing-box), even when a client bandwidth is configured.
- Unsupported VMess cipher names, including `auto`, are rejected during validation instead of panicking at startup. Use `any` for automatic cipher selection.
- Stricter server validation rejects empty authentication passwords, invalid SOCKS/mixed credential lengths, wrong-length Shadowsocks 2022 keys, Vision with non-VLESS inner protocols, and misplaced Hysteria2/TUIC/NaiveProxy layers (including NaiveProxy inside ShadowTLS). Some configurations accepted by v0.3.2 now fail `check` or startup.
- Improved QUIC socket portability, SOCKS UDP compatibility with NAT clients, and synchronous mobile lifecycle safety.
- Fixed h2mux data loss under backpressure.
- Fixed premature HTTP/3 body EOF on empty DATA frames through a pinned h3 fork, preserving XHTTP idle streams and covering direct and transitive h3 dependencies.
- Reduced Linux TCP relay overhead with splice, including drained Vision DIRECT connections, and added TCPv4 segmentation offload for created Linux TUN devices. Offload is automatic when available; set `segmentation_offload: false` to disable it.
- Reduced TCP and UDP relay copies, allocations, and polling overhead.

This release is available on GitHub only. Crates.io publishing remains disabled while the h3 fork patches are required; `cargo install shoes` still installs the previously published release.

## v0.3.2

### Fixes

- Fixed TLS record ownership across Vision handshakes and mode transitions, preserving fragmented records and buffered data. This resolves the Vision TLS handoff limitation documented in v0.3.1.
- Improved TLS closure, output backpressure, and transport keepalive handling, and preserved REALITY preread bytes during fallback forwarding.
- Fixed a TUN TCP handler setup race that could reset a valid connection.

### Performance

- Replaced the TUN stack's 10 ms polling fallback with coalesced wakeups for TCP and UDP work, reducing latency and idle wakeups.
- Reduced TUN packet-processing overhead with bounded ingress batches and TCP egress sweeps.
- Reduced UDP packet copies and allocations by carrying owned buffers through forwarding queues and reusing transmit storage, while preserving configured queue limits and packet-atomic writes.

## v0.3.1

### Fixes

- Restored unlimited connection, stream, UDP destination, and QUIC memory admission by default. Limits are now opt-in, while transport buffers and connection cleanup remain bounded.
- Made TUN connection, memory, session, destination, and queued-byte admission limits opt-in through the existing `resource_limits` configuration.
- Preserved outstanding resource reservations when limits change during configuration reloads.
- Preserved QUIC protocol control streams when small application stream limits are configured.

### Configuration Migration

Resource-related `SHOES_*` environment variables are no longer used. Configure process-wide limits with a single top-level `global_limits` YAML entry across all loaded configuration files:

```yaml
- global_limits:
    max_connections: 1024
    max_streams: 2048
    reload_grace_secs: 300
```

Omitted or `null` admission caps are unlimited; transport buffer sizes remain finite. `SHOES_RELOAD_GRACE_SECS` is replaced by `global_limits.reload_grace_secs`. Existing TUN `resource_limits` values remain supported; omitted admission caps are now unlimited.

Resource budgets limit admitted work and modeled buffers, not total process memory. DNS-over-HTTP/3 reservations remain approximate.

Known limitation: Vision TLS handoff can still fail when a TCP read ends partway through a TLS record.

## v0.3.0

### New Features

- Added configurable connection, stream, UDP destination, and QUIC buffer budgets through `SHOES_*` environment variables.
- Added support for multiple bind addresses in server configurations.
- Added file logging with `--log-file` and version reporting with `--version`.
- Added Android AAR and iOS XCFramework release artifacts for mobile embedding.

### Improvements

- Bounded protocol queues and setup/shutdown deadlines, with more reliable task, socket, and session cleanup during disconnects and configuration reloads.
- Improved H2MUX and NaiveProxy draining, AnyTLS session ownership, QUIC listener startup cleanup, and TUN connection teardown.
- Improved UDP/XUDP session isolation, destination admission, cancellation, and routing overrides.
- Bounded DNS caches and pending lookups, preserved upstream connection pooling, and improved resolver refresh and destination-address failover.
- Improved REALITY compatibility and buffering, and fixed Vision handling of already-decrypted data after the END command.
- Hardened protocol parsing and authentication, and fixed mobile stop/restart socket-protection cleanup.

Resource budgets limit admitted work and modeled buffers, not total process memory. DNS-over-HTTP/3 reservations remain approximate.

## v0.2.7

### Improvements

#### H2MUX Stability
- Added connection-level activity tracking that counts HTTP/2 control frames (PING, SETTINGS) as activity, ensuring keepalives properly reset idle detection
- Removed application-level idle timeout in favor of PING-based dead connection detection, matching sing-mux behavior for better compatibility
- Added drain timeout for graceful session shutdown
- Updated window sizes to match Go http2 defaults (256KB per stream, 1MB per connection)

#### AnyTLS Memory Leak Fixes
- Stream handler tasks are now tracked and aborted when session closes, preventing memory leaks from orphaned tasks
- Added 5-minute stream handler timeout to prevent hung streams (slow DNS, stuck connections) from leaking memory
- Reduced allocations in padding frame generation

#### TUN Connection Tracking
- Refactored TCP connection state machine with explicit states (Normal, Close, Closing, Closed) for proper lifecycle management
- Improved connection teardown handling following shadowsocks-rust patterns

## v0.2.6

### New Features

#### H2MUX (sing-box Compatible HTTP/2 Multiplexing)

H2MUX multiplexes multiple proxy streams over a single HTTP/2 connection, reducing connection overhead and improving performance for many concurrent streams. This is compatible with sing-box's h2mux implementation.

**Client configuration (VMess, VLESS, Trojan):**
```yaml
client_chain:
  address: "example.com:443"
  protocol:
    type: tls
    protocol:
      type: vmess
      cipher: aes-128-gcm
      user_id: "uuid"
      h2mux:
        max_connections: 4    # Maximum connections to maintain
        min_streams: 4        # Min streams before opening new connection
        max_streams: 0        # Max streams per connection (0 = unlimited)
        padding: true         # Enable padding for traffic obfuscation
```

**Server support:** H2MUX is auto-detected on the server side for VMess, VLESS, Trojan, Shadowsocks, and Snell protocols. No server configuration changes are needed.

#### H2MUX Client Compatibility

The Go H2MUX library contained a bug that prevents data upload from finishing successfully, see [https://github.com/SagerNet/sing-mux/pull/8](https://github.com/SagerNet/sing-mux/pull/8)

sing-box now contains this fix, but other clients (eg mihomo) that depend on sing-mux without this change can have issues.

#### DNS Resolution Timeout

DNS servers now support a configurable timeout to prevent hanging on unresponsive DNS servers.

```yaml
- dns_group: my-dns
  servers:
    - url: "tls://dns.example.com"
      timeout_secs: 10      # Default: 5. Set to 0 to disable.
```

### Improvements

- **DNS connection timeout**: DNS-over-TLS/HTTPS connections now respect a 5-second connection timeout, preventing hangs when DNS servers are unreachable
- **Reality server**: Improved shutdown handling with proper flush after every forward operation

## v0.2.5

### New Features

#### AnyTLS Protocol

**Server:**
```yaml
protocol:
  type: tls
  tls_targets:
    "example.com":
      cert: cert.pem
      key: key.pem
      protocol:
        type: anytls
        users:
          - name: user1
            password: secret123
        udp_enabled: true
        padding_scheme: ["stop=8", "0=30-30"]  # Optional custom padding
        fallback: "127.0.0.1:80"               # Optional fallback
```

**Client:**
```yaml
client_chain:
  address: "example.com:443"
  protocol:
    type: tls
    protocol:
      type: anytls
      password: secret123
```

#### NaiveProxy Protocol

**Server:**
```yaml
protocol:
  type: tls
  tls_targets:
    "example.com":
      cert: cert.pem
      key: key.pem
      alpn_protocols: ["h2"]
      protocol:
        type: naiveproxy
        users:
          - username: user1
            password: secret123
        padding: true
        fallback: "/var/www/html"  # Optional static file fallback
```

**Client:**
```yaml
client_chain:
  address: "example.com:443"
  protocol:
    type: tls
    alpn_protocols: ["h2"]
    protocol:
      type: naiveproxy
      username: user1
      password: secret123
```

#### Mixed Port (HTTP + SOCKS5)
Auto-detects HTTP or SOCKS5 protocol.

```yaml
- address: "0.0.0.0:7890"
  protocol:
    type: mixed
    username: user
    password: pass
    udp_enabled: true  # Enable SOCKS5 UDP ASSOCIATE
```

#### TUN/VPN Support
Layer 3 VPN mode using TUN devices for transparent proxying. Supports Linux, Android, and iOS.

```yaml
- device_name: "tun0"
  address: "10.0.0.1"
  netmask: "255.255.255.0"
  mtu: 1500
  tcp_enabled: true
  udp_enabled: true
  icmp_enabled: true
  rules:
    - masks: "0.0.0.0/0"
      action: allow
      client_chain:
        address: "proxy.example.com:443"
        protocol:
          type: vless
          user_id: "uuid"
```

**Platform support:**
- Linux: Creates TUN device with specified name/address (requires root)
- Android: Use `device_fd` from `VpnService.Builder.establish()`
- iOS: Use `device_fd` from `NEPacketTunnelProvider.packetFlow`

#### SOCKS5 UDP ASSOCIATE
Full UDP support for SOCKS5 servers including UDP ASSOCIATE command. Enable with `udp_enabled: true` (default).

```yaml
protocol:
  type: socks
  udp_enabled: true  # Default: true
```

#### VLESS Fallback
Route failed authentication attempts to a fallback destination instead of rejecting them.

```yaml
protocol:
  type: vless
  user_id: "uuid"
  fallback: "127.0.0.1:80"  # Serve web content for invalid clients
```

#### Reality `dest_client_chain`
Route Reality fallback (dest) connections through a proxy chain.

```yaml
reality_targets:
  "www.example.com":
    private_key: "..."
    dest: "www.example.com:443"
    dest_client_chain:
      address: "proxy.example.com:1080"
      protocol:
        type: socks
    protocol:
      type: vless
      user_id: "uuid"
```

### Improvements

- **UDP routing**: Comprehensive rewrite of UDP session routing with better multiplexing support
- **Reality**: Improved active probing resistance with TLS 1.3 verification
- **Performance**: Optimized buffer handling and reduced allocations
- **QUIC**: Better buffer sizing based on quic-go recommendations

### Mobile Support

- **iOS FFI**: Added iOS bindings via `NEPacketTunnelProvider` integration
- **Android FFI**: Added Android bindings via `VpnService` integration
- Library now builds as `rlib`, `cdylib`, and `staticlib` for mobile embedding

---

## v0.2.1

## New Features

### Client Chaining (`client_chains`)
Multi-hop proxy chains with load balancing support. Traffic can now be routed through multiple proxies in sequence.

- **Multi-hop chains**: Route traffic through multiple proxies sequentially (e.g., `proxy1 -> proxy2 -> target`)
- **Round-robin chains**: Specify multiple chains and rotate between them for load distribution
- **Pool-based load balancing**: At each hop, use a pool of proxies for load balancing
- New config fields: `client_chain` (singular) and `client_chains` (multiple)
- See `examples/multi_hop_chain.yaml` for usage examples

### TUIC v5 Zero-RTT Handshake
New `zero_rtt_handshake` option for TUIC v5 servers enables 0-RTT (0.5-RTT for server) handshakes for faster connection establishment.

```yaml
protocol:
  type: tuic
  uuid: "..."
  password: "..."
  zero_rtt_handshake: true  # Default: false
```

Note: 0-RTT is vulnerable to replay attacks. Only enable if the latency benefit outweighs security concerns.

### Reality Cipher Suites
Both Reality server and client now support specifying TLS 1.3 cipher suites.

```yaml
# Server
reality_targets:
  "example.com":
    cipher_suites: ["TLS_AES_256_GCM_SHA384", "TLS_CHACHA20_POLY1305_SHA256"]
    ...

# Client
protocol:
  type: reality
  cipher_suites: ["TLS_AES_256_GCM_SHA384"]
  ...
```

Valid values: `TLS_AES_128_GCM_SHA256`, `TLS_AES_256_GCM_SHA384`, `TLS_CHACHA20_POLY1305_SHA256`

### Reality Client Version Control
Server-side Reality configuration can now restrict client versions:

```yaml
reality_targets:
  "example.com":
    min_client_version: [1, 8, 0]  # [major, minor, patch]
    max_client_version: [2, 0, 0]
    ...
```

## Deprecations

### `client_proxy` / `client_proxies` in Rules
The `client_proxy` and `client_proxies` fields in rule configurations are deprecated in favor of `client_chain` and `client_chains`.

**Migration**: Replace `client_proxy:` with `client_chain:` in your configuration files. The old fields still work but will emit a warning and may be removed in a future version.

Before:
```yaml
rules:
  - masks: "0.0.0.0/0"
    action: allow
    client_proxy: my-proxy-group
```

After:
```yaml
rules:
  - masks: "0.0.0.0/0"
    action: allow
    client_chain: my-proxy-group
```

### VMess `force_aead` / `aead` Fields
The `force_aead` and `aead` fields in VMess configuration are deprecated. AEAD mode is now always enabled, and non-AEAD (legacy) mode is no longer supported.

**Migration**: Remove `force_aead` and `aead` fields from your VMess configurations. They have no effect and will be ignored.

## Removed / Breaking Changes

### VMess Non-AEAD Mode Removed
VMess non-AEAD (legacy) mode is no longer supported. All VMess connections now use AEAD encryption exclusively. This improves security but breaks compatibility with very old VMess clients that don't support AEAD.

## Other Changes

- Hysteria2 and TUIC servers now have authentication timeouts (3 seconds by default) to prevent connection hogging
- Improved fragment packet handling with LRU cache eviction
- TUIC server now sends heartbeat packets to maintain connection liveness
