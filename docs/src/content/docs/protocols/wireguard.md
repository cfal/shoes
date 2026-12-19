---
title: "WireGuard"
description: shoes wireguard configuration.
---

**Complete example:** [wireguard_server.yaml](/examples/wireguard_server/). Adapt addresses and secrets before deployment.

WireGuard uses `protocol: {type: wireguard}` in ordinary client and server
configs. It carries TCP/UDP flows over a userspace GotaTun device and smoltcp
stack, not a TCP stream wrapper. Unix builds support WireGuard; Windows rejects it.

See [server](/examples/wireguard_server/) and
[client](/examples/wireguard_client/) examples. Their demonstration keys
must be replaced before deployment. Generate a private key with `wg genkey`
and derive its public key with `wg pubkey`. Never share the private key.

| Field | Meaning |
| --- | --- |
| `private_key` | Base64-encoded 32-byte private key |
| `addresses` | Nonempty local tunnel CIDRs; at most one address per family |
| `peer_client_chain` | Optional client chain carrying encrypted UDP packets to peers; accepts normal group, inline, and pool syntax |
| `mtu` | Inner IP MTU, default 1408; supported range 1280-1420 |
| `resource_limits` | [Same fields as TUN](/config/tun/#resource-limits-and-device-framing), with bounded WireGuard defaults |

WireGuard defaults to a 128 MiB TCP memory budget, 128 KiB TCP buffers (32 MiB
and 32 KiB on iOS), 256 TCP connections, 1,024 UDP sessions, 4,096 UDP
destinations, 64 destinations per session, and an 8 MiB UDP queue. Explicit
values override those defaults; the TUN limit constraints still apply.

These fields live inside `protocol`. WireGuard implies UDP; `transport: udp`
is optional. TCP/QUIC transports and their socket settings are rejected.

A client has one remote peer. Its ordinary `address` identifies that peer;
`public_key`, optional `pre_shared_key`, `allowed_ips`, and
`persistent_keepalive` belong directly in `protocol`, not a `peers` list:

```yaml
- client_group: vpn
  client_chains:
    - address: "vpn.example:51820"
      protocol:
        type: wireguard
        private_key: "<client-private-key>"
        public_key: "<server-public-key>"
        addresses: ["10.77.0.2/32"]
        allowed_ips: ["0.0.0.0/0"]
        persistent_keepalive: 25
```

Omitted client `allowed_ips` defaults to `["0.0.0.0/0", "::/0"]`; an explicit
empty list rejects. `addresses` remains required. Routes for an address family
without a local tunnel address fail closed. These settings do not install host
routes. For multiple upstreams, configure separate clients or a group pool.

A server has a nonempty `protocol.peers` list. Each peer requires `public_key`
and explicit nonempty `allowed_ips`. Optional fields are `pre_shared_key`,
`endpoint: "host:port"`, and `persistent_keepalive` in seconds (zero disables it).
Omit `endpoint` for a peer that initiates toward a directly listening server:

```yaml
- address: "0.0.0.0:51820"
  protocol:
    type: wireguard
    wireguard_name: gateway
    private_key: "<server-private-key>"
    addresses: ["10.77.0.1/32"]
    peers:
      - public_key: "<client-public-key>"
        allowed_ips: ["10.77.0.2/32"]
  rules:
    - masks: ["192.168.10.0/24"]
      action: allow
```

Peer hostnames are resolved through native
bootstrap DNS during preparation and refreshed on reload. Direct mode selects
the first resolved address compatible with the bound socket at startup.
Authenticated WireGuard roaming can update the active peer address without a reload in direct mode.
Direct mode also re-resolves a peer's configured hostname when its handshake is
stale: none completed during the first minute, or at least 180 seconds have
passed since the last handshake (plus `persistent_keepalive` and a 15-second
grace period when keepalive is enabled; a longer AmneziaWG `reject_after_time`
replaces the 180 seconds). Checks run with the periodic report and
back off from 60 to 300 seconds while the peer stays stale. A changed compatible
address replaces the active endpoint without a reload or socket rebind. Healthy
peers within that window are never re-resolved, so roamed addresses are
preserved.
Overlapping allowed prefixes between different peers, duplicate keys, and
self-peering are rejected. Assign each client distinct tunnel addresses.

The server `address` must be one literal UDP socket address with a nonzero port,
not a hostname, port range, or Unix socket path. `0.0.0.0:51820` listens only on IPv4;
`[::]:51820` uses a dual-stack socket where supported. Direct clients bind an
ephemeral dual-stack wildcard, with IPv4 fallback when IPv6 is unavailable.
Outer sockets retain mobile socket protection and interface binding. Each direct
socket requests `global_settings.wireguard_socket_buffer` for its receive buffer
(4 MiB by default) and caps its requested send buffer at `min(wireguard_socket_buffer, 128 KiB)`
to reduce unpaced bursts into host link qdiscs; lower `wireguard_socket_buffer` on
memory-constrained routers. The OS can grant less. See [global settings](/config/global-settings/#buffers-and-reload).
Linux and Android send and receive outer datagrams in batches of up to 64 and
skip empty or oversized datagrams there. Transient receive errors, such as
`ENOBUFS`, are retried without stopping the endpoint. Optional
`bind_interface` belongs at the client-config level for clients and inside
`protocol` for servers; Linux/Android/Fuchsia support it. No OS interface,
route, firewall rule, or NAT rule is created.

Servers require explicit nonempty top-level `rules` and may specify top-level
`dns` and `sniff`. Missing, null, or empty rules reject; `rules: block-all` is valid.
`protocol.wireguard_name` gives a server a stable, case-sensitive identity. When
omitted, null, or empty, the server's public key supplies its identity instead.
Duplicate names or duplicate unnamed public-key identities reject configuration,
even with different listen addresses. Name-based and key-based identities are separate.
Client deduplication is unchanged. Reordering servers or adding clients does not
change server identity or private Fake DNS ownership. Use an explicit name to
preserve that ownership across key rotation; changing the effective identity
creates a different context and existing state files reject the new owner.
Rules use the normal destination masks, overrides, and client chains. Clients
accept replies to their outgoing flows, not unsolicited inbound flows. Per-peer authorization
beyond cryptokey source validation is not supplied by destination rules.
Authenticated peers can reach the gateway's local services unless rules block
them. The server example blocks loopback and link-local destinations; restrict
private networks too when peers should not access the gateway's LAN.

Use the client group from the first hop, or put the full client config inline:

```yaml
client_chain:
  - vpn
  - address: "10.77.0.10:1080"
    protocol: {type: socks}
```

The second hop is optional. WireGuard cannot appear
inside TLS/WebSocket or at later hops. A missing route, address family, failed
endpoint, or unavailable peer never causes direct fallback.

To put proxies **before** WireGuard, configure `peer_client_chain` inside its protocol:

```yaml
peer_client_chain:
  - address: "relay.example:443"
    protocol:
      type: tls
      protocol:
        type: vless
        user_id: "b85798ef-e9dc-46a4-9a87-8da4499d36d0"
        udp_enabled: true
```

The effective path is `shoes -> peer client chain -> WireGuard peer -> optional
inner proxy chain -> destination`. The routing rule still selects WireGuard
at hop zero. See [the complete detour example](/examples/wireguard_outer_chain/).

Peer chains use the normal inline, named-group and pool syntax. Their final hop
must support UDP; earlier hops may be TCP-only. VLESS, VMess and compatible
Shadowsocks/AnyTLS UDP-over-TCP configurations work. shoes' SOCKS outbound only
implements CONNECT, and Trojan outbound UDP is not implemented, so neither can
be the final UDP hop. Pools select UDP-capable final members. Selection remains
fixed for the life of an association; reconnection may select another member.

One persistent association is shared
by all inner flows to each resolved peer destination; peers with the same resolved
destination share an association. No native WireGuard UDP listener is opened.
Configure physical interface binding on the first carrier client, not the
WireGuard socket. A proxied server must omit its top-level listen `address` and
specify `endpoint` and nonzero `persistent_keepalive` on every peer. It initiates
handshakes to establish return mappings, then its ordinary `rules` handle
incoming tunnel flows. It cannot accept arbitrary public peers through the
proxy. See [the proxied server example](/examples/wireguard_proxied_server/).
`peer_client_chain` conflicts with a server listen address or WireGuard socket
interface binding. Clients without keepalive initiate a handshake when an
outbound inner flow needs one.

Detoured destinations are fixed for the configuration generation. Their message
streams do not expose source addresses, so arbitrary peer address roaming is not
supported. Unlike direct mode, detoured peer hostname changes require reload. Peer and outer-proxy bootstrap
use native DNS independently of routed DNS and the server's `dns`. Ensure host DNS and
host routes do not themselves require the tunnel being established.

Outer connect and blocked-write attempts time out after 10 seconds. Failed streams
retry with backoff from 250 ms to 10 seconds, never falling back to direct UDP.
Offline/overflow packets are dropped rather than indefinitely buffered; WireGuard
and inner TCP perform their normal retries. Use `persistent_keepalive` to maintain
idle proxy UDP mappings. Silent blackholes without stream errors remain UDP loss.
Queues hold at most 256 packets per destination and 256 aggregate received packets,
with a 2048-byte outer datagram limit, above the supported inner MTU plus WireGuard
overhead, or 65,535 bytes with AmneziaWG or Phobos. Shutdown waits for workers to release their associations.

The peer chain can itself start with another WireGuard client. Dependencies
start first, regardless of declaration order; self-dependencies and indirect cycles
(including pool alternatives) are rejected. A direct WireGuard-in-WireGuard carrier
requires `round_up(inner_mtu, 16) + 80 <= carrier_mtu`, conservatively accounting for
IPv6, UDP and WireGuard overhead. For example, inner MTU 1280 fits carrier MTU 1408.
A TCP proxy after the carrier segments packets instead. External path MTU still
needs operator tuning; UDP-over-TCP can introduce head-of-line blocking.

Identical clients share one device per configuration generation, even when copied
between different groups or inline locations. Identity is the configured peer
address, derived client public key, and server public key, not a resolved or
roaming address. WireGuard defaults and equivalent key/address/route encodings,
plus carrier interface and TCP socket defaults, are normalized before comparison.
Local address prefixes are canonicalized to host prefixes; routing prefixes retain
their meaning. Other carrier protocol settings are compared as configured.
Conflicting addresses, routes, PSKs, MTUs, limits, interfaces, or peer
chains for the same identity reject rather than silently merging. Different
identities and servers remain separate. Unused client groups open no sockets.
Unreferenced WireGuard-routed DNS groups are validated but not prepared; selecting
the group through a server or TUN `dns` field activates its devices.

DNS remains independently configured. Merely defining a WireGuard client
does not tunnel the application's default native DNS. Explicit TCP DNS,
DoT, and DoH client chains may use WireGuard with a literal upstream IP.
Use `server_name` for TLS authentication where needed. UDP DNS, HTTP/3 DNS,
hostname upstreams on WireGuard chains, and bootstrap dependencies on
WireGuard-routed DNS groups are rejected. Endpoint bootstrap itself is native
DNS, not DNS through the not-yet-active tunnel.

This is TCP/UDP proxying, not arbitrary IP routing. Remote destinations see
the gateway's outgoing proxy connection, not the original client's source
address. A non-shoes gateway must provide the required routes and forwarding
or NAT for destinations behind it. ICMP forwarding, IP fragment reassembly,
peer-to-peer IP forwarding, WARP reserved bytes, and
wg-quick import are not implemented.

Fragmented input and unsupported IPv6 extension chains are dropped before
transport parsing. TCP advertises an MSS derived from the MTU, sends RFC 7323
timestamps when the peer supports them, uses a 200 ms minimum retransmission
timeout, and starts each stack's ephemeral ports at a random offset. Outbound UDP
writes larger than MTU minus 28 bytes (IPv4) or 48 bytes (IPv6) are dropped and
counted without closing the flow; they are never truncated. UDP queue-budget
exhaustion also drops individual writes. At MTU 1408 the payload limits are 1380 and 1360
bytes. Oversized UDP responses on inbound forwarding are dropped. Large DNS
replies should use TCP-based transports. Reduce MTU for constrained underlays;
automatic path-MTU discovery is not provided.
Packets received from a peer above the local MTU are also dropped. Configure
matching MTUs on both sides, including peers whose default is 1420 rather than
shoes' 1408; TCP MSS negotiation does not protect UDP traffic.

Default admission limits are 256 TCP connections, 128 KiB TCP buffers, a
128 MiB TCP buffer budget (32 KiB buffers and a 32 MiB budget on iOS),
1024 UDP sessions, 4096 UDP destinations, 64
destinations per inbound UDP session, and 8 MiB queued UDP payloads.
UDP forwarding and outbound associations have separate bounded pools.
Each outbound UDP flow queues up to 128 replies and eight outgoing datagrams
within the device byte budget. A full send queue backpressures the writer.
Missing or null limit fields use WireGuard defaults rather than the unlimited
TUN defaults. The stack output queue uses a 2,048-packet FQ-CoDel scheduler that hashes five-tuples
into flow buckets; input, inbound UDP forwarding and reply, and command queues hold
256 each. New and sparse flows are served ahead of backlogged bulk flows, sustained
per-bucket queuing triggers single-packet CoDel drops on data segments (exempting
TCP `SYN`, `FIN`, `RST`, and pure ACKs), and capacity overflow evicts from the largest
queued bucket (preferring non-exempt data packets). On direct sockets, outer UDP write
congestion gates transfer into GotaTun so excess packets remain in the FQ-CoDel queue
rather than filling internal FIFOs.
Inbound UDP session and destination upload queues are bounded at 128 and drop when full.
Inbound UDP replies wait for bounded forwarding queue capacity; a destination
closes if response-queue space remains unavailable for 30 seconds. These budgets
cover modeled shoes-owned state, not total process RSS or all GotaTun state.

The TCP buffers bound the advertised receive window and in-flight data across
the tunnel. A 128 KiB window limits a single flow to roughly 21 Mbit/s at 50 ms RTT
or 10.5 Mbit/s at 100 ms RTT, before other bottlenecks (a 32 KiB window on iOS
limits a single flow to roughly 5 Mbit/s at 50 ms RTT or 2.6 Mbit/s at 100 ms RTT).
For higher-bandwidth, higher-latency links, set `resource_limits.tcp_buffer_size`
to, for example, 262144 (256 KiB). Four buffers are budgeted per flow, so retaining
256 connections at that size also requires `tcp_memory_bytes: 268435456` (256 MiB);
the default 128 MiB budget admits 128 connections at 256 KiB (32 on iOS). If you set
`tcp_memory_bytes` without `tcp_buffer_size` on non-iOS platforms, remember that the
128 KiB default budgets 512 KiB per flow (a 32 MiB budget admits 64 flows unless
`tcp_buffer_size: 32768` is set explicitly). Tune against measured RTT, throughput,
and available memory rather than increasing buffers unconditionally.

Periodic logs report endpoint flow counts and each peer's public key, handshake
age, and byte counters. Drop counts appear as total `packet_drops` plus causes:
`output_drops` for stack output queue congestion or overflow drops, `mtu_drops` for packets above the
MTU, `invalid_drops` for malformed or unsupported packets, `udp_drops` for UDP
queue losses, and `detour_drops` for peer chain losses. The breakdown of `udp_drops`
distinguishes outbound flow reply queues (`udp_rx_full`, `udp_rx_closed`), byte
budget exhaustion (`udp_rx_budget`, `udp_tx_budget`), and the inbound forwarding
channel (`udp_inbound_full`, `udp_inbound_closed`). It excludes kernel socket drops.
The shutdown log repeats these counters. Private keys and PSKs are redacted.

The periodic endpoint log also reports cumulative TCP counters. They survive
reloads that retain the device and reset when the device is replaced. Each
counter is read independently, so totals can differ briefly during a sample.

- `logical` counts outbound TCP connection requests on an active endpoint,
  including address resolution. Each request can try several addresses but ends
  once in `logical_ok`, `logical_error`, or `logical_cancel` (caller dropped).
- `race_timeout` counts address attempts that reached the 10-second deadline
  when several addresses were available. `race_lost` counts pending attempts
  cancelled when another address succeeded. Both can occur on a successful request.
- `tcp_expired` counts outbound handshakes that expired in the TCP stack.
  The caller's own 30-second timer can expire first.
- At the connection limit, `tcp_limit_deferred` counts outbound address attempts
  given a cleanup pass and `tcp_limit_rejected` counts attempts refused.
  A deferred attempt can still be rejected.
- When a SYN-ACK matches an outbound socket in `SYN-SENT`, it counts toward
  `synack_established` if processing it moves the socket to `ESTABLISHED`
  and `synack_ignored` otherwise. All other matches count toward `synack_late`,
  including duplicates on established connections. `synack_unmatched` means
  no socket matched.

Use the logical outcomes to measure request failures. Adding packet, attempt
or stack events to those outcomes would double-count some requests.

Preparation failures retain the old configuration. On automatic reloads, direct
outbound clients retain their sockets, sessions and active tunnel flows when
device settings, resolved peer addresses, global limits and bootstrap DNS
guards match. Inbound and detoured devices restart with the new policy.
Changed and removed devices close their flows. Underlay resets and explicit
SIGHUP reloads restart all devices, including clients with stale sessions.
Bind failures during activation trigger rollback to the previous configuration,
but disconnected tunnel sessions are not restored. If rollback fails, shoes
exits with status 1. Shutdown waits for buffered UDP tasks to release their
sockets before rebind. No host route cleanup is necessary.

GotaTun 0.10.3 corrects initiation timestamps to match wireguard-go. During a
rapid upgrade from older Shoes with the same key, a responder retaining the
previous handshake may reject new initiations for the remainder of 27 seconds,
plus retry scheduling. This temporary replay-state delay clears without a
configuration change; allow the window to expire before a continuity-sensitive
handoff. Do not share one client key between concurrently active initiators.

## AmneziaWG

AmneziaWG 2.0, 3.0 and 3.1 are configured with an `amnezia` block inside
`protocol`, on servers and clients. It is off by default, and a config without
the block, or with a block that sets nothing beyond plain WireGuard, behaves as
plain WireGuard. Values are checked by the GotaTun fork's port of amneziawg-go's
parser and validator, so a profile that works there is accepted here.
See the [server](/examples/amneziawg_server/) and
[client](/examples/amneziawg_client/) examples; their demonstration keys must be replaced.

```yaml
amnezia:
  jc: 3
  jmin: 40
  jmax: 70
  s1: 15
  s2: 18
  s3: 20
  s4: 23
  h1: "100000-100100"
  h2: "200000-200100"
  h3: "300000-300100"
  h4: "400000-400100"
  i1: "<b 0xc0ffee><r 16><t>"
  header_protection_key: "1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a"
  content_padding_addition: "0-32"
  rekey_after_time: "110-130"
```

Both ends must use the same values. A server has one `amnezia` block, which
applies to all of its peers; per-peer blocks are not supported.

| Key | Version | Meaning |
| --- | --- | --- |
| `jc`, `jmin`, `jmax` | 2.0 | Number of junk packets before a handshake and their size range |
| `s1`, `s2`, `s3`, `s4` | 2.0 | Random bytes prepended to initiation, response, cookie and transport packets |
| `h1`, `h2`, `h3`, `h4` | 2.0 | Message type values; a number or a non-overlapping `lo-hi` range |
| `i1` to `i5` | 2.0 | Custom signature packets sent before a handshake, written as tag chains such as `<b 0xc0ffee><r 16><t>` |
| `header_protection_key` | 3.0 | 32-byte key as 64 hex characters or base64; with it set, `s1` to `s4` must be at least 12 |
| `content_padding_addition` | 3.0 | Number or `lo-hi` range of zero bytes added to transport packets |
| `rekey_after_time`, `rekey_timeout`, `reject_after_time`, `keepalive_timeout`, `max_handshake_attempts` | 3.0 | Number or `lo-hi` range that randomizes the timer; `0` keeps the WireGuard default |
| `random_trailers`, `disable_cookies` | 3.1 | Booleans. With `random_trailers`, give `s1` to `s4` the same value, at least 12; otherwise peers misread and drop some packets |

Values from a `.conf` file map to the same names in lower-case snake_case: `Jc`
becomes `jc`, `S1` becomes `s1`, `H1` becomes `h1`, `I1` becomes `i1`,
`HeaderProtectionKey` becomes `header_protection_key` and `ContentPaddingAddition`
becomes `content_padding_addition`. Ranges keep the `lo-hi` text form and should be
quoted. Every key that takes a number or a range (`h1` to `h4`, `content_padding_addition`
and the 3.0 timers) also accepts a plain number. Unknown keys are
rejected. The per-peer keepalive range is not supported yet; use the ordinary
`persistent_keepalive` seconds.

## Phobos

Phobos hides WireGuard datagrams behind a key-derived XOR keystream, a random
tail and optional STUN or RTP framing. shoes implements the client side only,
for a WireGuard server that sits behind a Phobos proxy. There is no Phobos server.
See the [client example](/examples/phobos_client/).

```yaml
phobos:
  key: "demonstration-phobos-key"
  masking: stun
```

| Key | Meaning |
| --- | --- |
| `key` | Required shared key. It must be a quoted YAML string; an unquoted number is rejected |
| `masking` | `none` (default), `stun`, `media`, `auto` or `tls`. `auto` and `tls` frame nothing on UDP and behave like `none` |
| `max_dummy` | Upper bound of the random tail on transport and cookie packets |
| `obfuscate_bytes` | Number of leading bytes covered by the keystream |
| `media_pt`, `media_ssrc`, `media_clock` | RTP header fields used by `media` masking |

`amnezia` and `phobos` are mutually exclusive on one client, because Phobos
needs the first bytes of each WireGuard message to stay as plain WireGuard
writes them. A server with a `phobos` block is rejected.

When the Phobos peer is reached directly, shoes checks every 2 seconds which
local address the OS would use toward each peer. If it changes, for example
after a Wi-Fi to cellular switch, or if the route disappears and comes back,
the client re-handshakes. When `peer_client_chain` is used, the client
re-handshakes each time the detour reconnects.

A filter that blocks one UDP flow also blocks every retry from the same port. When
handshakes to a direct peer go unanswered for 12 seconds, the next retry moves the
client to a new source port. This does not apply to a `peer_client_chain`.

## MTU with obfuscation

Obfuscation adds bytes to every packet. Without an explicit `mtu`, shoes uses
`1408` minus the per-packet overhead: `s4` for AmneziaWG, and 24 (`stun`) or 12
(`media`) for Phobos masking. The result is clamped to at least 1280, with a
warning when the clamp applies. An explicit `mtu` is used as written and must be
in 1280-1420. `content_padding_addition` and `random_trailers` need no extra
room: padding only fills packets up to the tunnel MTU and never grows a
full-size packet.
