---
title: "MASQUE"
description: Standard RFC 9298 and RFC 9484 MASQUE client and server over HTTP/3 and HTTP/2, plus Cloudflare WARP.
---

**Complete examples:** [masque_server.yaml](/examples/masque_server/) and [masque_client.yaml](/examples/masque_client/). Replace hostnames, certificates, and tokens before deployment.

MASQUE works on Linux, macOS, Windows, Android, and iOS for both client and server roles. Shoes implements standard RFC 9484 `connect-ip` (with a userspace IP stack, so no root privileges, OS TUN interface, or host route changes are needed), RFC 9298 `connect-udp`, Extended CONNECT `connect-tcp` and classic HTTP `CONNECT`, dual multiplexed TCP/UDP proxy modes (`h3-proxy` and `h2-proxy`), and Cloudflare WARP (`cf-connect-ip` and `h3-l4proxy`).

Over HTTP/3, packet modes (`h3`, `connect-udp`, and `h3-proxy`) send packets as QUIC datagrams and automatically fall back to RFC 9297 `DATAGRAM` capsules on the HTTP/3 CONNECT stream when the peer does not advertise datagrams or when a packet exceeds the current QUIC datagram MTU. Over HTTP/2, packets travel in `DATAGRAM` capsules on the HTTP/2 stream.

## Client

Use a `masque` client as the first hop of a chain. It cannot be nested inside TLS, Reality, or another client protocol. Omit `transport`, `tcp_settings`, and `quic_settings`: `protocol.network` automatically selects `udp` for HTTP/3 modes and `tcp` for HTTP/2 modes.

`address` requires a hostname or unicast IP with a nonzero port (for example, `proxy.example.com:443` or `[2001:db8::10]:443`). Shoes opens a connection on demand, shares it across flows, and never switches transports automatically.

### Client modes (`network`)

| `network` | Transport | Traffic | Protocol |
| --- | --- | --- | --- |
| `h3` (default) | HTTP/3 (QUIC/UDP) | TCP + UDP (IP tunnel) | RFC 9484 `connect-ip` or WARP `cf-connect-ip` |
| `h2` | HTTP/2 (TLS/TCP) | TCP + UDP (IP tunnel) | RFC 9484 `connect-ip` or WARP `cf-connect-ip` |
| `h3-l4proxy` | HTTP/3 (QUIC/UDP) | TCP only | Cloudflare WARP classic HTTP/3 `CONNECT` |
| `connect-udp` | HTTP/3 (QUIC/UDP) | UDP only | RFC 9298 `connect-udp` |
| `h2-connect-udp` | HTTP/2 (TLS/TCP) | UDP only | RFC 9298 `connect-udp` |
| `connect-tcp` | HTTP/3 (QUIC/UDP) | TCP only | Classic `CONNECT` (default) or `connect-tcp` (when `uri` is set) |
| `h2-connect-tcp` | HTTP/2 (TLS/TCP) | TCP only | Classic `CONNECT` (default) or `connect-tcp` (when `uri` is set) |
| `h3-proxy` | HTTP/3 (QUIC/UDP) | TCP + UDP | Shared HTTP/3 session: `connect-udp` + classic `CONNECT` or `connect-tcp` |
| `h2-proxy` | HTTP/2 (TLS/TCP) | TCP + UDP | Shared HTTP/2 session: `connect-udp` + classic `CONNECT` or `connect-tcp` |

### Standard MASQUE client examples

These local SOCKS5 listeners pair with the VPS server example in [Server](#server) below. Omitting `addresses` in `connect-ip` mode lets the server assign tunnel addresses dynamically via `ADDRESS_ASSIGN`.

```yaml
# Dynamic RFC 9484 connect-ip tunnel over HTTP/3
- address: "127.0.0.1:1080"
  protocol: {type: socks}
  rules:
    - conditions: {any_destination: true}
      client_chain:
        address: "proxy.example.com:443"
        protocol:
          type: masque
          network: h3
          protocol_mode: connect-ip
          bearer_token: replace-with-a-random-secret

# Dual multiplexed TCP + UDP proxy over HTTP/3
- address: "127.0.0.1:1081"
  protocol: {type: socks}
  rules:
    - conditions: {any_destination: true}
      client_chain:
        address: "proxy.example.com:443"
        protocol:
          type: masque
          network: h3-proxy
          bearer_token: replace-with-a-random-secret

# Dual multiplexed TCP + UDP proxy over HTTP/2
- address: "127.0.0.1:1082"
  protocol: {type: socks}
  rules:
    - conditions: {any_destination: true}
      client_chain:
        address: "proxy.example.com:443"
        protocol:
          type: masque
          network: h2-proxy
          bearer_token: replace-with-a-random-secret
```

### Client options

#### Protocol and URI

- `network`: selects the MASQUE mode from the table above (default `h3`).
- `protocol_mode` (alias `connect_protocol`): selects the IP-tunnel protocol for `h3` and `h2`. Omit this field in all other modes, even when using `auto`.
  - `auto` (default): uses Cloudflare `cf-connect-ip` when both `private_key` and `peer_public_key` are set and `uri` does not contain `/.well-known/masque/ip/`, `{target}`, or `{ipproto}`; otherwise uses standard RFC 9484 `connect-ip`.
  - `cf-connect-ip`: forces Cloudflare WARP mode (requires `private_key`, `peer_public_key`, and static `addresses`).
  - `connect-ip`: forces standard RFC 9484 `connect-ip`.
- `disable_capsule_context_id`: optional boolean controlling whether `DATAGRAM` capsules omit the leading zero Context ID varint. Defaults to `true` for WARP `h2` (`cf-connect-ip`) and `false` otherwise (RFC 9297, RFC 9298, and RFC 9484 include Context ID `0`). Only IP tunnels, `h2-connect-udp`, and `h2-proxy` accept this setting.
- `uri`: optional absolute `https://` URI without userinfo (`@`), fragments (`#`), or unresolved template variables. It never changes the dialed `address` or TLS `sni`.
  - Standard `connect-ip` (`h3`, `h2`): defaults to `https://<sni>/.well-known/masque/ip/*/*/`. Accepts RFC 6570 `{target}` and `{ipproto}` variables (expanded to `*`), such as `https://proxy.example.com/.well-known/masque/ip/{target}/{ipproto}/`.
  - WARP `cf-connect-ip` (`h3`, `h2`): defaults to `https://cloudflareaccess.com/`. `h3` accepts a path and query; `h2` sends only the authority (`host:port`, default `443`) and requires an HTTPS origin without a path or query. Templates are rejected.
  - `connect-udp`, `h2-connect-udp`, `connect-tcp`, `h2-connect-tcp`: accepts an RFC 6570 URI template containing `{target_host}` and `{target_port}` in the path or query (never in the authority), such as `https://proxy.example.com/t/{target_host}?port={target_port}`. When `uri` is omitted, UDP modes default to `https://<sni>/.well-known/masque/udp/{target_host}/{target_port}/`, and TCP modes use classic HTTP `CONNECT`. Setting `uri` on `connect-tcp` or `h2-connect-tcp` switches to Extended CONNECT `connect-tcp`.
  - `h3-proxy`, `h2-proxy`: omitting `uri` uses classic `CONNECT` for TCP and `https://<sni>/.well-known/masque/udp/{target_host}/{target_port}/` for UDP. Setting an HTTPS origin without a path or query (such as `https://proxy.example.com:8443`) enables `connect-tcp` at `/.well-known/masque/tcp/{target_host}/{target_port}/` and `connect-udp` at `/.well-known/masque/udp/{target_host}/{target_port}/`. Setting a template containing `/.well-known/masque/udp/` or `/.well-known/masque/tcp/` automatically derives the companion well-known path; any other `{target_host}`/`{target_port}` template is shared by both protocols (distinguished by `:protocol`).
  - `h3-l4proxy`: does not use `uri` and rejects it if set.

#### TLS, authentication, and headers

- `sni`: TLS SNI and certificate verification name, also used as the default URI authority. Defaults to `consumer-masque-proxy.cloudflareclient.com` for `h3-l4proxy`, `consumer-masque.cloudflareclient.com` for WARP, and the host from `address` otherwise.
- `verify`: verify the server TLS certificate against system WebPKI roots or `ca_certs` (default `true`). In WARP mode, `peer_public_key` replaces WebPKI name checks.
- `ca_certs`: single PEM string or list of custom CA certificates (inline PEM or [named PEM](/security/named-pems/) reference) used instead of system roots when `verify: true`.
- `server_fingerprints`: single SHA-256 hex leaf certificate fingerprint or list of fingerprints. Enforced even when `verify: false`, and combined as an additional check when `verify: true` or `peer_public_key` is set.
- `cert` and `key`: client certificate and private key (inline PEM or named PEM reference) for standard [mTLS](/security/mtls/). Must be specified together and cannot be combined with `private_key`.
- `private_key` and `peer_public_key`: Cloudflare WARP credentials. `private_key` is the base64 SEC1 P-256 device private key; `peer_public_key` is the pinned server EC public key (inline PEM or named PEM reference).
- `key_exchange_groups`: optional TLS key exchange groups; see [TLS key exchange](/security/tls-key-exchange/).
- `username` and `password`: HTTP Basic authentication sent via `Proxy-Authorization`. Must be specified together (`username` cannot contain `:`); cannot be combined with `bearer_token`.
- `bearer_token`: HTTP Bearer token sent via `Proxy-Authorization`. Cannot be combined with `username`/`password`.
- `headers`: optional map of extra HTTP headers added to CONNECT requests. Pseudo-headers and reserved headers (`proxy-authorization`, `capsule-protocol`, `connection`, `proxy-connection`, `host`, `transfer-encoding`, `upgrade`, `keep-alive`, `te`, `trailer`, `content-length`, `cf-connect-proto`, `pq-enabled`) are rejected. `h3-l4proxy` rejects custom headers, proxy credentials, and `uri`.

#### IP tunnel options (`h3` and `h2` only)

These options apply only to `h3` and `h2` IP tunnels and are rejected by all other modes.

- `addresses`: optional list of assigned local tunnel IP addresses (at most one IPv4 and/or one IPv6; unspecified, loopback, and multicast addresses are rejected). Required for WARP (`cf-connect-ip`). Optional for standard `connect-ip`: omit `addresses` to receive dynamic addresses from the server via `ADDRESS_ASSIGN`, or specify `addresses` to request static addresses via `ADDRESS_REQUEST`. An explicit empty list (`[]`) is rejected. Shoes treats IPv4-mapped IPv6 addresses as IPv4 when validating the endpoint, tunnel addresses, and DNS servers. Setup fails if the proxy denies a requested address. If the proxy later withdraws an active address, Shoes closes the tunnel and negotiates a new one on the next connection.
- `dns`: optional nonempty list of DNS server IPs queried over UDP port 53 inside the tunnel. When `addresses` is configured, at least one server must match an assigned address family. Shoes queries `A` and/or `AAAA` matching the active tunnel families, retries truncated responses over TCP, fails over across servers, and caches answers for their TTL. Failed lookups never fall back to the outer resolver, and private [tendns](/dns/tendns/) names are not forwarded through tunnel DNS. Omit `dns` to use Shoes' configured resolver. Note that IP-based routing rules can still resolve a hostname outside the tunnel before client selection; prefer domain rules or a catch-all rule to avoid outer lookups.
- `mtu`: maximum inner IP packet size in bytes (default `1280`). Allowed range is `1280` to `1400` for `h3` and `1280` to `1500` for `h2`. Over `h3`, QUIC datagrams require two extra bytes (quarter stream ID and context ID). If QUIC path MTU discovery lowers datagram capacity below `mtu`, Shoes shrinks the inner stack MTU; if capacity falls below `1280`, Shoes falls back to HTTP/3 `DATAGRAM` capsules on the CONNECT stream (RFC 9297) until capacity recovers. The userspace IP stack also responds to inner ICMP Echo requests and handles inner PMTUD (ICMPv4 Fragmentation Needed and ICMPv6 Packet Too Big).
- `resource_limits`: [same fields and constraints as TUN](/config/tun/#resource-limits-and-device-framing), with bounded defaults: `tcp_buffer_size` `131072` (128 KiB), `tcp_memory_bytes` 128 MiB (32 MiB on iOS), `max_tcp_connections` `256`, `max_udp_sessions` `1024`, `max_udp_destinations` `4096`, `max_udp_destinations_per_session` `64`, and `max_udp_queued_bytes` 8 MiB.

#### Transport, lifecycle, and chaining

- `congestion_controller`: HTTP/3 only (rejected on HTTP/2). One of `cubic` (Quinn's default), `new_reno`, or `bbr`. Quinn has no configurable BBR profiles.
- `cwnd`: HTTP/3 only (rejected on HTTP/2). Optional initial congestion window in outer packets (`2` to `1024`). Omit for the controller's default.
- `handshake_timeout_secs`: positive integer seconds (default `15`). Covers endpoint resolution (which has a separate 5-second cap), carrier dial, TLS/QUIC handshake, and CONNECT setup. In per-target proxy modes and `h3-l4proxy`, each CONNECT request has its own setup timeout.
- `keepalive_secs`: optional integer seconds (default `15`). Controls QUIC keepalives for HTTP/3 and HTTP/2 `PING` keepalives for `h2` IP tunnels. Set `0` to disable keepalives.
- `idle_timeout_secs`: optional integer seconds. For HTTP/3, overrides Quinn's QUIC max idle timeout (`0` disables it). For `h2` IP tunnels, closes an idle tunnel after this duration without packet activity (`0` disables it). HTTP/2 proxy modes reject both `idle_timeout_secs` and `keepalive_secs`.
- `connection_rotation_secs`: optional positive integer seconds (`0` is rejected). Rotates the underlying HTTP/3 or HTTP/2 session for new flows once its age reaches this duration. Existing flows stay on the retired session until they finish.
- `peer_client_chain`: optional preceding proxy chain (named client group, inline chain, or pool) used to reach the MASQUE endpoint while keeping MASQUE first in the main chain. HTTP/3 modes require UDP support in the carrier; HTTP/2 modes require TCP. For `h3` IP tunnels, the carrier must pass UDP payloads of at least `mtu + 52` bytes. Other HTTP/3 modes require at least `1200` bytes. Shoes rejects cycles and never retries a failed carrier directly. Set `bind_interface` on the carrier's first hop when using `peer_client_chain`.
- `bind_interface` (at the client config level, beside `address`): optional interface name on Linux, macOS, Android, and Fuchsia when `peer_client_chain` is not used. Choose an interface other than a managed TUN device.
- Endpoint resolution: when `address` is a hostname, Shoes resolves it outside the tunnel on every new session and reconnect, trying returned addresses within `handshake_timeout_secs`. With managed Linux TUN, Shoes uses `bootstrap_dns` for public endpoint names and keeps private names with the local resolver.

## Cloudflare WARP

Replace the example addresses and both key placeholders with values from the **same enrolled device**. Keep the configuration private. Shoes does not enroll devices.

```yaml
address: "192.0.2.10:443"
protocol:
  type: masque
  network: h3
  private_key: "<base64 SEC1 P-256 private key>"
  peer_public_key: |
    -----BEGIN PUBLIC KEY-----
    <base64 public key>
    -----END PUBLIC KEY-----
  addresses:
    - "192.0.2.20"
    - "2001:db8::20"
  sni: consumer-masque.cloudflareclient.com
  mtu: 1280
  dns: ["1.1.1.1", "1.0.0.1", "2606:4700:4700::1111", "2606:4700:4700::1001"]
```

For an existing [usque](https://github.com/Diniboy1123/usque) enrollment, combine `endpoint_v4` or bracketed `endpoint_v6` with the selected transport's port in `address`. Copy `private_key` unchanged, put the decoded multiline PEM from `endpoint_pub_key` in `peer_public_key`, and list the assigned `ipv4` and/or `ipv6` in `addresses`. Shoes authenticates the peer by its pinned public key.

Set `network: h2` to tunnel WARP over HTTP/2 (TLS 1.3 over TCP). In WARP `h2` mode, `disable_capsule_context_id` defaults to `true`, and `uri` must be an HTTPS origin without a path or query.

### WARP TCP-only proxy (`h3-l4proxy`)

Set `network: h3-l4proxy` and remove `addresses`, `dns`, `mtu`, `uri`, and the example `sni` above. The default SNI for `h3-l4proxy` is `consumer-masque-proxy.cloudflareclient.com`. Keep `private_key` and `peer_public_key`.

Each TCP connection opens its own HTTP/3 `CONNECT` stream on a shared QUIC connection. Cloudflare rejects hostnames in these requests, so Shoes resolves the destination with its configured resolver outside WARP and sends the IP address and port. This mode has no IP tunnel, rejects tunnel options, and cannot carry UDP destinations. A `peer_client_chain` still needs UDP for QUIC with at least `1200` bytes per UDP payload.

## Server

**Complete example:** [masque_server.yaml](/examples/masque_server/).

A MASQUE server (`protocol: { type: masque }`) runs on all platforms (Linux, macOS, Windows, Android, and iOS), including `connect_ip` with the userspace IP stack (no OS TUN device or root required). It supports two listener configurations, which can run together on UDP 443 and TCP 443:

- **HTTP/3 over QUIC**: top-level server with `transport: quic`, `quic_settings`, and `protocol: { type: masque }`. `quic_settings.alpn_protocols` defaults to `[h3]` and rejects any other value.
- **HTTP/2 over TLS (or Reality)**: nested inside `protocol: { type: tls }` (`tls_targets`, `default_tls_target`, or `reality_targets`) on a TCP listener. In `tls_targets` and `default_tls_target`, `alpn_protocols` defaults to `[h2]` and rejects any other value.

Plain unencrypted TCP listeners (`transport: tcp` without TLS or Reality) are rejected.

The server uses the listener's [routing rules](/routing/rules/) (or the TLS target's `override_rules`), `dns`, and `sniff` (for TCP targets). Over HTTP/3, UDP and IP packets use QUIC datagrams and automatically fall back to `DATAGRAM` capsules on the CONNECT stream when the peer does not enable datagrams or a packet exceeds datagram capacity. Over HTTP/2, packets travel as `DATAGRAM` capsules. Inside `connect_ip` tunnels, the userspace stack handles inner ICMP Echo and PMTUD.

### VPS server example (HTTP/3 + HTTP/2)

```yaml
# HTTP/3 MASQUE server on UDP 443 (CONNECT-UDP, CONNECT-TCP, and CONNECT-IP)
- address: "0.0.0.0:443"
  transport: quic
  quic_settings:
    cert: cert.pem
    key: key.pem
    alpn_protocols: [h3]
  protocol:
    type: masque
    users:
      - name: laptop
        bearer_token: replace-with-a-random-secret
    connect_udp: true
    connect_tcp: true
    connect_ip: true
    ip_pool: ["10.77.0.0/24"]
    routes: ["0.0.0.0/0"]
    mtu: 1280
  rules:
    - conditions: {any_destination: true}
      client_chain: direct

# HTTP/2 MASQUE server on TCP 443 (TLS target)
- address: "0.0.0.0:443"
  transport: tcp
  protocol:
    type: tls
    tls_targets:
      proxy.example.com:
        cert: cert.pem
        key: key.pem
        alpn_protocols: [h2]
        protocol:
          type: masque
          users:
            - name: laptop
              bearer_token: replace-with-a-random-secret
          connect_udp: true
          connect_tcp: true
  rules:
    - conditions: {any_destination: true}
      client_chain: direct
```

### Server options

| Field | Default | Description |
| --- | --- | --- |
| `users` | none | Single user object or list of user objects (`name` optional for logs, plus either `username` and `password` for Basic auth or `bearer_token` for Bearer auth) |
| `connect_udp` | `true` | Enable RFC 9298 `connect-udp` |
| `connect_tcp` | `true` | Enable classic HTTP `CONNECT` and Extended CONNECT `connect-tcp` |
| `connect_ip` | `false` | Enable RFC 9484 `connect-ip` (and `cf-connect-ip`) using the userspace IP stack; requires `ip_pool` |
| `ip_pool` | none | Single CIDR or list of CIDRs for `connect_ip` client leases (required when `connect_ip: true`) |
| `routes` | derived from `ip_pool` | Single CIDR or list of CIDRs advertised via `ROUTE_ADVERTISEMENT` capsules |
| `mtu` | `1280` | Inner IP MTU in bytes for `connect_ip` (`1280` to `1500`) |
| `resource_limits` | bounded defaults | Per-tunnel [TUN resource limits](/config/tun/#resource-limits-and-device-framing) for `connect_ip` |
| `udp_path_prefix` | `"/.well-known/masque/udp/"` | Path prefix for `connect-udp` (`<prefix><target_host>/<target_port>/`) |
| `tcp_path_prefix` | `"/.well-known/masque/tcp/"` | Path prefix for `connect-tcp` (`<prefix><target_host>/<target_port>/`) |
| `ip_path_prefix` | `"/.well-known/masque/ip/"` | Path prefix for `connect-ip` (requests matching `/` or starting with this prefix are accepted) |

- **Authentication and mTLS:** Omitting `users` allows **anonymous access** unless client certificate authentication is configured. Always configure `users` and/or mTLS before exposing a MASQUE server to untrusted networks. Each entry in `users` must set either nonempty `username` (without `:`) and `password`, or a nonempty printable ASCII `bearer_token`. For mTLS, set `client_ca_certs` and/or `client_fingerprints` in `quic_settings` (HTTP/3) or in the TLS target (HTTP/2); see [mTLS](/security/mtls/) and [certificates](/security/certificates/).
- **`ip_pool` and `routes`:** `ip_pool` requires non-overlapping, non-multicast CIDRs of `/30` or larger (IPv4) and `/126` or larger (IPv6). For each pool, Shoes reserves the network address and the first host address as gateway (plus broadcast for IPv4), leases one usable address per configured family via `ADDRESS_ASSIGN`, honors valid `ADDRESS_REQUEST` capsules, and returns `503 Service Unavailable` when the pool is exhausted. When `routes` is omitted, Shoes automatically advertises `0.0.0.0/0` and/or `::/0` for the address families present in `ip_pool`.
- **Path prefixes:** `udp_path_prefix`, `tcp_path_prefix`, and `ip_path_prefix` must start and end with `/` and must not contain `?` or `#`.
- **`resource_limits`:** applies the same [TUN resource limits](/config/tun/#resource-limits-and-device-framing) and bounded defaults as the client (`tcp_memory_bytes`: 128 MiB or 32 MiB on iOS, `max_tcp_connections`: `256`, `max_udp_sessions`: `1024`, `max_udp_destinations`: `4096`, `max_udp_destinations_per_session`: `64`, `max_udp_queued_bytes`: 8 MiB) to each `connect_ip` tunnel.
