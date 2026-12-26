---
title: "Server Config"
description: shoes server config configuration.
---

WireGuard servers require one literal UDP address with a nonzero port, or omit
the bind location when `peer_client_chain` is configured. They do not support
port ranges, multiple bind addresses, or Unix socket paths. See [WireGuard](/protocols/wireguard/).

For a [MASQUE server](/protocols/masque/#server), use `transport: quic` for
HTTP/3 or nest MASQUE inside a TLS target on TCP for HTTP/2. Both use the
listener's `rules`.

This is a field sketch, not one runnable listener: choose one bind form and a
concrete [server protocol](/protocols/socks5/). `name` optionally gives the
listener a stable dashboard identity. Omitted `rules` allow direct forwarding;
use [routing rules](/routing/rules/) to restrict destinations or select upstreams.
Optional `dns` selects the listener's resolver (see [DNS](/dns/configuration/) and
[Fake DNS](/dns/fake/)); `sniff: true` enables [TCP hostname sniffing](/routing/rules/#tcp-hostname-sniffing).

```yaml
# Bind to IP address and port
address: "0.0.0.0:8080"        # IPv4
address: "[::]:8080"           # IPv6
address: "0.0.0.0:443-445"     # Port range

# OR bind to multiple addresses and port ranges (`address` is also accepted)
addresses:
  - "127.0.0.1:22223"
  - "172.17.0.1:22223-22225"

# OR bind to Unix socket (TCP only)
path: "/run/shoes/proxy.sock"
path_permissions:             # Optional, only for a Unix socket path
  user: shoes
  group: proxy
  mode: "0660"

# Protocol configuration (required)
protocol: ServerProxyConfig
name: string?                 # Optional dashboard identity
sniff: false                  # TCP hostname sniffing, default false
dns: {servers: system}        # Optional resolver configuration

# Transport layer (default: tcp)
transport: tcp | quic          # WireGuard only: udp (default, required)

# TCP settings (only when transport: tcp)
tcp_settings:
  no_delay: true               # Default: true

# QUIC settings (required when transport: quic)
quic_settings:
  cert: string                 # TLS certificate (path or named PEM)
  key: string                  # TLS private key (path or named PEM)
  certificate_source: string   # Alternative managed certificate source
  alpn_protocols: [string]     # Optional ALPN protocols
  client_ca_certs: [string]    # Optional client CA certificates
  client_fingerprints: [string] # Optional client certificate fingerprints
  num_endpoints: int           # Optional, 0 = auto (based on thread count)
  key_exchange_groups: [X25519MLKEM768] # Optional; see TLS key exchange

# Routing rules (default: allow-all-direct; WireGuard requires explicit nonempty rules)
rules: string | [RuleConfig]
```

Use either `certificate_source` or `cert`/`key`, not both; see
[certificate sources](/security/certificates/). For supported hybrid and
classical groups, see [TLS key exchange](/security/tls-key-exchange/).

## Unix socket permissions

A Unix stream server can set `path_permissions` beside `path`. Each field is
optional. Omitted fields keep the operating system's creation defaults, including
the effect of the process umask and directory ACLs. An empty mapping (`{}`) is
equivalent to omitting `path_permissions`.

Shoes applies these settings when binding a new socket, including one added
by [hot reload](/operations/reload/). **Restart Shoes** to add, change, or
remove permissions on an existing listener. A reload that changes its
resolved permissions is rejected before the current handlers stop.

- `user` and `group` accept system names or numeric IDs (integers or decimal
  strings). Names are resolved during validation. Unknown names, negative IDs
  and the reserved ID `4294967295` are rejected.
- Always quote `mode` as three octal digits with an optional leading zero, such
  as `"600"`, `"0600"` or `"0660"`. Shoes writes four digits when serializing.
  Its current YAML parser accepts bare `0600` and `0660` as strings. Other YAML
  tools may read them as integers, and JSON disallows leading zeros in numbers.
  Shoes rejects numeric modes such as `660` and `0o660` and special mode bits.

Create a trusted parent directory first. Shoes needs permission to create the
socket there. Setting permissions or retiring a listener during reload also
requires creating a private staging directory in the same parent.
Publishing a new staged socket requires hard links to socket nodes except on
Linux systems that support a no-replace rename.

Linux and Android use `/proc/self/fd` for staging. If a non-dumpable process
such as a binary with file capabilities set by `setcap` cannot traverse this
directory, staging fails. Use ambient capabilities or run as root.

On other Unix systems the private socket path must also fit the system limit.
On macOS, allow 31 bytes for staging after the parent directory name. Shoes
leaves parent permissions unchanged. Clients need search permission on each
directory in the path. Check your system's Unix socket access rules before
relying on mode bits alone.

At startup, Shoes refuses to replace a live or inaccessible socket or any
non-socket entry, including a symbolic link. Linux and Android check
`SOCK_DIAG` for a local owner before trying to connect. Only a refused
connection after a clear ownership check permits cleanup. Multiple hard
links, a matching inode or even a matching filename
in another directory can prevent cleanup. The check covers only the current
network namespace. Avoid sharing socket paths across namespaces. If the check
is unavailable or inconclusive, including on other Unix systems, confirm the
old owner has stopped before manually removing a stale socket.

Shoes sets the requested permissions before listening. A process can set the
mode on its own socket and typically select a group it belongs to. Changing
the owner normally requires additional privileges. Failure to apply a setting
prevents activation.
