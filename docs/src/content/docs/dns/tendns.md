---
title: "Private Names (tendns)"
description: "Resolve tendns private names from encrypted DNS TXT records and local IPv4 hex zones without public DNS fallback."
---

## What it does and when to use it

[tendns](https://crates.io/crates/tendns) stores addresses encrypted in ordinary DNS TXT
records instead of public A/AAAA records. Each `td1.` value is readable only with its
32-byte discovery key. Shoes embeds the resolver and fetches TXT itself, so never run
`tendns serve` or point `dns.servers` at tendns.

A **private name** is a hostname inside a `discovery` domain or `hex_zones` suffix, and
a **publication** is one encrypted `td1.` TXT value. A domain like `home.example.com`
covers itself and names below it. A hex zone like `hex.example.com` maps an
eight-hex-digit label to IPv4: `c0000207.hex.example.com` gives `192.0.2.7` locally
with no key, DNS or expiry. Hex names are cleartext IPv4 only.

Shoes queries TXT at the parent first, then at the name itself, never A/AAAA. For the domain
apex only that name is asked, not its parent. If a publication has a CNAME to a target outside
private domains, that target uses ordinary DNS. Hex names are local.

| Lookup | What the DNS server is asked | Result |
| --- | --- | --- |
| `nas.home.example.com`, a hidden entry in the TXT at `home.example.com` | TXT `home.example.com` | `192.0.2.10` |
| `nsa.home.example.com`, a typo for `nas` | TXT `home.example.com`, then TXT `nsa.home.example.com` | Does not exist; never queries A/AAAA |
| `web.home.example.com`, which only has a public A record | TXT `home.example.com`, then TXT `web.home.example.com` | Does not exist for Shoes; the A record is ignored |
| `www.example.com`, outside private domains | Ordinary DNS lookup | Resolved normally |
| `c0000207.hex.example.com` | Nothing | `192.0.2.7`, synthesized locally |

Use private names for internal services or VPN endpoints without public A/AAAA records.
Use a dedicated subdomain like `home.example.com`: a discovery domain is private as a
whole, so ordinary records in it stop resolving through Shoes.

## Minimal configuration

**Complete example:** [tendns.yaml](/examples/tendns/).

```yaml
- global_settings:
    default_dns:
      servers: tls://1.1.1.1
    tendns:
      discovery:
        - domain: home.example.com
          # 32 zero bytes for demonstration only; replace with `tendns keygen` output.
          key: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
      hex_zones:
        - hex.example.com

- address: "127.0.0.1:1080"
  protocol:
    type: socks
```

`tendns` sits beside `default_dns` in `global_settings`, not inside `dns`, and applies to
every resolver even when a listener sets `dns`. `default_dns.servers` fetches TXT for
inheriting listeners. Omit `hex_zones` if unused. Replace the demo key, replace
`home.example.com` with a subdomain of a zone you control here, in `tendns.toml` and in
`--name`, and replace the `192.0.2.x` addresses with real ones. Replacing only the key
does not work.

## Creating keys and publishing names

Publish outside Shoes with the [`tendns` command](https://crates.io/crates/tendns), or
use [shoes `generate-tendns-txt`](/operations/cli/#tendns-txt-generation) with `TENDNS_KEY`.

```bash
cargo install tendns
tendns keygen
```

Crates.io needs Rust 1.99.1+ and a C toolchain for AWS-LC. Prebuilt CLIs are on
[GitHub Releases](https://github.com/cfal/tendns/releases). `tendns keygen` prints a
32-byte key as 43 unpadded base64url characters. Use one key per domain and protect
files with `chmod 600`, since holders can decrypt and publish.

`keygen` needs no config. `txt` reads `--config` TOML, default `tendns.toml`, separate
from Shoes YAML and needing no `[[upstreams]]`. `valid_for` defaults to `"24h"`.

```toml
# tendns.toml
valid_for = "24h"

[[discovery]]
domain = "home.example.com"
key = "PASTE_OUTPUT_OF_TENDNS_KEYGEN"
```

`domain` and `key` must match Shoes' `global_settings.tendns` entry.

Publish `nas.home.example.com` and `web.home.example.com` together:

```bash
tendns --config tendns.toml txt --name home.example.com --entry nas:A:192.0.2.10 --entry web:A:192.0.2.11
```

Stdout is only the `td1.` value. Publish it as a TXT record at `home.example.com`, which
is `--name`. Each `--entry LABEL:TYPE:VALUE` adds an entry under that owner, with `A`,
`AAAA` or `CNAME` as type and `@` as the label for the owner itself.

One value holds the complete list of names for its owner. Running again for only `web` and
replacing the old value drops `nas`, so include every wanted name. Replace or remove the
old `td1.` TXT rather than adding beside it: an unreadable value fails lookups.

Publish a fresh value before `valid_for` ends, 24 hours by default, since Shoes never renews
it. See the [tendns repository](https://github.com/cfal/tendns) for `--subdomain`,
`cloudflare-set` and size limits.

## Fields

| Field | Default | Rules (`global_settings.tendns` rejects unknown fields) |
| --- | --- | --- |
| `discovery` | `[]` | List of `{domain, key}`. `discovery` and `hex_zones` cannot both be empty. |
| `discovery[].domain` | Required | ASCII domain with Punycode for international names. Labels use 1–63 ASCII letters, digits or hyphens without leading or trailing hyphens. Lowercased, one trailing dot removed. Duplicates rejected. Nesting allowed, most specific wins. |
| `discovery[].key` | Required | 32-byte key as 43-character unpadded base64url from `tendns keygen`. |
| `hex_zones` | `[]` | Hex IPv4 suffixes in the same domain syntax, no key. Must not overlap each other or a discovery domain. |

Omit `tendns` or set `tendns: null` to disable, while empty `tendns: {}` is rejected.
Debug output shows `[redacted]` and errors never include key values.

Limits are constants: caching lasts at most 60 seconds and never past expiry, each
resolver caches 1,024 owners, and one lookup takes at most 10 seconds, with shorter
caller timeouts winning. Expiry uses Shoes' clock plus [NTP](/config/global-settings/#ntp).

## Covered lookups

Order is static `hosts`, then Fake IP, then private names, then ordinary DNS. Fake IP
applies only to intercepted queries: it answers A and AAAA, and suppresses HTTPS and SVCB
when `https_records` says so. A connection to a fake IP first gets its hostname back, and
that name then goes through static `hosts`, private names and ordinary DNS.

A connection uses the `ip_strategy` of the group's first server, the system resolver
including `system` returns both families IPv4-first, and a proxy gets one address.

- Destinations resolved by Shoes, IP rules, WireGuard-tunnel targets and intercepted DNS.
- Proxied destinations and later proxy hops: proxies get an IP, not the private name,
  while rules and TLS names keep the hostname.
- WireGuard peer hostnames, direct-mode stale-handshake refreshes, and ACME directory or
  endpoint hostnames from `directory_url`.

Which server is asked for TXT records depends on the lookup:

- Destinations, IP rules and intercepted DNS use the listener's `dns` or `default_dns`,
  so with `tls://1.1.1.1` their TXT queries go to 1.1.1.1 over TLS.
- WireGuard peers, ACME, URL tests and DNS server hostnames without `bootstrap_url` ask
  the system's DNS servers instead, not that encrypted upstream. With a managed Linux TUN
  (`auto_route`), they ask its `bootstrap_dns` servers.
- Rule downloads use their own download `bootstrap_url`.

Matching ignores case and one trailing dot. Only malformed names are refused while
tendns is on: empty labels like `a..b`, backslashes, or characters that cannot form a
hostname. Names like `-edge.lan` and `_service.example.com` outside private domains work.

Listener `address` hostnames, `clash_api_address` and `global_settings.ntp.server` reject
private names at validation with an error naming the setting. Use literal IPs like
`0.0.0.0` to bind. NTP is refused because publications need a correct clock.

## What happens when a lookup fails

Once queries pass static `hosts` and Fake IP and reach tendns, private names never fall
back to ordinary DNS even if public A/AAAA exists. They never reach a proxy for lookup either.

| Situation | Connection or local address lookup | Intercepted DNS query |
| --- | --- | --- |
| Name not published | Fails: "private name does not exist" | `NXDOMAIN` |
| Published, but not for the requested address family | Fails: "name has no addresses for the requested family" | Empty answer (`NOERROR` / NODATA) |
| A publication Shoes must read is expired, forged or made with another key | Fails with the reason | `SERVFAIL` plus a warning log |
| The DNS server is unreachable, too slow or returns `SERVFAIL` | Fails | `SERVFAIL` plus a warning log |

One expired or unreadable `td1.` value blocks every valid publication beside it, so
replace old values. Default logging is `error`, which hides the intercepted-DNS warning.
Use `RUST_LOG=warn` or a more verbose log level to display these warnings.

## Limits

- Keep each TXT owner to at most 16 TXT records of any kind, including ordinary TXT.
- If WireGuard peers, a DNS server hostname or the first rule download use a private
  name before first NTP sync, an expired publication or wrong clock stops startup.
- Point `dns.servers` and `bootstrap_url` at ordinary servers that return TXT, not another
  tendns server for the same domain, which hides `td1.`. The system's DNS servers need the
  same, because WireGuard, ACME and URL tests use them.
- One reply over plain `udp://` holds just under 60 IPv4 addresses with eight-letter labels
  and a short domain, and fewer with longer labels or other TXT records. Shoes retries over
  TCP only if `tcp://` is listed for the same server, so prefer `tls://` or `https://`.
- On Android and iOS, set `default_dns.servers` or `dns.servers` for ordinary lookups.
  Names in `discovery` domains do not work there for WireGuard peers, ACME or DNS server
  hostnames without an explicit IP-based `bootstrap_url`, but hex-zone names do work.
- Upstream DNS sees the private domain and mistyped or direct labels, and hex labels
  reveal IPv4. Full names stay in TLS SNI, HTTP `Host`, logs, the Clash API and `state_file`.
- A later proxy's private hostname can still be read by the proxy before it in the TLS
  server name or HTTP host sent onward. Set [`sni_hostname`](/protocols/tls/) in TLS,
  [`host`](/protocols/xhttp/) in plain XHTTP or [`matching_headers.Host`](/protocols/websocket/)
  in plain WebSocket to avoid this.
- Shoes never looks up sniffed names, using them only for hostname rules. Xray on other
  proxies with `sniffing.destOverride` replaces the address with the name and looks it up,
  which fails for private names. Turn sniffing off there, or set `routeOnly` with
  `domainStrategy: AsIs`, for private destinations and later proxy hops.
- Use full names. A search list with your private domain can expand `nas` to
  `nas.home.example.com` in ordinary DNS outside Shoes.
- Anyone with the key can publish. Configure `tendns` only on an exit server to let
  clients send names through the tunnel, and restrict exit [rules](/routing/rules/).
- A public CNAME from outside into a private name is followed by DNS outside tendns,
  so look up the private name directly to use your publication.
