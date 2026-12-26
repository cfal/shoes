---
title: "Cloudflare WARP MASQUE"
description: Route TCP and UDP through an enrolled WARP device over HTTP/3 or HTTP/2.
---

On Unix, use a `masque` client as the first hop of a chain. Shoes opens a
connection on demand and shares it across flows. By default, it uses
Cloudflare's `cf-connect-ip` protocol and the userspace IP stack. No system
TUN interface is needed.

## Client

Replace the example addresses and both key placeholders with values from
the **same enrolled device**. Keep the configuration private.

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

`network` defaults to `h3` (QUIC over UDP). Set it to `h2` for HTTP/2 over TCP
with TLS 1.3. All modes use the port in `address`. Shoes never switches
transports automatically.

For an existing [usque](https://github.com/Diniboy1123/usque) enrollment,
use `endpoint_v4` or bracketed `endpoint_v6` with the selected transport’s port for
`address`. Copy `private_key` unchanged, put the decoded multiline PEM
from `endpoint_pub_key` in `peer_public_key`, and list the assigned
`ipv4` and/or `ipv6` in `addresses`. Shoes authenticates the peer by its
pinned public key. The SNI shown above is the default.

`mtu` is the maximum inner IP packet size in bytes (default 1280). The range
is 1280 to 1400 for HTTP/3 and 1280 to 1500 for HTTP/2. HTTP/3 needs a QUIC
datagram at least two bytes larger. Lower the MTU if the path cannot carry it.

`uri` sets the HTTPS URI for CONNECT-IP (default `https://cloudflareaccess.com/`).
It leaves the dial address and TLS SNI unchanged. HTTP/3 accepts a path and
query. HTTP/2 sends only the host and port (default 443), so use an HTTPS
origin. Credentials, fragments and URI templates are rejected.

For HTTP/3, set `congestion_controller` to `cubic` (Quinn's default),
`new_reno` or `bbr`. Optional `cwnd` sets the initial congestion window in
outer packets (2 to 1024). Omit it for the controller's default. HTTP/2
rejects both options. Quinn has no configurable BBR profiles.

`address` also accepts a hostname and port such as `warp.example.net:443`.
On each new tunnel, including reconnects, Shoes resolves the endpoint outside
the tunnel and tries the returned addresses within the setup timeout.

`handshake_timeout_secs` sets the setup timeout in whole seconds (positive,
default 15). It covers endpoint lookup, the carrier, the handshake and CONNECT.
Endpoint lookup has a separate five-second cap. In `h3-l4proxy` mode each
CONNECT has its own setup timeout.

Shoes uses its configured resolver by default. With managed Linux TUN, it uses
`bootstrap_dns` for public endpoint names and keeps private names with the
local resolver. Existing flows must reconnect.

To reach WARP through another proxy, keep MASQUE first in the main chain
and put the preceding hops in `protocol.peer_client_chain`. For example,
`peer_client_chain: "relay"` selects the client group named `relay`. Inline
chains and pools work too. HTTP/3 needs UDP support and HTTP/2 needs TCP.
For h3, the carrier must pass UDP payloads of at least 1350 bytes or the
tunnel MTU plus 52 bytes, whichever is larger.
Shoes rejects cycles and never retries a failed carrier directly. Set
`bind_interface` on the carrier's first hop when using this option.

On Linux, Android and Fuchsia, set `bind_interface` alongside `address` to
bind the outer UDP (both HTTP/3 modes) or TCP (h2) socket to a network interface. Choose an
interface other than the managed TUN device.

Optional `protocol.dns` takes a nonempty list of DNS server IPs. At least one
must match an assigned address family. Shoes queries A and/or AAAA according
to the assigned families over UDP port 53 inside the tunnel, retries truncated
responses over TCP, tries the next server on failure and caches answers for
their TTL. Failed lookups never fall back to the normal resolver. Omit `dns`
to use the configured Shoes resolver.

This applies to names dialed directly by MASQUE, including a next proxy hop.
IP-based routing rules can trigger an earlier lookup outside the tunnel before
client selection. Match by domain or use a catch-all rule first to avoid it.
IP-only targets skip DNS. Shoes does not enroll devices.

## TCP-only proxy

Set `network: h3-l4proxy` and remove `addresses`, `dns`, `mtu`, `uri` and the example
`sni` above. The default SNI for this mode is
`consumer-masque-proxy.cloudflareclient.com`. Keep the device private key and the pinned peer public key.

Each TCP connection uses its own HTTP/3 CONNECT stream on a shared QUIC
connection. Cloudflare rejects hostnames in these requests, so Shoes resolves
the destination with its configured resolver, outside WARP, and sends the IP
address and port. This mode has no IP tunnel, rejects tunnel
options and cannot carry UDP destinations. A `peer_client_chain` still needs
UDP for QUIC, with room for at least 1200 bytes per UDP payload.
