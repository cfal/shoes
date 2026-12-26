---
title: "Cloudflare WARP MASQUE"
description: Route TCP and UDP through an enrolled WARP device over HTTP/3.
---

On Unix, use a `masque` client as the first hop of a chain. Shoes opens a
QUIC connection on demand and shares the tunnel across flows. It uses
Cloudflare's `cf-connect-ip` protocol and the userspace IP stack. No system
TUN interface is needed.

## Client

Replace the example addresses and both key placeholders with values from
the **same enrolled device**. Keep the configuration private.

```yaml
address: "192.0.2.10:443"
protocol:
  type: masque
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
```

For an existing [usque](https://github.com/Diniboy1123/usque) enrollment,
use `endpoint_v4` or bracketed `endpoint_v6` with the UDP port for
`address`. Copy `private_key` unchanged, put the decoded multiline PEM
from `endpoint_pub_key` in `peer_public_key`, and list the assigned
`ipv4` and/or `ipv6` in `addresses`. Shoes authenticates the peer by its
pinned public key. The SNI shown above is the default. The only supported MTU is 1280.

Shoes resolves destination names with its configured resolver before
opening the flow. Only destinations with an assigned address family can
be reached. A disconnected tunnel is reopened on the next dial. Existing
flows must reconnect. Enrollment and HTTP/2 fallback are outside this client.
