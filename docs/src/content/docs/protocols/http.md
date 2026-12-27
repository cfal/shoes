---
title: "HTTP"
description: shoes http configuration.
---

**Complete example:** [http_proxy_basic.yaml](/examples/http_proxy_basic/). Adapt addresses and secrets before deployment.

The field sketches below contain placeholders, not runnable values. Use a complete example when configuring a deployment.

## Server

```yaml
protocol:
  type: http
  username: string?            # Optional authentication
  password: string?
```

Accepts HTTP/1.0 and HTTP/1.1 CONNECT and absolute-form forwarding, plus
multiplexed TCP CONNECT over HTTP/2. H2 is detected from its connection preface;
cleartext H2 requires prior knowledge, not HTTP Upgrade. Authentication applies
independently to every H2 stream. A successful CONNECT response is sent only
after the destination connects.

H2 connections with no active tunnels close after 60 seconds; PINGs and rejected
authentication attempts do not extend that interval. Missing credentials receive
a 407 challenge. Incorrect credentials also begin connection shutdown, preventing
repeated password guesses on one carrier.

For HTTPS proxying, wrap HTTP in a TLS server and explicitly configure
`alpn_protocols: [h2, http/1.1]` on its TLS target. HTTP does not change the
parent layer's ALPN defaults. H2 GET/POST forwarding, extended CONNECT,
CONNECT-UDP, and HTTP/3 are not supported. This is standard HTTP proxying, not
NaiveProxy or XHTTP.


## Client

```yaml
protocol:
  type: http
  username: string?
  password: string?
  http_version: h1             # h1 (default) or h2
  resolve_hostname: false      # Resolve destinations locally before CONNECT
```

Both versions establish TCP CONNECT tunnels. H1 opens one connection per tunnel.
H2 can share a connection across concurrent tunnels when the proxy is the only
hop, the chain includes XHTTP, H2MUX, NaiveProxy or AnyTLS, or its first hop is
Hysteria2 or TUIC. Other ordinary multihop chains open a fresh connection for
each tunnel. Reuse also works through ShadowTLS and WebSocket. Each H2 proxy caches up to 16 sessions, one per
selected route. Concurrent first requests share one connection, and another
one opens when the proxy accepts no more tunnels on it. A submitted CONNECT is never
replayed, and there is no automatic version fallback.

A paused tunnel can hold up to 1 MiB in memory without slowing other tunnels. A
connection that stops answering is noticed after about 45 seconds and no longer
used for new tunnels; open tunnels are left alone.

For H2 over TLS, set `http_version: h2` here and `alpn_protocols: [h2]` on
the enclosing TLS client. The handshake must negotiate `h2`. Omitted or explicit
`http_version: h1` preserves legacy behavior: it sends HTTP/1.1 without checking
the negotiated ALPN. Set `alpn_protocols: [http/1.1]` on the enclosing TLS client
when the peer requires ALPN to match the HTTP version. Cleartext H2 uses prior
knowledge. See [examples/http2-proxy.yaml](/examples/http2-proxy/).
