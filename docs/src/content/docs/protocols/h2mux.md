---
title: "H2MUX"
description: shoes h2mux configuration.
---

**Complete example:** [h2mux_client.yaml](/examples/h2mux_client/). Adapt addresses and secrets before deployment.

## Client

H2MUX carries many TCP and UDP streams over a few connections to the proxy server, which saves a handshake for each stream. It is compatible with sing-box and available for VMess, VLESS, and Trojan clients.

Use `h2mux: {}` to enable H2MUX with its defaults. Omitting the field or leaving `h2mux:` empty keeps H2MUX disabled.

```yaml
h2mux:
  max_connections: 4           # Maximum connections (default: 4)
  min_streams: 4               # Streams on each connection before opening another (default: 4)
  padding: false               # Enable padding for traffic obfuscation (default: false)
```

A new stream takes the connection with the fewest streams. Shoes opens another connection when that one already has `min_streams` streams and there are fewer than `max_connections` connections. With the defaults, 16 concurrent streams use four connections, and further streams are spread over the same four.

To limit the streams on each connection instead of the number of connections, set only `max_streams`:

```yaml
h2mux:
  max_streams: 8               # Maximum streams on each connection, 0 = unset (default: 0)
```

- A positive `max_streams` cannot be combined with `max_connections` or `min_streams`. `max_connections` must be at least 1.
- Shoes opens connections beyond `max_connections` when the server accepts no more streams on the existing ones.
- An idle connection closes after 25 seconds.
- The limits apply separately to the connections of each rule and each DNS group that uses the client, even when they name the same client group, and to each path leading to it through a [proxy chain](/routing/chains/).
- Streams on one connection share its bandwidth, and they all end if it fails. Raise `max_connections` to spread them further.

**Server support:** H2MUX is auto-detected on servers. No configuration needed.
