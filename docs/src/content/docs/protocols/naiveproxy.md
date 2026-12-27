---
title: "NaiveProxy"
description: shoes naiveproxy configuration.
---

**Complete example:** [naiveproxy.yaml](/examples/naiveproxy/). Adapt addresses and secrets before deployment.

The field sketches below contain placeholders, not runnable values. Use a complete example when configuring a deployment.

## Server

```yaml
protocol:
  type: naiveproxy             # Aliases: naive
  users:                       # One or more users
    - name: string?            # Optional display name
      username: string         # Basic Auth username
      password: string         # Basic Auth password
  padding: true                # Default: true (enables padding protocol)
  udp_enabled: true            # Default: true (enables UDP over TCP)
  fallback: string?            # Optional path to serve static files for probe resistance
```

NaiveProxy implements HTTP/2 CONNECT with padding for censorship resistance. Should be used within TLS with `alpn_protocols: ["h2"]`.


## Client

```yaml
protocol:
  type: naiveproxy             # Aliases: naive
  username: string             # Basic Auth username
  password: string             # Basic Auth password
  padding: true                # Default: true (enables padding protocol)
```

Tunnels through the same proxy path share one connection, including concurrent
first requests. When the server accepts no more tunnels on it, a new one waits up to
five seconds for another to close and then opens a second connection. Shoes keeps up
to 16 connections for reuse, one per path.

A paused tunnel can hold up to 1 MiB in memory without slowing other tunnels. A
connection that stops answering is noticed after about 45 seconds and no longer
used for new tunnels; open tunnels are left alone.

The server can still end a quiet tunnel: Caddy v2.11.7 does so after one minute
without uploaded data by default.
