---
title: "H2MUX"
description: shoes h2mux configuration.
---

**Complete example:** [h2mux_client.yaml](/examples/h2mux_client/). Adapt addresses and secrets before deployment.

## Client

H2MUX multiplexes multiple proxy streams over a single HTTP/2 connection, reducing connection overhead. Compatible with sing-box. Available for VMess, VLESS, and Trojan client protocols.

Use `h2mux: {}` to enable H2MUX with its defaults. Omitting the field or leaving `h2mux:` empty keeps H2MUX disabled.

```yaml
h2mux:
  padding: false               # Enable padding for traffic obfuscation (default: false)
```

**Server support:** H2MUX is auto-detected on servers. No configuration needed.
