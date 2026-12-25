---
title: "H2MUX"
description: shoes h2mux configuration.
---

**Complete example:** [h2mux_client.yaml](/examples/h2mux_client/). Adapt addresses and secrets before deployment.

## Client

Shoes opens one stream per H2MUX client session. H2MUX is compatible with sing-box and available for VMess, VLESS, and Trojan clients.

Use `h2mux: {}` to enable H2MUX with its defaults. Omitting the field or leaving `h2mux:` empty keeps H2MUX disabled.

```yaml
h2mux:
  padding: false               # Enable padding for traffic obfuscation (default: false)
```

**Server support:** H2MUX is auto-detected on servers. No configuration needed.
