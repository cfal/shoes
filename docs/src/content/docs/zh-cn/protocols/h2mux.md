---
title: "H2MUX"
description: "shoes h2mux 配置。"
---

**完整示例：** [h2mux_client.yaml](/zh-cn/examples/h2mux_client/)。在部署之前调整地址和机密。

<a id="client"></a>
## 客户端

H2MUX 通过少量到代理服务器的连接承载多个 TCP 和 UDP 流，省去每个流单独握手的开销。它与 sing-box 兼容，适用于 VMess、VLESS 和 Trojan 客户端协议。

使用 `h2mux: {}` 按默认设置启用 H2MUX。省略该字段或将 `h2mux:` 留空时，H2MUX 保持关闭。

```yaml
h2mux:
  max_connections: 4           # Maximum connections (default: 4)
  min_streams: 4               # Streams on each connection before opening another (default: 4)
  padding: false               # Enable padding for traffic obfuscation (default: false)
```

新的流使用当前流数最少的连接。当该连接已有 `min_streams` 个流，且连接数少于 `max_connections` 时，Shoes 会再打开一个连接。使用默认设置时，16 个并发流使用四个连接，更多的流继续分布在这四个连接上。

如需限制每个连接的流数而不是连接数，请只设置 `max_streams`：

```yaml
h2mux:
  max_streams: 8               # Maximum streams on each connection, 0 = unset (default: 0)
```

- 大于 0 的 `max_streams` 不能与 `max_connections` 或 `min_streams` 同时使用。`max_connections` 至少为 1。
- 当服务器不再接受现有连接上的新流时，Shoes 会打开超出 `max_connections` 的连接。
- 空闲连接在 25 秒后关闭。
- 这些限制适用于每个客户端实例，以及经由[代理链](/zh-cn/routing/chains/)通向该实例的每条路径。即使规则和 DNS 服务器指定同一个客户端组，它们也可能使用各自独立的连接。
- 同一连接上的流共享带宽，连接失败时这些流会全部中断。提高 `max_connections` 可使流更加分散。

**服务器支持：** H2MUX 在服务器上自动检测。无需配置。
