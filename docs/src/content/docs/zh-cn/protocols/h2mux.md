---
title: "H2MUX"
description: "shoes h2mux 配置。"
---

**完整示例：** [h2mux_client.yaml](/zh-cn/examples/h2mux_client/)。在部署之前调整地址和机密。

<a id="client"></a>
## 客户端

Shoes 的每个 H2MUX 客户端会话只打开一个流。H2MUX 与 sing-box 兼容，适用于 VMess、VLESS 和 Trojan 客户端协议。

使用 `h2mux: {}` 按默认设置启用 H2MUX。省略该字段或将 `h2mux:` 留空时，H2MUX 保持关闭。

```yaml
h2mux:
  padding: false               # Enable padding for traffic obfuscation (default: false)
```

**服务器支持：** H2MUX 在服务器上自动检测。无需配置。
