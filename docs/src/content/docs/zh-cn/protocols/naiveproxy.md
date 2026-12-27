---
title: "NaiveProxy"
description: "shoes naiveproxy 配置。"
---

**完整示例：** [naiveproxy.yaml](/zh-cn/examples/naiveproxy/)。在部署之前调整地址和机密。

下面的字段草图包含占位符，而不是可运行的值。配置部署时使用完整的示例。

<a id="server"></a>
## 服务端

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

NaiveProxy 实现 HTTP/2 CONNECT，并带有填充以抵抗审查。应在 TLS 内与 `alpn_protocols: ["h2"]` 一起使用。


<a id="client"></a>
## 客户端

```yaml
protocol:
  type: naiveproxy             # Aliases: naive
  username: string             # Basic Auth username
  password: string             # Basic Auth password
  padding: true                # Default: true (enables padding protocol)
```

经过同一代理路径的隧道共享一个连接，并发首次请求也是如此。服务器在该连接上不再接受更多隧道时，新隧道最多等待五秒让其他隧道关闭，然后打开第二个连接。Shoes 最多保留 16 个可复用连接，每条路径一个。

暂停的隧道最多可占用 1 MiB 内存，而不会拖慢其他隧道。连接停止响应后约 45 秒会被发现，不再用于新隧道，现有隧道不受影响。

服务器仍可能结束安静的隧道：Caddy v2.11.7 默认在一分钟没有上传数据后结束隧道。
