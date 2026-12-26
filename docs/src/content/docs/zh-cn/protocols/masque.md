---
title: "Cloudflare WARP MASQUE"
description: 使用已注册的 WARP 设备通过 HTTP/3 或 HTTP/2 转发 TCP 和 UDP 流量。
---

在 Unix 上，将 `masque` 客户端用作代理链的第一跳。Shoes 按需建立连接，多个流共享同一条连接。默认模式使用 Cloudflare 的 `cf-connect-ip` 协议和用户空间 IP 协议栈，无需系统 TUN 接口。

## 客户端

请将示例地址和两个密钥占位符替换为**同一台已注册设备**的值。请妥善保管配置文件。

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

`network` 默认为 `h3`（QUIC，使用 UDP）。如需通过 TCP 和 TLS 1.3 连接，请设为 `h2`（HTTP/2）。所有模式都使用 `address` 指定的端口，不会自动切换协议。

如果已有 [usque](https://github.com/Diniboy1123/usque) 注册信息，请将 `endpoint_v4` 或用方括号括起的 `endpoint_v6` 与所选协议的端口组合为 `address`。原样复制 `private_key`，将 `endpoint_pub_key` 解码后的多行 PEM 填入 `peer_public_key`，并在 `addresses` 中列出分配的 `ipv4` 和/或 `ipv6` 地址。Shoes 使用固定的公钥验证对端身份。上例中的 SNI 是默认值。

`uri` 指定 CONNECT-IP 请求的 HTTPS URI，默认为 `https://cloudflareaccess.com/`，不改变实际连接的 `address` 或 TLS 的 `sni`。HTTP/3 允许路径和查询参数。HTTP/2 只发送主机和端口（默认 443），因此只接受 HTTPS 源地址。不能包含用户信息、片段或模板变量。

HTTP/3 的 `congestion_controller` 可选 `cubic`（Quinn 默认值）、`new_reno` 或 `bbr`。可选的 `cwnd` 以外层数据包数设置初始拥塞窗口（2 到 1024），省略时使用控制器默认值。HTTP/2 不接受这两个选项。Quinn 不支持配置 BBR 档位。

`mtu` 指隧道内 IP 包的最大字节数，默认 1280。HTTP/3 允许 1280 到 1400，HTTP/2 允许 1280 到 1500。HTTP/3 要求 QUIC 数据报容量至少比 MTU 多两个字节。如果路径容量不足，请调低 MTU。

`address` 也可以是域名和端口（例如 `warp.example.net:443`）。每次建立或重建隧道时，Shoes 都会在隧道外解析端点，并在建立连接的时限内依次尝试返回的地址。

`handshake_timeout_secs` 设置建立连接的总时限（正整数秒，默认 15），包含端点解析、前置代理连接、握手和 CONNECT 请求。端点解析最多用时 5 秒。在 `h3-l4proxy` 模式下，每个 CONNECT 请求都有独立的时限。

默认使用配置的解析器。启用 Linux 托管 TUN 后，Shoes 使用 `bootstrap_dns` 解析端点的公共域名，私有域名仍由本地解析器处理。现有连接需要重连。

如需通过其他代理连接 WARP，请将 MASQUE 放在主链首跳，并通过 `protocol.peer_client_chain` 指定前置代理。例如，`peer_client_chain: "relay"` 选择名为 `relay` 的客户端组。也支持内联链和代理池。HTTP/3 需要 UDP，HTTP/2 需要 TCP。使用 h3 时，前置代理必须支持至少 1350 字节的 UDP 载荷，且载荷上限不能低于隧道 MTU 加 52 字节。Shoes 拒绝循环引用，代理连接失败时不会回退到直连。使用此选项时，请在前置链的首跳设置 `bind_interface`。

在 Linux、Android 和 Fuchsia 上，可以在与 `address` 同级的位置设置 `bind_interface`，将外层 UDP（两种 HTTP/3 模式）或 TCP（h2）套接字绑定到指定的网络接口。请勿选择托管的 TUN 接口。

可选的 `protocol.dns` 是非空的 DNS 服务器 IP 列表，至少一个服务器的地址族必须与分配的地址匹配。Shoes 通过隧道向端口 53 发送 A 和/或 AAAA 查询，UDP 响应被截断时改用 TCP，失败时尝试下一台服务器。结果按 TTL 缓存。失败时不会回退到普通解析器。省略 `dns` 时使用 Shoes 配置的解析器。

此设置只影响 MASQUE 直接连接的域名（包括下一跳）。按 IP 匹配的路由规则可能在选中客户端之前就在隧道外解析域名。要避免此类查询，请优先使用域名规则或直接匹配所有流量。纯 IP 目标不会触发查询。客户端不负责设备注册。

## 仅代理 TCP

在上例中设置 `network: h3-l4proxy`，并删除 `addresses`、`dns`、`mtu`、`uri` 和示例中的 `sni`。此模式默认使用 `consumer-masque-proxy.cloudflareclient.com` 作为 SNI，仍需设备私钥和对端公钥。

每条 TCP 连接在共享的 QUIC 连接上使用独立的 HTTP/3 CONNECT 流。Cloudflare 会拒绝包含主机名的此类请求，因此 Shoes 使用配置的解析器在 WARP 之外解析目标，再将 IP 地址和端口交给代理。此模式不建立 IP 隧道，不支持 UDP 目标，也不接受隧道专用选项。若配置了 `peer_client_chain`，它仍须支持 UDP，且至少能传送 1200 字节的 UDP 载荷。
