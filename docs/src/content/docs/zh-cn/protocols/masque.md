---
title: "Cloudflare WARP MASQUE"
description: 使用已注册的 WARP 设备通过 HTTP/3 转发 TCP 和 UDP 流量。
---

在 Unix 上，将 `masque` 客户端用作代理链的第一跳。Shoes 按需建立 QUIC 连接，多个流共享同一条隧道。它使用 Cloudflare 的 `cf-connect-ip` 协议和用户空间 IP 协议栈，无需系统 TUN 接口。

## 客户端

请将示例地址和两个密钥占位符替换为**同一台已注册设备**的值。请妥善保管配置文件。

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

如果已有 [usque](https://github.com/Diniboy1123/usque) 注册信息，请将 `endpoint_v4` 或用方括号括起的 `endpoint_v6` 与 UDP 端口组合为 `address`。原样复制 `private_key`，将 `endpoint_pub_key` 解码后的多行 PEM 填入 `peer_public_key`，并在 `addresses` 中列出分配的 `ipv4` 和/或 `ipv6` 地址。Shoes 使用固定的公钥验证对端身份。上例中的 SNI 是默认值。仅支持 1280 的 MTU。

Shoes 在建立连接前使用配置的解析器解析目标域名。只能访问已分配地址的相应地址族。隧道断开后，下次拨号时将重新建立隧道。现有连接需要重连。客户端不负责设备注册，也不支持回退到 HTTP/2。
