---
title: "TLS"
description: "TLS 监听器、客户端包装器和基于 SNI 的目标。"
---

**完整示例：** [https.yaml](/zh-cn/examples/https/)。在部署之前调整地址和机密。

REALITY 和 ShadowTLS 服务器目标在此 TLS 监听器内配置；它们的出站设置位于 [REALITY](/zh-cn/protocols/reality/) 和 [ShadowTLS](/zh-cn/protocols/shadowtls/) 页面。请参阅 [TLS 密钥交换](/zh-cn/security/tls-key-exchange/) 了解受支持的组。

下面的字段草图包含占位符，而不是可运行的值。配置部署时使用完整的示例。

<a id="server"></a>
## 服务端

```yaml
protocol:
  type: tls

  # Standard TLS targets (by SNI)
  tls_targets:                 # Aliases: sni_targets, targets
    "example.com":
      cert: string             # Certificate (path or named PEM)
      key: string              # Private key (path or named PEM)
      alpn_protocols: [string] # Optional ALPN
      client_ca_certs: [string] # Optional client CA certs
      client_fingerprints: [string] # Optional client cert fingerprints
      vision: false            # Enable Vision (requires VLESS inner protocol)
      key_exchange_groups: [X25519MLKEM768] # Optional; see TLS key exchange
      protocol: ServerProxyConfig
      override_rules: [RuleConfig] # Optional rule override

  # Default TLS target (for unmatched/no SNI)
  default_tls_target:          # Aliases: default_target
    cert: string
    key: string
    # ... same fields as tls_targets

  # Reality targets (by SNI)
  reality_targets:
    "www.cloudflare.com":
      private_key: string      # X25519 private key (base64url)
      mldsa65_seed: string?     # Optional 32-byte ML-DSA-65 seed (unpadded base64url)
      short_ids: [string]      # Valid client IDs (hex, 0-16 chars)
      dest: string             # Fallback destination (e.g., "example.com:443")
      dest_client_chain: ClientChain?  # Optional proxy chain for reaching dest
      max_time_diff: 60000     # Max timestamp diff in ms (default: 60000)
      min_client_version: [1, 8, 0]  # Optional [major, minor, patch]
      max_client_version: [2, 0, 0]  # Optional [major, minor, patch]
      cipher_suites: [string]  # Optional TLS 1.3 cipher suites
      vision: false            # Enable Vision (requires VLESS inner protocol)
      protocol: ServerProxyConfig
      override_rules: [RuleConfig]

  # ShadowTLS v3 targets (by SNI)
  shadowtls_targets:
    "example.com":
      password: string
      handshake:
        # Local handshake (with own certificate):
        cert: string
        key: string
        alpn_protocols: [string]
        client_ca_certs: [string]
        client_fingerprints: [string]
        # OR Remote handshake (proxy to real server):
        address: string        # e.g., "google.com:443"
        client_chain: ClientChain? # Optional proxy chain for handshake
      protocol: ServerProxyConfig
      override_rules: [RuleConfig]

  # Buffer size for TLS (optional, min 16384)
  tls_buffer_size: int
```


<a id="client"></a>
## 客户端

客户端 DNS 身份在证书验证和发送 SNI 前会移除一个末尾句点。
最后一个标签为十六进制数的名称（如 `example.0x1f`）无效；
`0x1f.example` 仍然有效。显式设置 `sni_hostname: null` 仍会关闭线路上的
SNI，但不会关闭对该跳身份的证书验证。REALITY/ShadowTLS 原始目标分派保持不变。

```yaml
protocol:
  type: tls
  verify: true                 # Default: true
  server_fingerprints: [string]
  sni_hostname: string
  alpn_protocols: [string]
  tls_buffer_size: int
  cert: string                 # Client certificate for mTLS
  key: string                  # Client key for mTLS
  vision: false                # Enable Vision (requires VLESS inner protocol)
  key_exchange_groups: [X25519MLKEM768] # Optional; see TLS key exchange
  protocol: ClientProxyConfig
```

配置 `verify: false`（无论是否配合 `server_fingerprints`）时，遗留 X.509 v1 与 v2 服务端证书在通过严格 DER 与无扩展校验后仍可完成握手签名校验；参见[证书来源](/zh-cn/security/certificates/)。
