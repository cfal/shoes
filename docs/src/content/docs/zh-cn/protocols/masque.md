---
title: "MASQUE"
description: 基于 HTTP/3 和 HTTP/2 的标准 RFC 9298/9484 MASQUE 客户端与服务端，以及 Cloudflare WARP 客户端。
---

**完整示例：** [masque_server.yaml](/zh-cn/examples/masque_server/) 和 [masque_client.yaml](/zh-cn/examples/masque_client/)。部署前请替换域名、证书和令牌。

MASQUE 客户端和服务端在 Linux、macOS、Windows、Android 和 iOS 上均可运行。Shoes 支持标准 RFC 9484 `connect-ip`（使用用户空间 IP 协议栈，无需 root 权限、系统 TUN 接口或修改主机路由）、RFC 9298 `connect-udp`、扩展 CONNECT `connect-tcp` 与传统 HTTP `CONNECT`、双协议复用代理模式（`h3-proxy` 和 `h2-proxy`），以及 Cloudflare WARP（`cf-connect-ip` 和 `h3-l4proxy`）。

在 HTTP/3 上，数据包模式（`h3`、`connect-udp` 和 `h3-proxy`）通过 QUIC 数据报发送数据包；当对端未宣告数据报支持或数据包超过当前 QUIC 数据报 MTU 时，会自动回退到 HTTP/3 CONNECT 流上的 RFC 9297 `DATAGRAM` 胶囊（capsule）。在 HTTP/2 上，数据包通过 HTTP/2 流上的 `DATAGRAM` 胶囊传输。

<a id="client"></a>
## 客户端

将 `masque` 客户端用作代理链的第一跳，不能嵌套在 TLS、Reality 或其他客户端协议中。请省略 `transport`、`tcp_settings` 和 `quic_settings`：`protocol.network` 会自动为 HTTP/3 模式选择 `udp`，为 HTTP/2 模式选择 `tcp`。

`address` 需要域名或单播 IP 及非零端口（例如 `proxy.example.com:443` 或 `[2001:db8::10]:443`）。Shoes 按需建立连接并在多个流之间共享，不会自动切换传输协议。

<a id="client-modes-network"></a>
### 客户端模式（`network`）

| `network` | 传输层 | 流量 | 协议 |
| --- | --- | --- | --- |
| `h3`（默认） | HTTP/3（QUIC/UDP） | TCP + UDP（IP 隧道） | RFC 9484 `connect-ip` 或 WARP `cf-connect-ip` |
| `h2` | HTTP/2（TLS/TCP） | TCP + UDP（IP 隧道） | RFC 9484 `connect-ip` 或 WARP `cf-connect-ip` |
| `h3-l4proxy` | HTTP/3（QUIC/UDP） | 仅 TCP | Cloudflare WARP 传统 HTTP/3 `CONNECT` |
| `connect-udp` | HTTP/3（QUIC/UDP） | 仅 UDP | RFC 9298 `connect-udp` |
| `h2-connect-udp` | HTTP/2（TLS/TCP） | 仅 UDP | RFC 9298 `connect-udp` |
| `connect-tcp` | HTTP/3（QUIC/UDP） | 仅 TCP | 传统 `CONNECT`（默认）或 `connect-tcp`（设置 `uri` 时） |
| `h2-connect-tcp` | HTTP/2（TLS/TCP） | 仅 TCP | 传统 `CONNECT`（默认）或 `connect-tcp`（设置 `uri` 时） |
| `h3-proxy` | HTTP/3（QUIC/UDP） | TCP + UDP | 共享 HTTP/3 会话：`connect-udp` + 传统 `CONNECT` 或 `connect-tcp` |
| `h2-proxy` | HTTP/2（TLS/TCP） | TCP + UDP | 共享 HTTP/2 会话：`connect-udp` + 传统 `CONNECT` 或 `connect-tcp` |

### 标准 MASQUE 客户端示例

以下本地 SOCKS5 监听器与下方[服务端](#server)中的 VPS 示例配套使用。在 `connect-ip` 模式下省略 `addresses` 时，服务端会通过 `ADDRESS_ASSIGN` 动态分配隧道地址。

```yaml
# Dynamic RFC 9484 connect-ip tunnel over HTTP/3
- address: "127.0.0.1:1080"
  protocol: {type: socks}
  rules:
    - conditions: {any_destination: true}
      client_chain:
        address: "proxy.example.com:443"
        protocol:
          type: masque
          network: h3
          protocol_mode: connect-ip
          bearer_token: replace-with-a-random-secret

# Dual multiplexed TCP + UDP proxy over HTTP/3
- address: "127.0.0.1:1081"
  protocol: {type: socks}
  rules:
    - conditions: {any_destination: true}
      client_chain:
        address: "proxy.example.com:443"
        protocol:
          type: masque
          network: h3-proxy
          bearer_token: replace-with-a-random-secret

# Dual multiplexed TCP + UDP proxy over HTTP/2
- address: "127.0.0.1:1082"
  protocol: {type: socks}
  rules:
    - conditions: {any_destination: true}
      client_chain:
        address: "proxy.example.com:443"
        protocol:
          type: masque
          network: h2-proxy
          bearer_token: replace-with-a-random-secret
```

### 客户端选项

#### 协议与 URI

- `network`：从上表选择 MASQUE 模式（默认 `h3`）。
- `protocol_mode`（别名 `connect_protocol`）：为 `h3` 和 `h2` 选择 IP 隧道协议。其他模式必须省略此字段，即使值为 `auto` 也不例外。
  - `auto`（默认）：同时设置了 `private_key` 和 `peer_public_key`，且 `uri` 不包含 `/.well-known/masque/ip/`、`{target}` 或 `{ipproto}` 时，使用 Cloudflare `cf-connect-ip`；否则使用标准 RFC 9484 `connect-ip`。
  - `cf-connect-ip`：强制使用 Cloudflare WARP 模式（需要 `private_key`、`peer_public_key` 和静态 `addresses`）。
  - `connect-ip`：强制使用标准 RFC 9484 `connect-ip`。
- `disable_capsule_context_id`：可选布尔值，控制 `DATAGRAM` 胶囊是否省略开头的 0 值 Context ID 变长整数。WARP `h2`（`cf-connect-ip`）模式下默认为 `true`，其他模式下默认为 `false`（RFC 9297、RFC 9298 和 RFC 9484 包含 Context ID `0`）。仅 IP 隧道、`h2-connect-udp` 和 `h2-proxy` 支持此选项。
- `uri`：可选的绝对 `https://` URI，不能包含用户信息（`@`）、片段（`#`）或未解析的模板变量。它不会改变实际连接的 `address` 或 TLS 的 `sni`。
  - 标准 `connect-ip`（`h3`、`h2`）：默认为 `https://<sni>/.well-known/masque/ip/*/*/`。支持 RFC 6570 变量 `{target}` 和 `{ipproto}`（会展开为 `*`），例如 `https://proxy.example.com/.well-known/masque/ip/{target}/{ipproto}/`。
  - WARP `cf-connect-ip`（`h3`、`h2`）：默认为 `https://cloudflareaccess.com/`。`h3` 允许路径和查询参数；`h2` 只发送权威部分（`host:port`，默认 `443`），因此只接受不含路径和查询参数的 HTTPS 源地址。不接受模板变量。
  - `connect-udp`、`h2-connect-udp`、`connect-tcp`、`h2-connect-tcp`：接受在路径或查询参数（不能在权威部分）中包含 `{target_host}` 和 `{target_port}` 的 RFC 6570 URI 模板，例如 `https://proxy.example.com/t/{target_host}?port={target_port}`。省略 `uri` 时，UDP 模式默认使用 `https://<sni>/.well-known/masque/udp/{target_host}/{target_port}/`，TCP 模式使用传统 HTTP `CONNECT`。在 `connect-tcp` 或 `h2-connect-tcp` 中设置 `uri` 会切换为扩展 CONNECT `connect-tcp`。
  - `h3-proxy`、`h2-proxy`：省略 `uri` 时，TCP 使用传统 `CONNECT`，UDP 使用 `https://<sni>/.well-known/masque/udp/{target_host}/{target_port}/`。如果设为不含路径和查询参数的 HTTPS 源地址（例如 `https://proxy.example.com:8443`），则会启用 `connect-tcp`（`/.well-known/masque/tcp/{target_host}/{target_port}/`）和 `connect-udp`（`/.well-known/masque/udp/{target_host}/{target_port}/`）。如果设为包含 `/.well-known/masque/udp/` 或 `/.well-known/masque/tcp/` 的模板，会自动推导出另一个协议的标准路径；其他包含 `{target_host}`/`{target_port}` 的自定义模板由两种协议共用（通过 `:protocol` 区分）。
  - `h3-l4proxy`：不使用 `uri`，设置时会被拒绝。

#### TLS、认证与请求头

- `sni`：TLS SNI 和证书验证主机名，也是省略 `uri` 时的默认 URI 权威部分。`h3-l4proxy` 默认为 `consumer-masque-proxy.cloudflareclient.com`，WARP 模式默认为 `consumer-masque.cloudflareclient.com`，其余模式默认使用 `address` 中的主机名。
- `verify`：是否使用系统 WebPKI 根证书或 `ca_certs` 验证服务端证书（默认 `true`）。在 WARP 模式下，`peer_public_key` 替代 WebPKI 名称校验。
- `ca_certs`：单个 PEM 字符串或自定义 CA 证书列表（内联 PEM 或[命名 PEM](/zh-cn/security/named-pems/) 引用），在 `verify: true` 时替代系统根证书。
- `server_fingerprints`：单个 SHA-256 十六进制叶证书指纹或指纹列表。即使 `verify: false` 也会强制校验；启用 `verify: true` 或 `peer_public_key` 时会作为附加校验条件。
- `cert` 和 `key`：用于标准 [mTLS](/zh-cn/security/mtls/) 的客户端证书和私钥（内联 PEM 或命名 PEM 引用）。必须成对提供，且不能与 `private_key` 同时使用。
- `private_key` 和 `peer_public_key`：Cloudflare WARP 凭据。`private_key` 为 Base64 编码的 SEC1 P-256 设备私钥；`peer_public_key` 为固定的服务端 EC 公钥（内联 PEM 或命名 PEM 引用）。
- `key_exchange_groups`：可选的 TLS 密钥交换组，参见 [TLS 密钥交换](/zh-cn/security/tls-key-exchange/)。
- `username` 和 `password`：通过 `Proxy-Authorization` 发送的 HTTP Basic 认证凭据。必须成对提供（`username` 不能包含 `:`），且不能与 `bearer_token` 同时使用。
- `bearer_token`：通过 `Proxy-Authorization` 发送的 HTTP Bearer 令牌。不能与 `username`/`password` 同时使用。
- `headers`：可选的附加 HTTP 请求头映射，会随 CONNECT 请求发送。拒绝伪头部和保留头部（`proxy-authorization`、`capsule-protocol`、`connection`、`proxy-connection`、`host`、`transfer-encoding`、`upgrade`、`keep-alive`、`te`、`trailer`、`content-length`、`cf-connect-proto`、`pq-enabled`）。`h3-l4proxy` 不接受自定义请求头、代理凭据和 `uri`。

#### IP 隧道专用选项（仅 `h3` 和 `h2`）

以下选项仅适用于 `h3` 和 `h2` IP 隧道，在其他模式下会被拒绝。

- `addresses`：可选的本地隧道 IP 列表（每个地址族最多一个 IPv4 和/或一个 IPv6；拒绝未指定、回环和组播地址）。WARP（`cf-connect-ip`）模式下必填。标准 `connect-ip` 模式下可选：省略 `addresses` 时通过 `ADDRESS_ASSIGN` 接收服务端动态分配的地址；指定 `addresses` 时通过 `ADDRESS_REQUEST` 请求静态地址。显式空列表（`[]`）会被拒绝。Shoes 在校验端点、隧道地址和 DNS 服务器时将 IPv4 映射的 IPv6 地址视为 IPv4。若代理拒绝所请求的地址，隧道建立失败。若代理随后撤销正在使用的地址，Shoes 会关闭隧道，并在下次连接时重新协商。
- `dns`：可选的非空 DNS 服务器 IP 列表，在隧道内通过 UDP 端口 53 查询。配置了 `addresses` 时，至少一个服务器必须与已分配的地址族匹配。Shoes 根据当前隧道的地址族查询 `A` 和/或 `AAAA` 记录，UDP 响应截断时改用 TCP，失败时切换下一台服务器，并按 TTL 缓存结果。查询失败不会回退到外部解析器，私有 [tendns](/zh-cn/dns/tendns/) 域名也不会经隧道 DNS 转发。省略 `dns` 时使用 Shoes 配置的解析器。注意按 IP 匹配的路由规则可能在选中客户端之前就在隧道外解析域名；优先使用域名规则或匹配全部流量的规则可避免外部查询。
- `mtu`：隧道内 IP 包的最大字节数（默认 `1280`）。`h3` 允许 `1280` 到 `1400`，`h2` 允许 `1280` 到 `1500`。在 `h3` 上，QUIC 数据报需要额外两个字节（四分之一流 ID 和 Context ID）。若 QUIC 路径 MTU 发现使数据报容量低于 `mtu`，Shoes 会动态降低内部协议栈 MTU；若容量低于 `1280`，则回退到 HTTP/3 CONNECT 流上的 `DATAGRAM` 胶囊（RFC 9297），直到路径容量恢复。用户空间 IP 协议栈还会响应内部 ICMP Echo 请求，并处理内部 PMTUD（ICMPv4 Fragmentation Needed 和 ICMPv6 Packet Too Big）。
- `resource_limits`：[与 TUN 相同的字段和约束](/zh-cn/config/tun/#resource-limits-and-device-framing)，但带有有界默认值：`tcp_buffer_size` 为 `131072`（128 KiB）、`tcp_memory_bytes` 为 128 MiB（iOS 上为 32 MiB）、`max_tcp_connections` 为 `256`、`max_udp_sessions` 为 `1024`、`max_udp_destinations` 为 `4096`、`max_udp_destinations_per_session` 为 `64`、`max_udp_queued_bytes` 为 8 MiB。

#### 传输、生命周期与代理链

- `congestion_controller`：仅适用于 HTTP/3（HTTP/2 拒绝此选项）。可选 `cubic`（Quinn 默认值）、`new_reno` 或 `bbr`。Quinn 不支持配置 BBR 档位。
- `cwnd`：仅适用于 HTTP/3（HTTP/2 拒绝此选项）。以外层数据包数量设置初始拥塞窗口（`2` 到 `1024`），省略时使用控制器默认值。
- `handshake_timeout_secs`：正整数秒（默认 `15`），涵盖端点解析（另设 5 秒上限）、前置代理连接、TLS/QUIC 握手和 CONNECT 建立。在按目标代理模式和 `h3-l4proxy` 模式下，每个 CONNECT 请求都有独立的建立时限。
- `keepalive_secs`：可选整数秒（默认 `15`），用于 HTTP/3 的 QUIC 保活和 `h2` IP 隧道的 HTTP/2 `PING` 保活。设为 `0` 可禁用保活。
- `idle_timeout_secs`：可选整数秒。对于 HTTP/3，覆盖 Quinn 的 QUIC 最大空闲超时（`0` 表示禁用）；对于 `h2` IP 隧道，在指定时长内无数据包活动时关闭空闲隧道（`0` 表示禁用）。HTTP/2 代理模式不接受 `idle_timeout_secs` 和 `keepalive_secs`。
- `connection_rotation_secs`：可选正整数秒（拒绝 `0`）。当前 HTTP/3 或 HTTP/2 会话存活达到该时长后，为新流建立新的底层会话；已有流继续在旧会话上运行直至结束。
- `peer_client_chain`：可选的前置代理链（命名客户端组、内联链或代理池），用于在保持 MASQUE 位于主链首跳的同时经由其他代理连接 MASQUE 端点。HTTP/3 模式要求前置链支持 UDP，HTTP/2 模式要求支持 TCP。使用 `h3` IP 隧道时，前置链必须支持至少 `mtu + 52` 字节的 UDP 载荷。其他 HTTP/3 模式至少需要 `1200` 字节。Shoes 拒绝循环引用，前置链失败时不会回退到直连。使用 `peer_client_chain` 时，请在前置链的首跳设置 `bind_interface`。
- `bind_interface`（位于客户端配置层级，与 `address` 同级）：在 Linux、macOS、Android 和 Fuchsia 上未配置 `peer_client_chain` 时，可将外层套接字绑定到指定网络接口。请勿选择托管的 TUN 接口。
- 端点解析：当 `address` 为域名时，Shoes 每次新建或重建会话都会在隧道外解析，并在 `handshake_timeout_secs` 内依次尝试返回的地址。启用 Linux 托管 TUN 后，公共端点域名使用 `bootstrap_dns` 解析，私有域名仍由本地解析器处理。

<a id="cloudflare-warp"></a>
## Cloudflare WARP

请将示例地址和两个密钥占位符替换为**同一台已注册设备**的值，并妥善保管配置文件。Shoes 不负责设备注册。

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

如果已有 [usque](https://github.com/Diniboy1123/usque) 注册信息，请将 `endpoint_v4` 或用方括号括起的 `endpoint_v6` 与所选协议的端口组合填入 `address`。原样复制 `private_key`，将 `endpoint_pub_key` 解码后的多行 PEM 填入 `peer_public_key`，并在 `addresses` 中列出分配的 `ipv4` 和/或 `ipv6` 地址。Shoes 使用固定的公钥验证对端身份。

将 `network: h2` 设为 HTTP/2（基于 TCP 的 TLS 1.3）即可通过 HTTP/2 使用 WARP。在 WARP `h2` 模式下，`disable_capsule_context_id` 默认为 `true`，且 `uri` 必须是不含路径和查询参数的 HTTPS 源地址。

### WARP 仅代理 TCP（`h3-l4proxy`）

在上例中设置 `network: h3-l4proxy`，并删除 `addresses`、`dns`、`mtu`、`uri` 以及示例中的 `sni`。`h3-l4proxy` 的默认 SNI 为 `consumer-masque-proxy.cloudflareclient.com`。请保留 `private_key` 和 `peer_public_key`。

每条 TCP 连接在共享的 QUIC 连接上使用独立的 HTTP/3 `CONNECT` 流。Cloudflare 会拒绝包含主机名的此类请求，因此 Shoes 使用配置的解析器在 WARP 之外解析目标，再将 IP 地址和端口交给代理。此模式不建立 IP 隧道，拒绝隧道专用选项，也不支持 UDP 目标。若配置了 `peer_client_chain`，它仍须支持 UDP 且每包载荷至少为 `1200` 字节。

<a id="server"></a>
## 服务端

**完整示例：** [masque_server.yaml](/zh-cn/examples/masque_server/)。

MASQUE 服务端（`protocol: { type: masque }`）支持所有平台（Linux、macOS、Windows、Android 和 iOS），其中 `connect_ip` 使用用户空间 IP 协议栈，无需系统 TUN 设备或 root 权限。服务端支持两种监听方式，可同时监听 UDP 443 和 TCP 443：

- **基于 QUIC 的 HTTP/3**：顶层监听器使用 `transport: quic`、`quic_settings` 和 `protocol: { type: masque }`。`quic_settings.alpn_protocols` 默认为 `[h3]`，拒绝其他值。
- **基于 TLS（或 Reality）的 HTTP/2**：在 TCP 监听器的 `protocol: { type: tls }` 中嵌套于 `tls_targets`、`default_tls_target` 或 `reality_targets`。在 `tls_targets` 和 `default_tls_target` 中，`alpn_protocols` 默认为 `[h2]`，拒绝其他值。

不支持明文 TCP 监听器（未嵌套 TLS 或 Reality 的 `transport: tcp`）。

服务端使用监听器的[路由规则](/zh-cn/routing/rules/)（或 TLS 目标的 `override_rules`）、`dns` 和 `sniff`（用于 TCP 目标）。在 HTTP/3 上，UDP 和 IP 数据包优先使用 QUIC 数据报，对端未启用数据报或单包超过数据报容量时自动回退到 CONNECT 流上的 `DATAGRAM` 胶囊；在 HTTP/2 上使用 `DATAGRAM` 胶囊。在 `connect_ip` 隧道内，用户空间协议栈会处理内部 ICMP Echo 和 PMTUD。

### VPS 服务端示例（HTTP/3 + HTTP/2）

```yaml
# HTTP/3 MASQUE server on UDP 443 (CONNECT-UDP, CONNECT-TCP, and CONNECT-IP)
- address: "0.0.0.0:443"
  transport: quic
  quic_settings:
    cert: cert.pem
    key: key.pem
    alpn_protocols: [h3]
  protocol:
    type: masque
    users:
      - name: laptop
        bearer_token: replace-with-a-random-secret
    connect_udp: true
    connect_tcp: true
    connect_ip: true
    ip_pool: ["10.77.0.0/24"]
    routes: ["0.0.0.0/0"]
    mtu: 1280
  rules:
    - conditions: {any_destination: true}
      client_chain: direct

# HTTP/2 MASQUE server on TCP 443 (TLS target)
- address: "0.0.0.0:443"
  transport: tcp
  protocol:
    type: tls
    tls_targets:
      proxy.example.com:
        cert: cert.pem
        key: key.pem
        alpn_protocols: [h2]
        protocol:
          type: masque
          users:
            - name: laptop
              bearer_token: replace-with-a-random-secret
          connect_udp: true
          connect_tcp: true
  rules:
    - conditions: {any_destination: true}
      client_chain: direct
```

### 服务端选项

| 字段 | 默认值 | 说明 |
| --- | --- | --- |
| `users` | 无 | 单个用户对象或用户列表（可选日志标识 `name`，以及用于 Basic 认证的 `username` 和 `password`，或用于 Bearer 认证的 `bearer_token`） |
| `connect_udp` | `true` | 启用 RFC 9298 `connect-udp` |
| `connect_tcp` | `true` | 启用传统 HTTP `CONNECT` 和扩展 CONNECT `connect-tcp` |
| `connect_ip` | `false` | 启用 RFC 9484 `connect-ip`（及 `cf-connect-ip`），使用用户空间 IP 协议栈；需要 `ip_pool` |
| `ip_pool` | 无 | `connect_ip` 客户端地址租约的单个 CIDR 或 CIDR 列表（`connect_ip: true` 时必填） |
| `routes` | 根据 `ip_pool` 推导 | 通过 `ROUTE_ADVERTISEMENT` 胶囊通告的单个 CIDR 或 CIDR 列表 |
| `mtu` | `1280` | `connect_ip` 的隧道内 IP MTU 字节数（`1280` 到 `1500`） |
| `resource_limits` | 有界默认值 | 每个 `connect_ip` 隧道的 [TUN 资源限制](/zh-cn/config/tun/#resource-limits-and-device-framing) |
| `udp_path_prefix` | `"/.well-known/masque/udp/"` | `connect-udp` 的路径前缀（`<prefix><target_host>/<target_port>/`） |
| `tcp_path_prefix` | `"/.well-known/masque/tcp/"` | `connect-tcp` 的路径前缀（`<prefix><target_host>/<target_port>/`） |
| `ip_path_prefix` | `"/.well-known/masque/ip/"` | `connect-ip` 的路径前缀（接受 `/` 或以此路径前缀开头的请求） |

- **认证与 mTLS：** 省略 `users` 时，除非配置了客户端证书认证，否则将允许**匿名访问**。将 MASQUE 服务端暴露到不受信任的网络前，请务必配置 `users` 和/或 mTLS。`users` 中的每个条目必须设置非空 `username`（不能含 `:`）和 `password`，或者设置非空可打印 ASCII 的 `bearer_token`。如需启用 mTLS，请在 `quic_settings`（HTTP/3）或 TLS 目标（HTTP/2）中配置 `client_ca_certs` 和/或 `client_fingerprints`；参见 [mTLS](/zh-cn/security/mtls/) 和[证书](/zh-cn/security/certificates/)。
- **`ip_pool` 与 `routes`：** `ip_pool` 需要互不重叠、非组播的 CIDR，且 IPv4 前缀长度不大于 `/30`，IPv6 不大于 `/126`。对每个地址池，Shoes 保留网络地址和第一个主机地址作为网关（IPv4 同时保留广播地址），通过 `ADDRESS_ASSIGN` 为每个客户端按已配置的地址族各分配一个可用地址，支持有效的 `ADDRESS_REQUEST` 胶囊；地址池耗尽时返回 `503 Service Unavailable`。省略 `routes` 时，Shoes 自动根据 `ip_pool` 包含的地址族通告 `0.0.0.0/0` 和/或 `::/0`。
- **路径前缀：** `udp_path_prefix`、`tcp_path_prefix` 和 `ip_path_prefix` 必须以 `/` 开头和结尾，且不能包含 `?` 或 `#`。
- **`resource_limits`：** 对每个 `connect_ip` 隧道应用与客户端相同的 [TUN 资源限制](/zh-cn/config/tun/#resource-limits-and-device-framing)与有界默认值（`tcp_memory_bytes`：128 MiB，iOS 为 32 MiB；`max_tcp_connections`：`256`；`max_udp_sessions`：`1024`；`max_udp_destinations`：`4096`；`max_udp_destinations_per_session`：`64`；`max_udp_queued_bytes`：8 MiB）。
