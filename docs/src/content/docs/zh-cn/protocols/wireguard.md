---
title: "WireGuard"
description: "shoes wireguard 配置。"
---

**完整示例：** [wireguard_server.yaml](/zh-cn/examples/wireguard_server/)。在部署之前调整地址和机密。

WireGuard 在普通客户端和服务器配置中使用 `protocol: {type: wireguard}`。它通过用户空间 GotaTun 设备和 smoltcp 堆栈承载 TCP/UDP 流，而不是 TCP 流包装器。 Unix 构建支持 WireGuard； Windows 拒绝它。

请参阅[服务器](/zh-cn/examples/wireguard_server/)和[客户端](/zh-cn/examples/wireguard_client/)示例。部署前必须更换其演示密钥。使用 `wg genkey` 生成私钥，并使用 `wg pubkey` 导出其公钥。切勿共享私钥。

| 字段 | 含义 |
| --- | --- |
| `private_key` | Base64 编码的 32 字节私钥 |
| `addresses` | 非空本地隧道 CIDR；每个家庭最多一个地址 |
| `peer_client_chain` | 可选的客户端链将加密的 UDP 数据包传送给对等方；接受正常的组、内联和池语法 |
| `mtu` | 内部IP MTU，默认1408；支持范围 1280-1420 |
| `resource_limits` | [与 TUN 相同的字段](/zh-cn/config/tun/#resource-limits-and-device-framing)，具有有限的 WireGuard 默认值 |

WireGuard 默认为 128 MiB TCP 内存预算、128 KiB TCP 缓冲区（iOS 上为 32 MiB 和 32 KiB）、256 个 TCP 连接、1,024 个 UDP 会话、4,096 个 UDP 目标、每个会话 64 个目标以及 8 MiB UDP 队列。显式值会覆盖这些默认值；TUN 限制约束仍然适用。

这些字段位于 `protocol` 内部。 WireGuard 意味着 UDP； `transport: udp` 是可选的。 TCP/QUIC 传输及其套接字设置被拒绝。

客户端有一个远程对等点。它的普通 `address` 标识该对等点； `public_key`、可选的 `pre_shared_key`、`allowed_ips` 和 `persistent_keepalive` 直接属于 `protocol`，而不是 `peers` 列表：

```yaml
- client_group: vpn
  client_chains:
    - address: "vpn.example:51820"
      protocol:
        type: wireguard
        private_key: "<client-private-key>"
        public_key: "<server-public-key>"
        addresses: ["10.77.0.2/32"]
        allowed_ips: ["0.0.0.0/0"]
        persistent_keepalive: 25
```

省略的客户端`allowed_ips`默认为`["0.0.0.0/0", "::/0"]`；明确的空列表拒绝。 `addresses` 仍然是必需的。没有本地隧道地址的地址族的路由无法关闭。这些设置不会安装主机路由。对于多个上游，配置单独的客户端或组池。

服务器有一个非空的 `protocol.peers` 列表。每个对等点都需要 `public_key` 和显式非空 `allowed_ips`。可选字段为 `pre_shared_key`、`endpoint: "host:port"` 和 `persistent_keepalive`（以秒为单位）（零将禁用它）。对于向直接侦听服务器发起的对等点，省略 `endpoint`：

```yaml
- address: "0.0.0.0:51820"
  protocol:
    type: wireguard
    wireguard_name: gateway
    private_key: "<server-private-key>"
    addresses: ["10.77.0.1/32"]
    peers:
      - public_key: "<client-public-key>"
        allowed_ips: ["10.77.0.2/32"]
  rules:
    - masks: ["192.168.10.0/24"]
      action: allow
```

对等主机名在准备期间通过本机引导程序 DNS 进行解析，并在重新加载时刷新。直接模式在启动时选择与绑定套接字兼容的第一个解析地址。经过身份验证的 WireGuard 漫游可以更新活动对等方地址，而无需在直接模式下重新加载。当对等方握手过期时，直接模式还会重新解析其配置的主机名：启动后第一分钟内没有完成握手，或距上次握手已超过 180 秒（启用 `persistent_keepalive` 时会加上保活间隔和 15 秒宽限期；如果 AmneziaWG 的 `reject_after_time` 更长，则以其代替 180 秒）。检查随定期报告运行，对等方持续过期时重试间隔从 60 秒退避到 300 秒。解析出不同的兼容地址后，会在不重新加载、不重新绑定套接字的情况下替换活动端点。处于健康窗口内的对等方永远不会被重新解析，因此漫游后的地址会被保留。拒绝不同对等点之间允许的前缀重叠、重复密钥和自对等互连。为每个客户端分配不同的隧道地址。

服务器 `address` 必须是一个文字 UDP 套接字地址，具有非零端口，而不是主机名、端口范围或 Unix 套接字路径。 `0.0.0.0:51820` 仅监听 IPv4； `[::]:51820` 在支持的情况下使用双栈套接字。直接客户端绑定临时双栈通配符，当 IPv6 不可用时使用 IPv4 回退。外插座保留移动插座保护和接口绑定。每个直连套接字按 `global_settings.wireguard_socket_buffer` 请求接收缓冲区（默认 4 MiB），并将请求的发送缓冲区上限约束为 `min(wireguard_socket_buffer, 128 KiB)` 以减少进入主机链路队列的未限速突发；内存受限的路由器可以调低 `wireguard_socket_buffer`，操作系统实际授予的大小可能更小。请参阅[全局设置](/zh-cn/config/global-settings/)。Linux 和 Android 以最多 64 个为一批发送和接收外层数据报，并在这些平台上跳过空数据报和超大数据报。`ENOBUFS` 等暂时性接收错误会被重试，不会停止端点。可选的 `bind_interface` 对于客户端属于客户端配置级别，对于服务器属于 `protocol` 内部； Linux/Android/紫红色支持。未创建操作系统接口、路由、防火墙规则或 NAT 规则。

服务器需要显式非空顶级 `rules`，并且可以指定顶级 `dns` 和 `sniff`。缺少、无效或为空的规则拒绝； `rules: block-all` 有效。 `protocol.wireguard_name` 为服务器提供稳定、区分大小写的标识。当省略、为 null 或为空时，服务器的公钥将提供其身份。重复的名称或重复的未命名公钥身份会拒绝配置，即使具有不同的侦听地址。基于名称的身份和基于密钥的身份是分开的。客户端重复数据删除保持不变。重新排序服务器或添加客户端不会更改服务器身份或私有 Fake DNS 所有权。使用显式名称在密钥轮换期间保留所有权；更改有效身份会创建不同的上下文，并且现有状态文件会拒绝新所有者。规则使用正常的目标掩码、覆盖和客户端链。客户端接受对其传出流的回复，而不是未经请求的入站流。目标规则不提供超出加密密钥源验证的对等授权。经过身份验证的对等方可以访问网关的本地服务，除非规则阻止它们。服务器示例阻止环回和链路本地目的地；当对等方不应访问网关的 LAN 时，也会限制专用网络。

使用第一跳的客户端组，或将完整的客户端配置内联：

```yaml
client_chain:
  - vpn
  - address: "10.77.0.10:1080"
    protocol: {type: socks}
```

第二跳是可选的。 WireGuard 不能出现在 TLS/WebSocket 内部或后面的跃点。丢失的路由、地址族、故障端点或不可用的对等点永远不会导致直接回退。

要将代理**置于** WireGuard 之前，请在其协议内配置 `peer_client_chain`：

```yaml
peer_client_chain:
  - address: "relay.example:443"
    protocol:
      type: tls
      protocol:
        type: vless
        user_id: "b85798ef-e9dc-46a4-9a87-8da4499d36d0"
        udp_enabled: true
```

有效路径为 `shoes -> peer client chain -> WireGuard peer -> optional inner proxy chain -> destination`。路由规则仍在第 0 跳选择 WireGuard。参见[完整的绕行示例](/zh-cn/examples/wireguard_outer_chain/)。

对等链使用正常的内联、命名组和池语法。他们的最后一跳必须支持UDP；较早的跃点可能仅是 TCP。 VLESS、VMess 和兼容的 Shadowsocks/AnyTLS UDP-over-TCP 配置有效。 shoes'SOCKS出站仅实现了CONNECT，而Trojan出站UDP未实现，因此两者都不能是最终UDP跳。池选择具有 UDP 能力的最终成员。选择在协会的生命周期内保持固定；重新连接可能会选择另一个成员。

一个持久关联由所有内部流共享到每个解析的对等目的地；具有相同解析目的地的对等体共享关联。没有打开本机 WireGuard UDP 监听器。在第一个承载层客户端上配置物理接口绑定，而不是 WireGuard 套接字。代理服务器必须省略其顶级侦听 `address` 并在每个对等方上指定 `endpoint` 和非零 `persistent_keepalive`。它发起握手以建立返回映射，然后其普通 `rules` 处理传入隧道流。它不能通过代理接受任意公共对等点。请参阅[代理服务器示例](/zh-cn/examples/wireguard_proxied_server/)。 `peer_client_chain` 与服务器侦听地址或 WireGuard 套接字接口绑定冲突。当出站内部流需要握手时，没有 keepalive 的客户端会发起握手。

绕行的目的地对于配置生成是固定的。它们的消息流不公开源地址，因此不支持任意对等地址漫游。与直连模式不同，绕行对等主机名更改需要重新加载。对等和外部代理引导程序使用独立于路由 DNS 和服务器的 `dns` 的本机 DNS。确保主机 DNS 和主机路由本身不需要建立隧道。

外部连接和阻止写入尝试在 10 秒后超时。失败的流会重试，延迟时间从 250 毫秒到 10 秒，永远不会回退到直接 UDP。离线/溢出数据包被丢弃而不是无限期地缓冲； WireGuard 和内部 TCP 执行正常重试。使用 `persistent_keepalive` 维护空闲代理 UDP 映射。没有流错误的静默黑洞仍然是 UDP 损失。队列最多可容纳每个目标 256 个数据包和 256 个聚合接收数据包，外部数据报限制为 2048 字节，高于支持的内部 MTU 加上 WireGuard 开销（使用 AmneziaWG 或 Phobos 时为 65,535 字节）。关闭等待工人释放他们的协会。

对等链本身可以从另一个 WireGuard 客户端开始。依赖关系首先启动，无论声明顺序如何；自我依赖和间接循环（包括池替代方案）被拒绝。直接 WireGuard-in-WireGuard 承载层需要 `round_up(inner_mtu, 16) + 80 <= carrier_mtu`，保守地考虑 IPv6、UDP 和 WireGuard 开销。例如，内部 MTU 1280 适合承载层 MTU 1408。承载层分段数据包之后的 TCP 代理则相反。外部路径MTU仍然需要承载层调整； UDP-over-TCP 可以引入队头阻塞。

即使在不同组或内联位置之间复制，相同的客户端在每个配置生成中共享一台设备。身份是配置的对等地址、派生的客户端公钥和服务器公钥，而不是已解析或漫游地址。 WireGuard 默认值和等效的密钥/地址/路由编码，加上承载层接口和 TCP 套接字默认值，在比较之前进行标准化。本地地址前缀被规范化为主机前缀；路由前缀保留其含义。其他承载层协议设置按照配置进行比较。相同身份的冲突地址、路由、PSK、MTU、限制、接口或对等链会被拒绝，而不是默默地合并。不同的身份和服务器保持独立。未使用的客户端组不打开任何套接字。未引用的 WireGuard 路由的 DNS 组已验证但未准备；通过服务器或 TUN `dns` 字段选择组会激活其设备。

DNS 保持独立配置。仅定义 WireGuard 客户端不会对应用程序的默认本机 DNS 进行隧道传输。显式 TCP DNS、DoT 和 DoH 客户端链可以使用 WireGuard 和文字上游 IP。在需要时使用 `server_name` 进行 TLS 身份验证。 UDP DNS、HTTP/3 DNS、WireGuard 链上的主机名上游以及 WireGuard 路由的 DNS 组上的引导依赖项被拒绝。端点引导程序本身是本机 DNS，而不是通过尚未激活的隧道的 DNS。

这是 TCP/UDP 代理，而不是任意 IP 路由。远程目标看到网关的传出代理连接，而不是原始客户端的源地址。非 shoes 网关必须为其后面的目的地提供所需的路由和转发或 NAT。未实现 ICMP 转发、IP 片段重组、点对点 IP 转发、WARP 保留字节和 wg-quick 导入。

在传输解析之前，会丢弃碎片输入和不支持的 IPv6 扩展链。 TCP 通告从 MTU 派生的 MSS，在对端支持时发送 RFC 7323 时间戳，使用 200 毫秒的最小重传超时，并让每个协议栈的临时端口从随机偏移开始。大于 MTU 减去 28 字节 (IPv4) 或 48 字节 (IPv6) 的出站 UDP 写入将被丢弃并计数，而不关闭流；它们永远不会被截断。 UDP 队列预算耗尽也会丢弃单个写入。在 MTU 1408 下，有效负载限制为 1380 和 1360 字节。入站转发中过大的 UDP 响应将被丢弃。大型 DNS 回复应使用基于 TCP 的传输。降低受限底层的 MTU；不提供自动路径 MTU 发现。从高于本地 MTU 的对等方收到的数据包也会被丢弃。配置双方匹配的MTU，包括默认为1420的对等体，而不是shoes'1408； TCP MSS 协商不保护 UDP 流量。

默认准入限制为 256 个 TCP 连接、128 KiB TCP 缓冲区、128 MiB TCP 缓冲区预算（iOS 上为 32 KiB 缓冲区和 32 MiB 预算）、1024 个 UDP 会话、4096 个 UDP 目的地、每个入站 UDP 会话 64 个目的地以及 8 MiB 排队 UDP 有效负载。 UDP 转发和出站关联具有单独的有界池。缺失或空限制字段使用 WireGuard 默认值，而不是无限制的 TUN 默认值。协议栈输出队列使用 2,048 个数据包的 FQ-CoDel 调度器，将五元组哈希到流桶中；输入、入站 UDP 转发和回复以及命令队列各可容纳 256 个。新建和稀疏流优先于积压的大流量发送，持续的单桶排队会对数据分段执行单包 CoDel 丢弃（豁免 TCP `SYN`、`FIN`、`RST` 和纯 ACK），队列满时从积压最大的流桶淘汰（优先淘汰非豁免的数据包）。在直连套接字上，外层 UDP 写入拥塞会门控进入 GotaTun 的数据包，使多余队列留在 FQ-CoDel 中而不堆积在内部 FIFO 中。入站 UDP 会话和目标的上传队列上限为 128，队列满时仍会丢包。入站 UDP 响应会等待有界转发队列中的可用容量；如果响应队列持续 30 秒没有可用空间，则关闭该目标连接。这些预算涵盖建模的 shoes 拥有的状态，而不是总进程 RSS 或所有 GotaTun 状态。

TCP 缓冲区绑定通告的接收窗口和隧道中的传输数据。128 KiB 窗口将单个流量限制为大约 21 Mbit/s（50 ms RTT 时）或 10.5 Mbit/s（100 ms RTT 时），高于其他瓶颈（iOS 上 32 KiB 窗口对应约 5 Mbit/s 或 2.6 Mbit/s）。对于更高带宽、更高延迟的链接，请将 `resource_limits.tcp_buffer_size` 设置为 262144 (256 KiB)。每个流有四个缓冲区预算，因此在该大小下保留 256 个连接还需要 `tcp_memory_bytes: 268435456` (256 MiB)；默认 128 MiB 预算在 256 KiB 缓冲区下允许 128 个连接（iOS 上为 32 个）。如果在非 iOS 平台上仅设置了 `tcp_memory_bytes` 而未指定 `tcp_buffer_size`，默认 128 KiB 缓冲区按每流 512 KiB 计费（例如 32 MiB 预算仅允许 64 个连接，除非显式设置 `tcp_buffer_size: 32768`）。根据测量的 RTT、吞吐量和可用内存进行调整，而不是无条件地增加缓冲区。

每条出站 UDP 流在设备字节预算内最多缓存 128 个响应和 8 个待发送的数据报。发送队列满时，写入方会等待可用空间。

定期日志报告端点流量计数以及每个对等方的公钥、握手期限和字节计数器。丢弃计数包括总数 `packet_drops` 和各项原因：`output_drops` 表示协议栈输出队列因拥塞或溢出丢弃的数据包，`mtu_drops` 表示数据包超过 MTU，`invalid_drops` 表示格式错误或不受支持的数据包，`udp_drops` 表示 UDP 队列丢包，`detour_drops` 表示对等链路丢失。关闭日志会重复这些计数。私钥和 PSK 已被编辑。

`udp_drops` 细分为出站流响应队列已满或关闭（`udp_rx_full`、`udp_rx_closed`）、收发字节预算耗尽（`udp_rx_budget`、`udp_tx_budget`）以及入站转发通道已满或关闭（`udp_inbound_full`、`udp_inbound_closed`），不包括内核套接字丢包。

端点定期日志还会记录 TCP 累计计数。重载时保留设备会延续计数，替换设备则会重置计数。各项计数独立读取，同一次采样中的总数可能暂时不一致。

- `logical` 统计活动端点上的出站 TCP 连接请求，包括地址解析。一个请求可以尝试多个地址，但最终只计入 `logical_ok`（成功）、`logical_error`（错误）或 `logical_cancel`（调用方取消）中的一项。
- 有多个候选地址时，`race_timeout` 统计达到 10 秒时限的单个地址尝试，`race_lost` 统计因其他地址连接成功而取消的未完成尝试。请求最终成功时也可能出现这两种情况。
- `tcp_expired` 统计 TCP 协议栈内超时的出站握手。调用方的 30 秒计时器可能先到期。
- 达到连接上限时，`tcp_limit_deferred` 统计等待一轮清理的出站连接尝试，`tcp_limit_rejected` 统计被拒绝的出站连接尝试。每个候选地址的尝试单独计数，等待清理后仍可能被拒绝。
- 收到 SYN-ACK 时，如果匹配的出站套接字处于 `SYN-SENT` 状态，处理该报文后转为 `ESTABLISHED` 状态的计入 `synack_established`，否则计入 `synack_ignored`。其余匹配的报文均计入 `synack_late`，包括已建立连接上的重复报文。找不到匹配套接字的报文计入 `synack_unmatched`。

统计请求失败次数时请使用请求级结果。再加上报文、地址尝试或协议栈事件会导致部分请求被重复计算。

准备失败保留旧配置。自动重载时，如果设备设置、对等方地址解析结果、全局限制和引导 DNS 防护范围均未改变，直连出站客户端将保留套接字、会话和现有隧道流。入站和绕行设备会按新策略重启。更改或删除设备会断开其现有流。底层网络重置或手动发送 SIGHUP 重载时，所有设备都会重启。激活期间绑定失败会触发回滚到之前的配置，但断开的隧道会话不会恢复。如果回滚失败，shoes 将以状态 1 退出。关闭会等待缓冲的 UDP 任务在重新绑定之前释放其套接字。无需清理主机路由。

GotaTun 0.10.3 修正了发起握手的时间戳，使其与 wireguard-go 一致。
使用同一密钥从旧版 Shoes 快速升级时，保留上次握手状态的响应端可能在
27 秒窗口的剩余时间内拒绝新握手，另加重试调度时间。此重放状态延迟会
自动消失，无需更改配置；对连续性敏感的切换应等待该窗口结束。
不要让同时运行的发起端共用一个客户端密钥。

## AmneziaWG

AmneziaWG 2.0、3.0 和 3.1 通过 `protocol` 内的 `amnezia` 块配置，服务器和客户端均可使用。默认关闭；没有该块的配置，或者该块没有设置任何超出普通 WireGuard 的内容时，行为与普通 WireGuard 相同。取值由 GotaTun 分支移植的 amneziawg-go 解析器和校验器检查，因此在 amneziawg-go 中可用的配置在这里也会被接受。请参阅[服务器](/zh-cn/examples/amneziawg_server/)和[客户端](/zh-cn/examples/amneziawg_client/)示例；其中的演示密钥必须替换。

```yaml
amnezia:
  jc: 3
  jmin: 40
  jmax: 70
  s1: 15
  s2: 18
  s3: 20
  s4: 23
  h1: "100000-100100"
  h2: "200000-200100"
  h3: "300000-300100"
  h4: "400000-400100"
  i1: "<b 0xc0ffee><r 16><t>"
  header_protection_key: "1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a"
  content_padding_addition: "0-32"
  rekey_after_time: "110-130"
```

两端必须使用相同的取值。一个服务器只有一个 `amnezia` 块，适用于它的所有对等方；不支持按对等方单独配置。

| 键 | 版本 | 含义 |
| --- | --- | --- |
| `jc`、`jmin`、`jmax` | 2.0 | 握手前发送的垃圾数据包数量及其大小范围 |
| `s1`、`s2`、`s3`、`s4` | 2.0 | 添加在握手发起、握手响应、cookie 和传输数据包之前的随机字节数 |
| `h1`、`h2`、`h3`、`h4` | 2.0 | 消息类型取值；一个数字或互不重叠的 `lo-hi` 范围 |
| `i1` 到 `i5` | 2.0 | 握手前发送的自定义签名数据包，写成标签链，例如 `<b 0xc0ffee><r 16><t>` |
| `header_protection_key` | 3.0 | 32 字节密钥，写成 64 个十六进制字符或 base64；设置后 `s1` 到 `s4` 必须至少为 12 |
| `content_padding_addition` | 3.0 | 添加到传输数据包中的零字节数，一个数字或 `lo-hi` 范围 |
| `rekey_after_time`、`rekey_timeout`、`reject_after_time`、`keepalive_timeout`、`max_handshake_attempts` | 3.0 | 使计时器随机化的数字或 `lo-hi` 范围；`0` 保留 WireGuard 默认值 |
| `random_trailers`、`disable_cookies` | 3.1 | 布尔值。使用 `random_trailers` 时，`s1` 到 `s4` 应取相同的值，且至少为 12；否则对端会误读并丢弃部分数据包 |

`.conf` 文件中的取值对应同名的小写 snake_case 键：`Jc` 变为 `jc`，`S1` 变为 `s1`，`H1` 变为 `h1`，`I1` 变为 `i1`，`HeaderProtectionKey` 变为 `header_protection_key`，`ContentPaddingAddition` 变为 `content_padding_addition`。范围保留 `lo-hi` 文本形式，并应加引号。所有接受数字或范围的键（`h1` 到 `h4`、`content_padding_addition` 以及 3.0 计时器）也接受单个数字。未知的键会被拒绝。尚不支持按对等方设置的 keepalive 范围；请使用普通的 `persistent_keepalive` 秒数。

## Phobos

Phobos 用由密钥派生的 XOR 密钥流、随机尾部以及可选的 STUN 或 RTP 封装来隐藏 WireGuard 数据报。shoes 只实现客户端，用于连接位于 Phobos 代理之后的 WireGuard 服务器。没有 Phobos 服务器。请参阅[客户端示例](/zh-cn/examples/phobos_client/)。

```yaml
phobos:
  key: "demonstration-phobos-key"
  masking: stun
```

| 键 | 含义 |
| --- | --- |
| `key` | 必填的共享密钥。必须是带引号的 YAML 字符串；不带引号的数字会被拒绝 |
| `masking` | `none`（默认）、`stun`、`media`、`auto` 或 `tls`。`auto` 和 `tls` 在 UDP 上不做任何封装，行为与 `none` 相同 |
| `max_dummy` | 传输数据包和 cookie 数据包随机尾部的上限 |
| `obfuscate_bytes` | 密钥流覆盖的前导字节数 |
| `media_pt`、`media_ssrc`、`media_clock` | `media` 伪装使用的 RTP 头字段 |

`amnezia` 和 `phobos` 在同一个客户端上互斥，因为 Phobos 需要每条 WireGuard 消息的前几个字节保持普通 WireGuard 写入的样子。带有 `phobos` 块的服务器会被拒绝。

直接连接 Phobos 对等方时，shoes 每 2 秒检查一次操作系统会用哪个本地地址访问每个对等方。如果地址发生变化（例如从 Wi-Fi 切换到蜂窝网络），或者路由消失后又恢复，客户端会重新握手。使用 `peer_client_chain` 时，每次绕行重新连接后客户端都会重新握手。

过滤器一旦封锁某个 UDP 流，来自同一端口的每次重试也会被封锁。如果直接连接的对等方在 12 秒内没有响应握手，客户端会在下一次重试时换用新的源端口。这不适用于 `peer_client_chain`。

## 混淆下的 MTU

混淆会给每个数据包增加字节。没有显式 `mtu` 时，shoes 使用 `1408` 减去每个数据包的开销：AmneziaWG 为 `s4`，Phobos 伪装为 24（`stun`）或 12（`media`）。结果最低为 1280，触及下限时会给出警告。显式的 `mtu` 按原样使用，且必须在 1280-1420 之间。`content_padding_addition` 和 `random_trailers` 不需要额外空间：填充只会把数据包填到隧道 MTU 为止，不会让已达到最大尺寸的数据包变得更大。
