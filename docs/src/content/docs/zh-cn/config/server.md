---
title: "服务端配置"
description: "shoes 服务端配置参考。"
---

WireGuard 服务器需要一个带有非零端口的文字 UDP 地址，或者在配置 `peer_client_chain` 时省略绑定位置。它们不支持端口范围、多个绑定地址或 Unix 套接字路径。请参阅[WireGuard](/zh-cn/protocols/wireguard/)。

[MASQUE 服务端](/zh-cn/protocols/masque/#server) 可直接使用 `transport: quic`（HTTP/3），也可在 TCP 监听器的 TLS 目标中配置（HTTP/2）。两种方式都在监听器上设置 `rules`。

这是一个字段示意，而不是一个可运行的监听器：选择一种绑定形式和具体的[服务器协议](/zh-cn/protocols/socks5/)。 `name` 可以选择为监听器提供稳定的仪表板身份。省略`rules`允许直接转发；使用[路由规则](/zh-cn/routing/rules/)来限制目的地或选择上游。可选的`dns`选择监听器的解析器（参见[DNS](/zh-cn/dns/configuration/)和[Fake DNS](/zh-cn/dns/fake/))； `sniff: true` 启用 [TCP 主机名嗅探](/zh-cn/routing/rules/#tcp-hostname-sniffing)。

```yaml
# Bind to IP address and port
address: "0.0.0.0:8080"        # IPv4
address: "[::]:8080"           # IPv6
address: "0.0.0.0:443-445"     # Port range

# OR bind to multiple addresses and port ranges (`address` is also accepted)
addresses:
  - "127.0.0.1:22223"
  - "172.17.0.1:22223-22225"

# OR bind to Unix socket (TCP only)
path: "/run/shoes/proxy.sock"
path_permissions:             # Optional, only for a Unix socket path
  user: shoes
  group: proxy
  mode: "0660"

# Protocol configuration (required)
protocol: ServerProxyConfig
name: string?                 # Optional dashboard identity
sniff: false                  # TCP hostname sniffing, default false
dns: {servers: system}        # Optional resolver configuration

# Transport layer (default: tcp)
transport: tcp | quic          # WireGuard only: udp (default, required)

# TCP settings (only when transport: tcp)
tcp_settings:
  no_delay: true               # Default: true

# QUIC settings (required when transport: quic)
quic_settings:
  cert: string                 # TLS certificate (path or named PEM)
  key: string                  # TLS private key (path or named PEM)
  certificate_source: string   # Alternative managed certificate source
  alpn_protocols: [string]     # Optional ALPN protocols
  client_ca_certs: [string]    # Optional client CA certificates
  client_fingerprints: [string] # Optional client certificate fingerprints
  num_endpoints: int           # Optional, 0 = auto (based on thread count)
  key_exchange_groups: [X25519MLKEM768] # Optional; see TLS key exchange

# Routing rules (default: allow-all-direct; WireGuard requires explicit nonempty rules)
rules: string | [RuleConfig]
```

使用 `certificate_source` 或 `cert`/`key`，而不是同时使用；参见[证书来源](/zh-cn/security/certificates/)。有关支持的混合组和经典组，请参阅[TLS 密钥交换](/zh-cn/security/tls-key-exchange/)。

## Unix 套接字权限

Unix 流式套接字服务器可在 `path` 同级设置 `path_permissions`。所有字段均可省略。省略的字段沿用操作系统创建套接字时的默认值，受进程 umask 和目录 ACL 的影响。空映射（`{}`）与省略 `path_permissions` 等效。

Shoes 在绑定新套接字时应用这些设置，包括通过[热重载](/zh-cn/operations/reload/)新增的套接字。为现有监听器添加、更改或移除权限设置时，请**重启 Shoes**。如果解析后的权限发生变化，Shoes 会在停止当前处理程序之前拒绝重载。

- `user` 和 `group` 接受系统用户名和组名，也接受数字 ID（整数或十进制字符串）。Shoes 在验证配置时解析名称，拒绝未知名称、负数 ID 和保留 ID `4294967295`。
- 请始终用引号将 `mode` 写成三位八进制数字，可在前面加一个零，例如 `"600"`、`"0600"` 或 `"0660"`。Shoes 序列化时写入四位数字。Shoes 当前使用的 YAML 解析器将不带引号的 `0600` 和 `0660` 解析为字符串。其他 YAML 工具可能将其解析为整数，JSON 则不允许数字带前导零。Shoes 拒绝 `660` 和 `0o660` 等数值类型的权限，也不支持特殊权限位。

请先创建可信的父目录，并确保 Shoes 有权在其中创建套接字。设置权限或在重载时移除监听器时还需要在其中创建私有临时目录。发布新的临时套接字需要文件系统支持为套接字节点创建硬链接，支持在目标已存在时拒绝重命名的 Linux 系统除外。

Linux 和 Android 使用 `/proc/self/fd` 进行临时操作。如果禁止转储的进程（例如通过 `setcap` 设置了文件能力的程序）无法访问该目录，临时操作就会失败。可使用环境能力（ambient capabilities）或以 root 身份运行。

在其他 Unix 系统上，私有套接字路径也必须符合系统长度限制。在 macOS 上，请在父目录路径之后为临时套接字预留 31 字节。Shoes 保留父目录原有的权限。客户端需要对路径中的每一级目录都有搜索权限。在仅依赖权限位控制访问前，请确认系统如何检查 Unix 套接字权限。

启动时，如果指定路径上已有正在使用或无法访问的套接字，或存在符号链接等非套接字条目，Shoes 会拒绝替换该条目。在 Linux 和 Android 上，Shoes 会先使用 `SOCK_DIAG` 检查是否有本地进程已绑定该套接字。只有检查确认未发现占用且随后尝试连接被拒绝时，才会清理该套接字。多个硬链接、匹配的 inode，甚至其他目录中的同名套接字都可能阻止清理。该检查仅覆盖当前网络命名空间，请避免跨网络命名空间共用套接字路径。在其他 Unix 系统上，或无法检查或确认状态时，请先确认原进程已停止，再手动移除残留的套接字。

Shoes 在开始监听前应用指定权限。进程可以设置自己的套接字权限，通常也可以将所属组改为自己所在的组。更改所有者通常需要额外权限。若无法应用设置，激活会失败。
