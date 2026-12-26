---
title: "私有名称（tendns）"
description: "通过加密的 DNS TXT 记录和本地 IPv4 十六进制区域解析 tendns 私有名称，且不回退到公共 DNS。"
---

<a id="what-it-does-and-when-to-use-it"></a>
## 作用与适用场景

[tendns](https://crates.io/crates/tendns) 把地址加密存放在普通 DNS TXT 记录里，而不是公共 A/AAAA 记录。每个 `td1.` 值只能由对应的 32 字节发现密钥读取。Shoes 内嵌了解析器并自己获取 TXT，因此不要运行 `tendns serve` 或把 `dns.servers` 指向 tendns。

**私有名称**是位于 `discovery` 域或 `hex_zones` 后缀内的主机名，**发布内容**是一个加密的 `td1.` TXT 值。`home.example.com` 这样的域覆盖自身及下面的名称。`hex.example.com` 这样的十六进制区域把八位十六进制标签映射为 IPv4：`c0000207.hex.example.com` 给出 `192.0.2.7`，本地应答，无需密钥、DNS 或有效期。十六进制名称只是明文 IPv4。

Shoes 先查直接父域的 TXT，再查名称本身的 TXT，从不查 A/AAAA。对于发现域顶点本身，只查它自己，不查它的父域。如果发布内容里有指向私有域之外名称的 CNAME，该目标会用普通 DNS 查询。十六进制名称本地应答。

| 查找 | DNS 服务器收到的查询 | 结果 |
| --- | --- | --- |
| `nas.home.example.com`，`home.example.com` TXT 中的隐藏条目 | TXT `home.example.com` | `192.0.2.10` |
| `nsa.home.example.com`，`nas` 的拼写错误 | TXT `home.example.com`，然后 TXT `nsa.home.example.com` | 不存在，从不查询 A/AAAA |
| `web.home.example.com`，只有公共 A 记录 | TXT `home.example.com`，然后 TXT `web.home.example.com` | 对 Shoes 不存在，A 记录被忽略 |
| `www.example.com`，在私有域之外 | 普通 DNS 查询 | 正常解析 |
| `c0000207.hex.example.com` | 无 | `192.0.2.7`，本地合成 |

用私有名称按名称访问内部服务或 VPN 端点，而不用公共 A/AAAA 记录发布其 IP。请用 `home.example.com` 这样的专用子域：发现域整体都是私有的，其中的普通记录不再通过 Shoes 解析。

<a id="minimal-configuration"></a>
## 最小配置

**完整示例：** [tendns.yaml](/zh-cn/examples/tendns/)。请替换演示密钥。

```yaml
- global_settings:
    default_dns:
      servers: tls://1.1.1.1
    tendns:
      discovery:
        - domain: home.example.com
          # 32 zero bytes for demonstration only; replace with `tendns keygen` output.
          key: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
      hex_zones:
        - hex.example.com

- address: "127.0.0.1:1080"
  protocol:
    type: socks
```

`tendns` 在 `global_settings` 内与 `default_dns` 并列，不在 `dns` 里面，并适用于每个解析器，即使监听器设置了 `dns`。`default_dns.servers` 为继承它的监听器获取 TXT。不用时省略 `hex_zones`。请替换演示密钥，把 `home.example.com` 替换成你控制的区域下的一个子域（在这里、`tendns.toml` 和 `--name` 中都要改），并把 `192.0.2.x` 地址替换为真实地址。只替换密钥是无效的。

<a id="creating-keys-and-publishing-names"></a>
## 创建密钥与发布名称

在 Shoes 之外用 [`tendns` 命令](https://crates.io/crates/tendns)发布，或用 [shoes `generate-tendns-txt`](/zh-cn/operations/cli/#tendns-txt-generation) 配合 `TENDNS_KEY`。

```bash
cargo install tendns
tendns keygen
```

Crates.io 安装需要 Rust 1.99.1+ 和用于 AWS-LC 的 C 工具链；[GitHub Releases](https://github.com/cfal/tendns/releases) 有预编译 CLI。`tendns keygen` 输出一个 32 字节密钥的 43 个无填充 base64url 字符。每个域用一个密钥，并用 `chmod 600` 保护它的文件，因为持有者既能解密也能发布。

`keygen` 不需要配置。`txt` 读取 `--config` 指定的 TOML，默认 `tendns.toml`，与 Shoes YAML 分开且不需要 `[[upstreams]]`。`valid_for` 默认 `"24h"`。

```toml
# tendns.toml
valid_for = "24h"

[[discovery]]
domain = "home.example.com"
key = "PASTE_OUTPUT_OF_TENDNS_KEYGEN"
```

`domain` 和 `key` 必须与 Shoes 的 `global_settings.tendns` 条目一致。

同时发布 `nas.home.example.com` 和 `web.home.example.com`：

```bash
tendns --config tendns.toml txt --name home.example.com --entry nas:A:192.0.2.10 --entry web:A:192.0.2.11
```

标准输出只有 `td1.` 值。把它发布为 `home.example.com` 处的 TXT 记录，也就是 `--name`。每个 `--entry LABEL:TYPE:VALUE` 在该所属域名下添加一个条目，类型为 `A`、`AAAA` 或 `CNAME`，标签用 `@` 表示所属域名本身。

一个值保存其所属域名的完整名称列表。只为 `web` 再运行一次并替换旧值会丢掉 `nas`，所以新值必须包含你想保留的每一个名称。替换或删除旧的 `td1.` TXT，不要在旁边再加一个值：所属域名处只要有一个过期或读不出的值，查找就会失败。

请在 `valid_for` 到期前发布新值，默认是 24 小时，因为 Shoes 不会续期。关于 `--subdomain`、`cloudflare-set` 和大小限制，参见 [tendns 仓库](https://github.com/cfal/tendns)。

<a id="fields"></a>
## 字段

| 字段 | 默认值 | 规则（`global_settings.tendns` 拒绝未知字段） |
| --- | --- | --- |
| `discovery` | `[]` | `{domain, key}` 列表。`discovery` 和 `hex_zones` 不能同时为空。 |
| `discovery[].domain` | 必填 | ASCII 域名，国际化名称用 Punycode。标签用 1–63 个 ASCII 字母、数字或连字符，不以连字符开头或结尾。转小写，去掉一个末尾点。重复拒绝。允许嵌套，最具体的优先。 |
| `discovery[].key` | 必填 | 来自 `tendns keygen` 的 32 字节密钥，43 字符无填充 base64url。 |
| `hex_zones` | `[]` | 相同域名语法的十六进制 IPv4 后缀，无需密钥。彼此之间及与发现域之间不得重叠。 |

省略 `tendns` 或设为 `tendns: null` 即禁用，而空的 `tendns: {}` 会被拒绝。调试输出显示 `[redacted]`，错误绝不包含密钥值。

限制是常量：缓存最长 60 秒且不超过到期时间，每个解析器缓存 1,024 个所属域名，一次查找最多 10 秒，调用方更短的超时优先。到期检查使用 Shoes 的时钟加上 [NTP](/zh-cn/config/global-settings/#ntp)。

<a id="covered-lookups"></a>
## 覆盖的查找

顺序是静态 `hosts`、Fake IP、私有名称，最后是普通 DNS。Fake IP 只作用于截获的查询：它回答 A 和 AAAA，并在 `https_records` 如此设置时抑制 HTTPS 和 SVCB。连接到 fake IP 时会先取回其主机名，然后该名称再经过静态 `hosts`、私有名称和普通 DNS。

一次连接使用组内第一个服务器的 `ip_strategy`，系统解析器包括写成 `system` 时也返回两个地址族并优先 IPv4，而代理只收到一个地址。

- Shoes 解析的目标、IP 规则、WireGuard 隧道内的目标和截获的 DNS。
- 经代理的目标和后续代理跃点：代理收到 IP 而不是私有名称，规则和 TLS 名称保留主机名。
- WireGuard 对等方主机名、直连模式的握手过期刷新，以及 `directory_url` 的 ACME 目录或端点主机名。

哪个服务器收到 TXT 查询取决于查找类型：

- 目标、IP 规则和截获的 DNS 使用监听器的 `dns` 或 `default_dns`，因此配置了 `tls://1.1.1.1` 时 TXT 查询通过 TLS 发往 1.1.1.1。
- WireGuard 对等方、ACME、URL 测试以及没有 `bootstrap_url` 的 DNS 服务器主机名改为询问系统的 DNS 服务器，而不是上述加密上游。使用受管 Linux TUN（`auto_route`）时，它们询问其 `bootstrap_dns` 服务器。
- 规则下载使用它自己的下载 `bootstrap_url`。

匹配忽略大小写和一个末尾点。tendns 开启时只拒绝畸形名称：例如 `a..b` 这样的空标签、反斜杠，或无法组成主机名的字符。像 `-edge.lan` 和 `_service.example.com` 这样在私有域之外的名称仍然可用。

监听器 `address` 主机名、`clash_api_address` 和 `global_settings.ntp.server` 在校验时拒绝私有名称，错误会指出对应设置。请用 `0.0.0.0` 等字面 IP 绑定。拒绝 NTP 是因为发布内容需要正确时钟。

<a id="what-happens-when-a-lookup-fails"></a>
## 查找失败时的行为

一旦查询经过静态 `hosts` 和 Fake IP 并到达 tendns，私有名称就绝不回退到普通 DNS，即使存在公共 A/AAAA 记录。它们也不会被发给代理解析。

| 情形 | 连接或本地地址查找 | 截获的 DNS 查询 |
| --- | --- | --- |
| 名称未发布 | 失败："private name does not exist" | `NXDOMAIN` |
| 已发布，但没有所请求的地址族 | 失败："name has no addresses for the requested family" | 空应答（`NOERROR` / NODATA） |
| Shoes 必须读取的发布内容已过期、伪造或由其他密钥生成 | 带原因失败 | `SERVFAIL` 并记警告日志 |
| DNS 服务器不可达、太慢或返回 `SERVFAIL` | 失败 | `SERVFAIL` 并记警告日志 |

一个过期或读不出的 `td1.` 值会挡住旁边所有有效发布内容，因此请替换旧值。默认日志级别是 `error`，会隐藏截获 DNS 的警告。使用 `RUST_LOG=warn` 或更详细的日志级别来显示这些警告。

<a id="limits"></a>
## 限制

- 每个 TXT 所属域名最多 16 条任何种类的 TXT 记录，普通 TXT 也计入。
- 如果 WireGuard 对等方、DNS 服务器主机名或首次规则下载在首次 NTP 同步之前使用私有名称，发布过期或时钟错误会阻止启动。
- 把 `dns.servers` 和 `bootstrap_url` 指向返回 TXT 的普通服务器，不要指向同一域的另一台 tendns 服务器，后者会隐藏 `td1.`。系统的 DNS 服务器也必须如此，因为 WireGuard、ACME 和 URL 测试使用它们。
- 普通 `udp://` 的一个应答在标签为八个字母且域名较短时能装略少于 60 个 IPv4 地址，标签更长或有其他 TXT 记录时更少。只有为同一服务器列出 `tcp://` 时 Shoes 才会通过 TCP 重试，因此优先用 `tls://` 或 `https://`。
- 在 Android 和 iOS 上为普通查找设置 `default_dns.servers` 或 `dns.servers`。在这些平台上，`discovery` 域中的名称对 WireGuard 对等方、ACME 或没有显式基于 IP 的 `bootstrap_url` 的 DNS 服务器主机名不可用，但十六进制区域的名称可用。
- 上游 DNS 能看到私有域以及拼错或直接发布的标签，十六进制标签暴露 IPv4。完整名称留在 TLS SNI、HTTP `Host`、日志、Clash API 和 `state_file` 中。
- 后续私有名称代理的主机名仍可能被它前面的代理读到，就在发往后续代理的 TLS 服务器名称或 HTTP 主机名里。在 TLS 中设置 [`sni_hostname`](/zh-cn/protocols/tls/)、在普通 XHTTP 中设置 [`host`](/zh-cn/protocols/xhttp/)，或在普通 WebSocket 中设置 [`matching_headers.Host`](/zh-cn/protocols/websocket/) 可以避免。
- Shoes 从不查询嗅探到的名称，只把它们用于主机名规则。其他代理上的 Xray 开启 `sniffing.destOverride` 时会把地址替换成该名称并查询它，这对私有名称会失败。对于私有目标和后续代理跃点，请在这些代理上关闭嗅探，或设置 `routeOnly` 和 `domainStrategy: AsIs`。
- 使用完整名称。含你私有域的搜索列表可能把 `nas` 展开成 `nas.home.example.com`，在 Shoes 之外走普通 DNS。
- 有密钥就能发布。只在出口服务器配置 `tendns` 可让客户端把名称经隧道发给出口，并请限制出口[规则](/zh-cn/routing/rules/)。
- 从外部指向私有名称的公共 CNAME 会由 DNS 在 tendns 之外跟随，所以要直接查私有名称才能通过你的发布内容解析。
