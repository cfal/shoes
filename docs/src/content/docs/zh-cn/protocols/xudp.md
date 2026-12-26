---
title: "XUDP复用"
description: "shoes xudp复用配置。"
---

当 `udp_enabled: true` 时，自动启用 VMess 和 VLESS。通过单个连接复用 UDP 流量。

现在主机名会直接到达路由规则，不再提前查找。发往上游代理的普通名称以名称形式发送，并由该代理解析，与 TCP 一样。只有当 IP 规则需要其地址时，Shoes 才会自己查找。直连目标和解析名称的 IP 规则使用监听器的 `dns` 或继承的 `default_dns` 设置，其中的 `hosts` 条目在那里生效。[私有名称](/zh-cn/dns/tendns/)仍在本地解析，并以地址形式发给代理。

此前 XUDP 在路由前用系统 DNS 解析目标主机名并把地址缓存一小时。那会跳过主机名规则（除非开启 `fake_ip`），忽略监听器的 `hosts` 和 `dns`，并让带 `no_resolve: true` 的 IP 规则匹配到这些地址。

`no_resolve: true` 阻止规则自己发起查找，但如果更早的 IP 规则已经解析出了地址，该规则仍然匹配。在规则必须自己解析才能匹配的地方请移除 `no_resolve`。仅由本服务器通过 `/etc/hosts` 或监听器 `hosts` 条目知道的名称不能通过上游代理工作。私有域内名称的 `hosts` 条目可以，因为 Shoes 会发送其地址。
