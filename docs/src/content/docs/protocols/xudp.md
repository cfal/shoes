---
title: "XUDP Multiplexing"
description: shoes xudp multiplexing configuration.
---

Automatically enabled for VMess and VLESS when `udp_enabled: true`. Multiplexes UDP traffic over a single connection.

Hostnames now reach routing rules without an early lookup. An ordinary name that goes to an upstream proxy is sent as a name and resolved by that proxy, as with TCP. Shoes looks it up itself only if an IP rule needs its address. Direct targets and resolving IP rules use the listener's `dns` or inherited `default_dns` settings, where `hosts` entries apply. [Private names](/dns/tendns/) are resolved locally and sent to proxies as addresses.

Previously XUDP resolved target hostnames with system DNS before routing and cached the addresses for an hour. That skipped hostname rules unless `fake_ip` was on, ignored listener `hosts` and `dns`, and let IP rules with `no_resolve: true` match those addresses.

`no_resolve: true` stops a rule from starting a lookup, but the rule still matches when an earlier IP rule already resolved the address. Remove `no_resolve` where rules must resolve on their own. A name known only to this server, from `/etc/hosts` or a listener `hosts` entry, does not work through an upstream proxy. A `hosts` entry for a name inside a private domain does, because Shoes sends its address.
