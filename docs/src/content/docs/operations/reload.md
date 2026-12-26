---
title: "Hot Reloading"
description: shoes hot reloading configuration.
---

Configuration changes are automatically detected. The CLI also watches referenced
outbound TLS/QUIC client certificates and keys, client-auth CA bundles, local
ShadowTLS certificates/keys, and ACME custom `ca_cert` files. Changing ACME trust
roots replaces the affected renewal worker after successful preparation, while
retaining its account and issued certificate.

Automatic full reloads wait for **5 seconds of quiet after the last relevant
filesystem event**. Writes to config, rule, or reload-only PEM dependencies share
that debounce window. Separate certificate/key writes are coalesced; an invalid
or incomplete candidate is rejected without retiring the running listeners.
Active and parseable candidate dependencies remain watched, so repairing or
creating a missing PEM file retries the reload without another config edit.
Unix SIGHUP bypasses debounce; shutdown also interrupts it immediately.

`--no-reload` disables automatic full-reload watches, not live server-certificate
rotation or ACME renewal. On Unix, SIGHUP still requests a reload. Embedded/FFI
instances use the same live server-certificate watcher, but have no full config
reload loop: reload-only PEM changes require restarting the embedded instance.

On Linux, if directory permissions prevent watching a readable configuration's parent, startup falls back to direct file watches and logs a warning. In-place edits remain detectable, but atomic replacements may be missed; use SIGHUP or grant directory read permission when replacing files.

During ordinary reloads, replacement configurations, certificates, and DNS resolvers are prepared while
the current listeners continue serving. A preparation failure leaves the current
configuration running. Unchanged fixed TCP listen addresses retain their sockets
across generations. TCP and Unix connections can queue in the kernel backlog
during handoff. Only after activation succeeds do the new handlers accept them
and apply the new rules.

Unix stream servers retain the socket inode, mode and ACLs when the filesystem
path and resolved [path permissions](/config/server/#unix-socket-permissions)
stay the same. Relative paths and parent-directory aliases can refer to the
same socket. If a directory rename moves a live socket to a different canonical
path, Shoes rejects the reload before retiring the current handlers. On Linux,
named abstract sockets retain their queues when the address bytes match
exactly. An empty address requests a separate automatic bind each time.

Changing the resolved `user`, `group`, or `mode` of an existing listener
requires a restart. This includes adding or removing `path_permissions`.
Shoes rejects the entire reload before retiring the current handlers.
Equivalent settings, such as a group name and its numeric ID, keep the
same listener and queue. New listeners receive their configured permissions
when bound.

Shoes can rebind a missing socket with the same policy. Activation fails if
a socket is missing or replaced at the check before controller publication
and certificate startup. Shoes moves removed sockets into private staging
directories before announcing readiness. If a move or activation fails,
rollback restores the paths already moved.

If ordinary reload activation fails, shoes stops the candidate services and restores the previous
configuration, including control state, resource limits, DNS ownership, and
certificate workers. A successful rollback keeps the process running; if rollback
also fails, shoes exits with status 1 rather than serving a partial generation.
Existing TCP connections begin draining when their old listeners retire, for up
to `global_settings.reload_grace_secs`. That deadline still applies after rollback.
Automatic reloads can keep unchanged direct outbound [WireGuard](/protocols/wireguard/)
devices and their flows running, including through rollback. Use SIGHUP to
restart all WireGuard devices, for example after a peer loses session state.
TUN, QUIC, and other WireGuard devices restart on reload. Rollback cannot
restore sessions that have already closed.

During [managed TUN recovery](/config/tun/#managed-linux-desktop-capture), failed
reload activation instead leaves workers paused and schedules an accepted-state
retry after two seconds. Each recovery attempt restores the accepted limits and
clock before bootstrap or DNS preparation, including preparation of a correcting
reload; they are not restored immediately when the candidate is discarded.
A correcting reload rechecks the underlay after worker startup, before publishing
its controller generation and releasing TCP/Unix admission.
If that check detects another underlay change, the reload remains pending and is
retried when recovery can proceed, without another file edit or SIGHUP.

Certificate-source file changes and ACME renewal do not trigger this full reload.
They rotate live without replacing listeners or closing QUIC connections; see
[Certificate Sources](/security/certificates/).

An unchanged `global_settings.ntp` object reuses its correction, refresh deadline,
and any server refusal state; unrelated reloads do not repeat synchronization.
Changed NTP settings perform one bounded attempt during activation, after old
listeners retire, which can add up to `timeout_secs` to the activation interval.
Preparation alone sends no NTP requests. Ordinary rollback restores the previous
clock without another initial query. The candidate clock can briefly affect
existing connections before rollback; protocol side effects are not transactional.
Removing NTP restores the OS clock, and shutdown discards the correction. See
[NTP clock-step and replay limitations](/config/global-settings/#ntp).

QUIC listener sockets must finish closing before replacements bind. Closing endpoints get up to one second for best-effort close delivery, then their drivers are stopped locally so peer-controlled timers cannot delay reloads. If the previous generation's sockets do not retire within the five-second socket-release guard, shoes exits with an error rather than announcing a partially ready generation.

Candidate QUIC buffer sizes are used during DNS preparation, but `global_settings` admission caps change only at activation. DNS bootstrap over HTTP/3 or QUIC proxy chains therefore needs headroom under the live cap. A cap-increasing reload may require a restart if preparation cannot fit. Lowering a cap does not revoke existing reservations, including those made during preparation; new admissions are blocked until usage falls sufficiently. At cold startup, preparation uses the initial unlimited admission caps.

On macOS, edit the configured file path or use SIGHUP when writing through a hard-link alias in another directory. Automatic detection of such alias writes is backend-dependent. System-volume directory symlinks are resolved without watching their immutable links.

SIGINT/SIGTERM (or Ctrl-C on Windows) stop listeners and exit with status 0. Process shutdown does not wait for the TCP reload grace period.

## Private Names

A successful reload applies new `global_settings.tendns` keys and domains with
fresh caches, and a rejected reload leaves the running policy unchanged.
Connections draining after a reload keep the old policy for up to
`reload_grace_secs`, 300 seconds by default, including new destinations on
multiplexed connections opened before the reload. Setting `reload_grace_secs: 0`
in the same edit does not shorten that window. Restart Shoes when a change must
apply to every connection at once. A candidate also applies its own private-name
settings while being prepared. If it drops a domain but still uses a name from it,
such as a WireGuard peer, that name can be looked up in ordinary DNS even if the
reload is then rejected.

See [private names (tendns)](/dns/tendns/).
