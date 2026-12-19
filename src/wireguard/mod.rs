mod address_watch;
mod detour;
mod io;
#[cfg(test)]
mod obfuscation_tests;
mod tcp_outcomes;
/// Junk, handshake and padded packets vary in size, so a detour accepts any UDP payload.
const OBFUSCATED_MAX_DATAGRAM: usize = 65535;
#[cfg(test)]
#[path = "../../tests/cases/wireguard_support.rs"]
pub(crate) mod test_support;
#[cfg(test)]
mod tests;

use self::tcp_outcomes::TcpOutcomes;
use async_trait::async_trait;
use base64::{Engine, engine::general_purpose::STANDARD};
use gotatun::{
    device::{Device, DeviceBuilder, DeviceTransports, Peer, configure::PeerStats},
    noise::PresharedKey,
    phobos::{PhobosHandle, PhobosUdpFactory},
    x25519::{PublicKey, StaticSecret},
};
use ipnetwork::IpNetwork;
use parking_lot::Mutex;
use std::{
    collections::HashMap,
    fmt, io as stdio,
    net::{IpAddr, SocketAddr},
    sync::{Arc, OnceLock, atomic::Ordering},
    time::Duration,
};
use tokio::{
    sync::watch,
    task::{JoinHandle, JoinSet},
    time::Instant,
};
use tokio_util::sync::CancellationToken;

use crate::{
    address::{NetLocation, ResolvedLocation},
    async_stream::{AsyncMessageStream, AsyncStream},
    client_proxy_selector::ClientProxySelector,
    config::{
        ResolvedClientProxyConfig, ValidatedConfigs,
        wireguard::{WireguardDeviceConfig, WireguardPeer},
    },
    dns::DnsRegistry,
    ip_stack::driver::{PacketStack, StackHandle},
    resolver::{NativeResolver, Resolver, resolve_addresses},
    tcp::socket_connector::SocketConnector,
};

const REPORT_INTERVAL: Duration = Duration::from_secs(60);
const ENDPOINT_DNS_TIMEOUT: Duration = Duration::from_secs(10);
// WireGuard's REJECT_AFTER_TIME: sessions older than this cannot carry data. AmneziaWG can
// raise it per device.
const STALE_HANDSHAKE: Duration = Duration::from_secs(180);
// Grace period for a persistent-keepalive peer to finish re-handshaking after session expiry.
const HANDSHAKE_REFRESH_GRACE: Duration = Duration::from_secs(15);
// Bounds stale-peer DNS retries at five report intervals (300 seconds by default).
const MAX_REFRESH_BACKOFF_INTERVALS: u32 = 5;

fn canonical_socket_addr(mut address: SocketAddr) -> SocketAddr {
    address.set_ip(address.ip().to_canonical());
    address
}

struct Connector {
    name: String,
    active: Mutex<Option<Arc<ActiveEndpoint>>>,
    addresses: Vec<IpAddr>,
    routes: Vec<IpNetwork>,
}

#[derive(Clone)]
struct ActiveEndpoint {
    handle: StackHandle,
    carrier: Option<Arc<crate::client_proxy_chain::ClientProxyChain>>,
    admission: CancellationToken,
    tcp: Arc<TcpOutcomes>,
}

impl ActiveEndpoint {
    async fn dial<T>(&self, open: impl Future<Output = stdio::Result<T>>) -> stdio::Result<T> {
        if let Some(carrier) = &self.carrier {
            carrier.record_carrier_demand();
        }
        tokio::select! {
            biased;
            _ = self.admission.cancelled() => Err(stdio::ErrorKind::NotConnected.into()),
            result = open => result,
        }
    }
}

impl fmt::Debug for Connector {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WireguardConnector")
            .field("endpoint", &self.name)
            .finish()
    }
}
impl Connector {
    fn active(&self) -> stdio::Result<Arc<ActiveEndpoint>> {
        self.active.lock().clone().ok_or_else(|| {
            stdio::Error::new(
                stdio::ErrorKind::NotConnected,
                format!("WireGuard endpoint {} is not active", self.name),
            )
        })
    }
    fn reachable(&self, address: SocketAddr) -> bool {
        self.addresses
            .iter()
            .any(|ip| ip.is_ipv4() == address.is_ipv4())
            && self
                .routes
                .iter()
                .any(|network| network.contains(address.ip()))
    }
    async fn destinations(
        &self,
        resolver: &Arc<dyn Resolver>,
        target: &ResolvedLocation,
    ) -> stdio::Result<Vec<SocketAddr>> {
        let addresses = if let Some(address) = target.resolved_addr() {
            vec![address]
        } else {
            resolve_addresses(resolver, target.location()).await?
        };
        let addresses: Vec<_> = addresses
            .into_iter()
            .map(canonical_socket_addr)
            .filter(|address| self.reachable(*address))
            .collect();
        if addresses.is_empty() {
            return Err(stdio::Error::new(
                stdio::ErrorKind::AddrNotAvailable,
                "WireGuard destination has no allowed route or local address family",
            ));
        }
        Ok(addresses)
    }
}
#[async_trait]
impl SocketConnector for Connector {
    fn record_demand(&self) {
        let carrier = self
            .active
            .lock()
            .as_ref()
            .and_then(|active| active.carrier.clone());
        if let Some(carrier) = carrier {
            carrier.record_carrier_demand();
        }
    }

    async fn connect(
        &self,
        resolver: &Arc<dyn Resolver>,
        target: &ResolvedLocation,
    ) -> stdio::Result<Box<dyn AsyncStream>> {
        let active = self.active()?;
        let open = async {
            let addresses = self.destinations(resolver, target).await?;
            active
                .tcp
                .connect(addresses, |address| active.handle.connect(address))
                .await
        };
        let stream = active.tcp.measure(active.dial(open)).await?;
        Ok(Box::new(stream))
    }
    async fn connect_udp_bidirectional(
        &self,
        resolver: &Arc<dyn Resolver>,
        target: ResolvedLocation,
    ) -> stdio::Result<Box<dyn AsyncMessageStream>> {
        let active = self.active()?;
        let stream = active
            .dial(async {
                let address = self.destinations(resolver, &target).await?[0];
                active.handle.open_udp(address).await
            })
            .await?;
        Ok(Box::new(stream))
    }
    fn bind_interface(&self) -> Option<&str> {
        None
    }
}

struct PreparedPeer {
    config: Peer,
    endpoints: Vec<SocketAddr>,
}

impl PreparedPeer {
    async fn resolve(
        config: &WireguardDeviceConfig,
        peer_config: &WireguardPeer,
        resolver: &Arc<dyn Resolver>,
    ) -> stdio::Result<Self> {
        let mut peer = Peer::new(PublicKey::from(peer_config.public_key.0));
        peer.allowed_ips = peer_config
            .allowed_ips
            .iter()
            .map(|prefix| prefix.parse().map_err(stdio::Error::other))
            .collect::<stdio::Result<_>>()?;
        peer.preshared_key = peer_config
            .pre_shared_key
            .as_ref()
            .map(|key| PresharedKey::copy_from(&key.0));
        peer.keepalive =
            (peer_config.persistent_keepalive != 0).then_some(peer_config.persistent_keepalive);
        let endpoints = if let Some(endpoint) = &peer_config.endpoint {
            let address = NetLocation::from_str(endpoint, None)?;
            let endpoints: Vec<_> = resolve_endpoint(resolver, &address)
                .await?
                .into_iter()
                .filter(|address| config.can_reach_endpoint(*address))
                .collect();
            if endpoints.is_empty() {
                return Err(stdio::Error::new(
                    stdio::ErrorKind::AddrNotAvailable,
                    "WireGuard peer has no endpoint compatible with the listen address",
                ));
            }
            endpoints
        } else {
            Vec::new()
        };
        Ok(Self {
            config: peer,
            endpoints,
        })
    }
}

async fn resolve_endpoint(
    resolver: &Arc<dyn Resolver>,
    location: &NetLocation,
) -> stdio::Result<Vec<SocketAddr>> {
    let addresses =
        tokio::time::timeout(ENDPOINT_DNS_TIMEOUT, resolve_addresses(resolver, location))
            .await
            .map_err(|_| {
                stdio::Error::new(
                    stdio::ErrorKind::TimedOut,
                    "WireGuard endpoint DNS timed out",
                )
            })??;
    Ok(addresses.into_iter().map(canonical_socket_addr).collect())
}

struct PreparedEndpoint {
    config: WireguardDeviceConfig,
    peers: Vec<PreparedPeer>,
    connector: Arc<Connector>,
    global_limits: crate::config::GlobalLimits,
    outer_resolver: Arc<dyn Resolver>,
    report_interval: Duration,
}

#[derive(Default)]
pub(crate) struct Prepared {
    endpoints: Vec<PreparedEndpoint>,
    forbidden: Arc<[IpNetwork]>,
}

impl Prepared {
    pub async fn new(validated: &mut ValidatedConfigs) -> stdio::Result<Self> {
        Self::with_forbidden(validated, &[]).await
    }

    pub async fn with_forbidden(
        validated: &mut ValidatedConfigs,
        inherited: &[IpNetwork],
    ) -> stdio::Result<Self> {
        let mut pending = Vec::new();
        let mut connectors = HashMap::new();
        let ranges: Result<Vec<IpNetwork>, _> = validated
            .dns_groups
            .iter()
            .filter_map(|group| group.fake_ip.as_ref())
            .flat_map(|options| options.ipv4_range.iter().chain(options.ipv6_range.iter()))
            .map(|range| range.parse())
            .collect();
        let mut ranges = ranges.map_err(stdio::Error::other)?;
        ranges.extend_from_slice(inherited);
        if !ranges.is_empty()
            || (!validated.wireguard_endpoints.is_empty()
                && crate::config::protects_tun_endpoints(&validated.configs))
        {
            ranges.extend(
                crate::config::tun_endpoint_ips(&validated.configs)
                    .map(|ip| IpNetwork::from(ip.to_canonical())),
            );
            validated.validate_network_endpoints(&ranges)?;
        }
        ranges.sort_unstable();
        ranges.dedup();
        let forbidden: Arc<[_]> = ranges.into();
        let resolver = crate::dns::real_only(Arc::new(NativeResolver::new()), forbidden.clone());
        for config in &validated.wireguard_endpoints {
            config.validate()?;
            let mut peers = Vec::new();
            for peer_config in &config.peers {
                peers.push(PreparedPeer::resolve(config, peer_config, &resolver).await?);
            }
            let addresses = config
                .addresses
                .iter()
                .map(|address| {
                    address
                        .parse::<IpNetwork>()
                        .map(|network| network.ip())
                        .map_err(stdio::Error::other)
                })
                .collect::<stdio::Result<_>>()?;
            let connector = Arc::new(Connector {
                name: config.id.clone(),
                active: Mutex::new(None),
                addresses,
                routes: peers
                    .iter()
                    .flat_map(|peer| peer.config.allowed_ips.iter().copied())
                    .collect(),
            });
            connectors.insert(config.id.clone(), connector.clone());
            pending.push((peers, connector));
        }
        validated.visit_clients(&mut |client| {
            if let ResolvedClientProxyConfig::Wireguard(reference) = &mut client.protocol {
                reference.connector = Some(
                    connectors
                        .get(&reference.endpoint_id)
                        .ok_or_else(|| stdio::Error::other("unknown WireGuard endpoint"))?
                        .clone(),
                );
            }
            Ok(())
        })?;
        if let Some(catalog) = &mut validated.catalog {
            for node in catalog.nodes.values_mut() {
                if let crate::control::catalog::CatalogNode::Leaf(client) = node {
                    crate::config::resolved_visit::visit_client(client, &mut |client| {
                        if let ResolvedClientProxyConfig::Wireguard(reference) =
                            &mut client.protocol
                        {
                            // Probe pools include unselected leaves; fail at dial, not construction.
                            reference.connector = Some(
                                connectors
                                    .get(&reference.endpoint_id)
                                    .cloned()
                                    .unwrap_or_else(|| {
                                        Arc::new(Connector {
                                            name: reference.endpoint_id.clone(),
                                            active: Mutex::new(None),
                                            addresses: Vec::new(),
                                            routes: Vec::new(),
                                        })
                                    }),
                            );
                        }
                        Ok(())
                    })?;
                }
            }
        }
        // Endpoint chains share the prepared handles used by ordinary listeners and DNS.
        let mut endpoints = Vec::with_capacity(pending.len());
        for ((peers, connector), config) in pending.into_iter().zip(&validated.wireguard_endpoints)
        {
            let endpoint = PreparedEndpoint {
                config: config.clone(),
                peers,
                connector,
                global_limits: validated.global_limits,
                outer_resolver: resolver.clone(),
                report_interval: REPORT_INTERVAL,
            };
            endpoint.build_outer_chain()?;
            endpoints.push(endpoint);
        }
        Ok(Self {
            endpoints,
            forbidden,
        })
    }

    pub async fn start(&self, dns: &mut DnsRegistry, running: &mut Running) -> stdio::Result<()> {
        for endpoint in &self.endpoints {
            if running.reuse_retained(&endpoint.connector).await {
                continue;
            }
            let runtime = endpoint.start(dns).await?;
            running.endpoints.push(runtime);
        }
        Ok(())
    }

    pub(crate) async fn refresh_peers(&mut self) -> stdio::Result<()> {
        let mut failure = None;
        for endpoint in &mut self.endpoints {
            for (peer, current) in endpoint.config.peers.iter().zip(&mut endpoint.peers) {
                match PreparedPeer::resolve(&endpoint.config, peer, &endpoint.outer_resolver).await
                {
                    Ok(refreshed) => *current = refreshed,
                    Err(error) => {
                        failure.get_or_insert(error);
                    }
                }
            }
        }
        failure.map_or(Ok(()), Err)
    }
}

/// The device over shoes' sockets, or over the Phobos client wrapping them.
enum WireguardDevice {
    Plain(Device<(io::Factory, io::IpSink, io::IpSource)>),
    Phobos(Device<(PhobosUdpFactory<io::Factory>, io::IpSink, io::IpSource)>),
}

impl WireguardDevice {
    async fn wait(&mut self) {
        match self {
            Self::Plain(device) => device.wait().await,
            Self::Phobos(device) => device.wait().await,
        }
    }

    async fn peers(&self) -> Vec<PeerStats> {
        match self {
            Self::Plain(device) => device.peers().await,
            Self::Phobos(device) => device.peers().await,
        }
    }

    async fn refresh(&self, refresh: &mut StalePeerRefresh, name: &str, peers: &[PeerStats]) {
        match self {
            Self::Plain(device) => refresh.run(name, device, peers).await,
            Self::Phobos(device) => refresh.run(name, device, peers).await,
        }
    }

    /// Binds again, to the socket on `port` that the factory holds by now.
    async fn rebind(&self, port: u16) -> Result<(), gotatun::device::Error> {
        match self {
            Self::Plain(device) => device.set_listen_port(port).await,
            Self::Phobos(device) => device.set_listen_port(port).await,
        }
    }

    async fn stop(self) {
        match self {
            Self::Plain(device) => device.stop().await,
            Self::Phobos(device) => device.stop().await,
        }
    }
}

fn startup_error(error: gotatun::device::Error) -> stdio::Error {
    stdio::Error::other(format!("WireGuard device startup failed: {error}"))
}

/// Moves a Phobos client to a new source port when its server stops answering handshakes: a
/// filter that blocks one UDP flow blocks every retry from the same port.
struct PhobosPorts {
    handle: PhobosHandle,
    sockets: io::PortChanger,
}

impl PhobosPorts {
    /// Waits until a new port is needed. Never returns without anything that could change it.
    async fn needed(ports: Option<&Self>) -> &Self {
        match ports {
            Some(ports) => {
                ports.handle.new_port_needed().await;
                ports
            }
            None => std::future::pending().await,
        }
    }
}

struct EndpointRuntime {
    connector: Arc<Mutex<Arc<Connector>>>,
    cancel: CancellationToken,
    task: JoinHandle<()>,
}

impl EndpointRuntime {
    fn is_running(&self) -> bool {
        !self.cancel.is_cancelled() && !self.task.is_finished()
    }

    fn try_transfer(&self, previous: &Prepared, next: &Prepared) -> bool {
        let mut current = self.connector.lock();
        let Some(old) = previous
            .endpoints
            .iter()
            .find(|endpoint| Arc::ptr_eq(&endpoint.connector, &current))
        else {
            return false;
        };
        let Some(replacement) = next
            .endpoints
            .iter()
            .find(|endpoint| old.can_reuse(endpoint))
        else {
            return false;
        };
        if !self.is_running() {
            return false;
        }

        // Revoke pending dials from retired DNS, probes and selectors without
        // disturbing established flows on the shared stack.
        let Some(mut active) = current.active.lock().take() else {
            return false;
        };
        active.admission.cancel();
        Arc::make_mut(&mut active).admission = CancellationToken::new();
        *replacement.connector.active.lock() = Some(active);
        *current = replacement.connector.clone();
        true
    }
}

impl Drop for EndpointRuntime {
    fn drop(&mut self) {
        self.cancel.cancel();
        *self.connector.lock().active.lock() = None;
    }
}

#[derive(Default)]
pub(crate) struct Running {
    endpoints: Vec<EndpointRuntime>,
    // Only this prefix survives a failed activation attempt.
    retained_len: usize,
}

impl Running {
    #[cfg(test)]
    pub fn len(&self) -> usize {
        self.endpoints.len()
    }

    pub async fn retain_for_reload(&mut self, previous: &Prepared, next: &Prepared) {
        if previous.forbidden != next.forbidden {
            self.stop().await;
            return;
        }
        self.retained_len = 0;
        for index in 0..self.endpoints.len() {
            if self.endpoints[index].try_transfer(previous, next) {
                self.endpoints.swap(self.retained_len, index);
                self.retained_len += 1;
            }
        }
        self.stop_unretained().await;
    }

    async fn reuse_retained(&mut self, connector: &Arc<Connector>) -> bool {
        let Some(index) = self.endpoints[..self.retained_len]
            .iter()
            .position(|runtime| Arc::ptr_eq(&runtime.connector.lock(), connector))
        else {
            return false;
        };
        let runtime = &mut self.endpoints[index];
        if runtime.is_running() && connector.active.lock().is_some() {
            return true;
        }

        // A device can stop between handoff and activation. Its replacement
        // belongs to this attempt, not the retained prefix.
        runtime.cancel.cancel();
        let _ = (&mut runtime.task).await;
        self.endpoints.remove(index);
        self.retained_len -= 1;
        false
    }

    pub(crate) fn cancel(&self) {
        for endpoint in &self.endpoints {
            endpoint.cancel.cancel();
        }
    }

    pub async fn stop(&mut self) {
        self.retained_len = 0;
        self.stop_unretained().await;
    }

    pub async fn stop_unretained(&mut self) {
        for endpoint in &self.endpoints[self.retained_len..] {
            endpoint.cancel.cancel();
        }
        // Keep the task in the list until joined in case shutdown interrupts us.
        while self.endpoints.len() > self.retained_len {
            let endpoint = self.endpoints.last_mut().unwrap();
            let _ = (&mut endpoint.task).await;
            self.endpoints.pop();
        }
    }
}

impl PreparedEndpoint {
    fn can_reuse(&self, next: &Self) -> bool {
        // Client IDs depend on traversal order. Inbound selectors and detours own
        // generation-specific policy, so only compare independent direct clients.
        let WireguardDeviceConfig {
            id: _,
            private_key,
            addresses,
            peers,
            listen,
            bind_interface,
            peer_client_chain,
            mtu,
            mtu_clamped: _,
            amnezia,
            phobos,
            inbound,
            resource_limits,
        } = &self.config;
        let new = &next.config;
        if inbound.is_some()
            || new.inbound.is_some()
            || peer_client_chain.is_some()
            || new.peer_client_chain.is_some()
            || listen.is_some()
            || new.listen.is_some()
        {
            return false;
        }

        private_key == &new.private_key
            && addresses == &new.addresses
            && peers == &new.peers
            && bind_interface == &new.bind_interface
            && *mtu == new.mtu
            && amnezia == &new.amnezia
            && phobos == &new.phobos
            && resource_limits == &new.resource_limits
            && self.global_limits == next.global_limits
            && self
                .peers
                .iter()
                .map(|p| &p.endpoints)
                .eq(next.peers.iter().map(|p| &p.endpoints))
    }

    fn peers_for_socket(&self, local: Option<SocketAddr>) -> stdio::Result<Vec<Peer>> {
        self.peers
            .iter()
            .map(|prepared| {
                let mut peer = prepared.config.clone();
                if !prepared.endpoints.is_empty() {
                    // Candidates match the configured bind, but the socket may fall back to IPv4.
                    let endpoint = prepared
                        .endpoints
                        .iter()
                        .copied()
                        .find(|address| {
                            local.is_none_or(|local| local.is_ipv6() || address.is_ipv4())
                        })
                        .ok_or_else(|| {
                            stdio::Error::new(
                                stdio::ErrorKind::AddrNotAvailable,
                                "WireGuard peer has no endpoint compatible with the bound socket",
                            )
                        })?;
                    peer.endpoint = Some(endpoint);
                }
                Ok(peer)
            })
            .collect()
    }

    fn build_outer_chain(
        &self,
    ) -> stdio::Result<Option<Arc<crate::client_proxy_chain::ClientProxyChain>>> {
        let Some(config) = &self.config.peer_client_chain else {
            return Ok(None);
        };
        let chain = crate::tcp::chain_builder::build_client_proxy_chain_with_limits(
            config.hops.clone(),
            self.outer_resolver.clone(),
            self.global_limits,
        )?;
        if !chain.supports_udp() {
            return Err(crate::config::wireguard::invalid(format!(
                "WireGuard endpoint {} peer_client_chain does not support UDP",
                self.config.id,
            )));
        }
        Ok(Some(Arc::new(chain)))
    }

    async fn start(&self, dns: &mut DnsRegistry) -> stdio::Result<EndpointRuntime> {
        let config = &self.config;
        let inbound = if let Some(inbound) = &config.inbound {
            let resolver = dns.get_for_server(inbound.dns.as_ref());
            let rules = inbound.rules.clone().into_vec();
            let selector = Arc::new(
                crate::tcp::tcp_client_handler_factory::create_tcp_client_proxy_selector(
                    rules,
                    resolver.clone(),
                )?
                .with_sniff(inbound.sniff),
            );
            Some((selector, resolver))
        } else {
            None
        };
        let limits = config.limits();
        let mut stack = PacketStack::new(
            self.connector.addresses.clone(),
            config.mtu,
            inbound.is_some(),
            limits.clone(),
        )?;
        let resolver = self.outer_resolver.clone();
        // Rebuilding after preflight gives each start fresh pool indices and handler lifetimes.
        let outer_chain = self.build_outer_chain()?;
        let phobos = config
            .phobos
            .as_ref()
            .map(|phobos| phobos.to_gotatun())
            .transpose()?;
        // The detour starts before the factory that yields the handle; first connects are
        // covered by the device's bind.
        let reconnected = Arc::new(OnceLock::<PhobosHandle>::new());
        let on_connect = phobos.is_some().then(|| {
            let reconnected = reconnected.clone();
            Arc::new(move || {
                if let Some(handle) = reconnected.get() {
                    handle.address_changed();
                }
            }) as detour::ConnectHook
        });
        let (udp, released, peers, mut refresh, tx_gate) = if let Some(chain) = &outer_chain {
            let peers = self.peers_for_socket(None)?;
            let (sender, receiver, released) = detour::start(
                config.id.clone(),
                chain.clone(),
                resolver,
                peers.iter().map(|peer| peer.endpoint.unwrap()),
                stack.drops.clone(),
                if config.amnezia.is_some() || config.phobos.is_some() {
                    OBFUSCATED_MAX_DATAGRAM
                } else {
                    detour::MAX_DATAGRAM
                },
                on_connect,
            );
            log::info!("WireGuard endpoint {} using peer_client_chain", config.id);
            (
                io::Factory::detour(sender, receiver),
                released,
                peers,
                None,
                None,
            )
        } else {
            let (udp, released, local, gate) = io::Factory::new(
                config.listen,
                config.bind_interface.clone(),
                self.global_limits.wireguard_socket_buffer,
            )?;
            let peers = self.peers_for_socket(Some(local))?;
            log::info!("WireGuard endpoint {} listening on {local}", config.id);
            let refresh = StalePeerRefresh::new(self, local);
            (udp, released, peers, refresh, Some(gate))
        };
        if config.mtu_clamped {
            log::warn!(
                "WireGuard endpoint {} MTU clamped to {} because obfuscation overhead is large",
                config.id,
                config.mtu,
            );
        }
        // Only the direct path needs a watcher; a detour reconnects through `on_connect`.
        let watch_targets = (phobos.is_some() && outer_chain.is_none()).then(|| {
            watch::Sender::new(
                peers
                    .iter()
                    .filter_map(|peer| peer.endpoint)
                    .collect::<Vec<_>>(),
            )
        });
        let builder = DeviceBuilder::new()
            .with_private_key(StaticSecret::from(config.private_key.0))
            .with_peers(peers)
            .with_ip_pair(
                io::IpSink {
                    sender: stack.input.clone(),
                    wake: stack.handle.wake.clone(),
                    mtu: config.mtu,
                    drops: stack.drops.clone(),
                },
                io::IpSource::new(stack.output.take().unwrap(), tx_gate, config.mtu),
            );
        #[cfg(unix)]
        let builder = match &config.amnezia {
            Some(amnezia) => builder.with_amnezia(amnezia.to_gotatun()?),
            None => builder,
        };
        let (mut device, phobos_handle, phobos_ports) = match phobos {
            Some(phobos) => {
                let sockets = udp.port_changer(
                    config.listen,
                    config.bind_interface.clone(),
                    self.global_limits.wireguard_socket_buffer,
                );
                let (udp, handle) = PhobosUdpFactory::new(udp, phobos)
                    .map_err(|error| startup_error(error.into()))?;
                let _ = reconnected.set(handle.clone());
                let device = builder
                    .with_udp(udp)
                    .with_phobos_handle(handle.clone())
                    .build()
                    .await
                    .map_err(startup_error)?;
                let ports = sockets.map(|sockets| PhobosPorts {
                    handle: handle.clone(),
                    sockets,
                });
                (WireguardDevice::Phobos(device), Some(handle), ports)
            }
            None => {
                let device = builder.with_udp(udp).build().await.map_err(startup_error)?;
                (WireguardDevice::Plain(device), None, None)
            }
        };
        let tcp = Arc::new(TcpOutcomes::default());
        *self.connector.active.lock() = Some(Arc::new(ActiveEndpoint {
            handle: stack.handle.clone(),
            carrier: outer_chain,
            admission: CancellationToken::new(),
            tcp: tcp.clone(),
        }));
        let connector = Arc::new(Mutex::new(self.connector.clone()));
        let current = connector.clone();
        let report_interval = self.report_interval;
        let bind_interface = config.bind_interface.clone();
        let cancel = CancellationToken::new();
        let shutdown = cancel.clone();
        let task = tokio::spawn(crate::network_tasks::inherit(async move {
            let mut tasks = JoinSet::new();
            let mut inbound_udp_count = None;
            if let Some((selector, resolver)) = inbound {
                inbound_udp_count = Some(spawn_inbound(
                    &mut tasks, &mut stack, selector, resolver, limits,
                ));
            }
            if let Some(handle) = phobos_handle
                && let Some(targets) = &watch_targets
            {
                tasks.spawn(address_watch::run(
                    targets.subscribe(),
                    address_watch::OsProbe {
                        interface: bind_interface,
                    },
                    address_watch::WATCH_INTERVAL,
                    move || handle.address_changed(),
                ));
            }
            let mut report = tokio::time::interval(report_interval);
            report.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            let failed = loop {
                tokio::select! {
                    biased;
                    _ = shutdown.cancelled() => break false,
                    _ = device.wait() => break true,
                    _ = &mut stack.done => break true,
                    _ = tasks.join_next(), if !tasks.is_empty() => break true,
                    ports = PhobosPorts::needed(phobos_ports.as_ref()) => {
                        let name = current.lock().name.clone();
                        let local = match ports.sockets.open() {
                            Ok(local) => local,
                            // The next unanswered handshake asks again.
                            Err(error) => {
                                log::warn!(
                                    "WireGuard endpoint {name} could not open a new source port: {error}"
                                );
                                continue;
                            }
                        };
                        log::info!(
                            "WireGuard endpoint {name} gets no answer to handshakes, moving to {local}"
                        );
                        if let Err(error) = device.rebind(local.port()).await {
                            log::error!("WireGuard endpoint {name} could not rebind: {error}");
                            break true;
                        }
                    }
                    _ = report.tick() => {
                        let name = current.lock().name.clone();
                        log::info!(
                            "WireGuard endpoint {name} tcp_flows={} outbound_udp_flows={} inbound_udp_destinations={} {} \
                             {tcp} tcp_expired={} tcp_limit_rejected={} tcp_limit_deferred={} \
                             synack_established={} synack_ignored={} synack_unmatched={} synack_late={}",
                            stack.counts.tcp.load(Ordering::Relaxed),
                            stack.counts.outbound_udp.load(Ordering::Relaxed),
                            inbound_udp_count.as_ref().map_or(0, |count| count.snapshot().active),
                            stack.drops,
                            stack.counts.tcp_expired.load(Ordering::Relaxed),
                            stack.counts.tcp_limit_rejected.load(Ordering::Relaxed),
                            stack.counts.tcp_limit_deferred.load(Ordering::Relaxed),
                            stack.counts.synack_established.load(Ordering::Relaxed),
                            stack.counts.synack_ignored.load(Ordering::Relaxed),
                            stack.counts.synack_unmatched.load(Ordering::Relaxed),
                            stack.counts.synack_late.load(Ordering::Relaxed),
                        );
                        let peers = device.peers().await;
                        for peer in &peers {
                            log::info!(
                                "WireGuard endpoint {name} peer={} handshake_age={:?} rx_bytes={} tx_bytes={}",
                                STANDARD.encode(peer.peer.public_key.as_bytes()),
                                peer.stats.last_handshake,
                                peer.stats.rx_bytes,
                                peer.stats.tx_bytes,
                            );
                        }
                        // A stale peer may have been re-resolved since the last report.
                        if let Some(targets) = &watch_targets {
                            let endpoints: Vec<_> =
                                peers.iter().filter_map(|peer| peer.peer.endpoint).collect();
                            targets.send_if_modified(|current| {
                                let changed = *current != endpoints;
                                *current = endpoints;
                                changed
                            });
                        }
                        if let Some(refresh) = &mut refresh {
                            tokio::select! {
                                biased;
                                _ = shutdown.cancelled() => break false,
                                _ = device.refresh(refresh, &name, &peers) => {}
                            }
                        }
                    }
                }
            };
            let name = {
                let connector = current.lock();
                *connector.active.lock() = None;
                connector.name.clone()
            };
            if failed {
                log::error!("WireGuard endpoint {name} stopped unexpectedly; routes remain closed");
            }
            tasks.shutdown().await;
            device.stop().await;
            drop(phobos_ports);
            // GotaTun aborts buffered socket tasks during stop; their destruction releases the bind.
            let _ = released.await;
            log::info!("WireGuard endpoint {name} stopped; {}", stack.drops);
            drop(stack);
        }));
        Ok(EndpointRuntime {
            connector,
            cancel,
            task,
        })
    }
}

/// How old a session of this device can get and still carry data.
fn session_lifetime(config: &WireguardDeviceConfig) -> Duration {
    config
        .amnezia
        .as_ref()
        .and_then(|amnezia| amnezia.to_gotatun().ok())
        .and_then(|amnezia| amnezia.timings.reject_after_time)
        .map_or(STALE_HANDSHAKE, |range| STALE_HANDSHAKE.max(*range.end()))
}

/// Re-resolves configured peer hostnames for direct-mode peers whose handshake went stale.
/// Healthy peers are never touched, so authenticated roaming addresses are preserved.
struct StalePeerRefresh {
    peers: Vec<HostnamePeer>,
    resolver: Arc<dyn Resolver>,
    listen: Option<SocketAddr>,
    local: SocketAddr,
    started: Instant,
    interval: Duration,
    session_lifetime: Duration,
}

struct HostnamePeer {
    public_key: PublicKey,
    location: NetLocation,
    retry_at: Instant,
    backoff: Duration,
    last_handshake_at: Option<Instant>,
}

struct DuePeer {
    index: usize,
    previous: Option<SocketAddr>,
    last_handshake_at: Option<Instant>,
}

struct EndpointUpdate {
    public_key: PublicKey,
    previous: Option<SocketAddr>,
    address: SocketAddr,
    last_handshake_at: Option<Instant>,
}

impl StalePeerRefresh {
    fn new(endpoint: &PreparedEndpoint, local: SocketAddr) -> Option<Self> {
        let started = Instant::now();
        let peers: Vec<_> = endpoint
            .config
            .peers
            .iter()
            .filter_map(|peer| {
                let location = NetLocation::from_str(peer.endpoint.as_deref()?, None).ok()?;
                location.address().hostname()?;
                Some(HostnamePeer {
                    public_key: PublicKey::from(peer.public_key.0),
                    location,
                    retry_at: started,
                    backoff: endpoint.report_interval,
                    last_handshake_at: None,
                })
            })
            .collect();
        (!peers.is_empty()).then(|| Self {
            peers,
            resolver: endpoint.outer_resolver.clone(),
            listen: endpoint.config.listen,
            local,
            started,
            interval: endpoint.report_interval,
            session_lifetime: session_lifetime(&endpoint.config),
        })
    }

    /// Computes how long a peer can go without a new handshake before hostname refresh runs.
    ///
    /// Idle peers with `persistent_keepalive` do not rekey on keepalive packets until the session
    /// expires at `REJECT_AFTER_TIME`, then re-handshake on the next keepalive tick.
    fn stale_threshold(session_lifetime: Duration, keepalive: Option<u16>) -> Duration {
        match keepalive.filter(|&seconds| seconds > 0) {
            Some(seconds) => session_lifetime
                .saturating_add(Duration::from_secs(u64::from(seconds)))
                .saturating_add(HANDSHAKE_REFRESH_GRACE),
            None => session_lifetime,
        }
    }

    fn is_stale_at(
        started: Instant,
        interval: Duration,
        session_lifetime: Duration,
        last_handshake: Option<Duration>,
        last_handshake_at: Option<Instant>,
        keepalive: Option<u16>,
        now: Instant,
    ) -> bool {
        let threshold = Self::stale_threshold(session_lifetime, keepalive);
        match (last_handshake, last_handshake_at) {
            (Some(age), _) => age >= threshold,
            // GotaTun drops expired sessions at REJECT_AFTER_TIME, clearing `last_handshake` to
            // None before a configured persistent keepalive fires its next handshake.
            (None, Some(at)) => now.duration_since(at) >= threshold,
            (None, None) => now.duration_since(started) >= interval,
        }
    }

    fn is_stale(
        &self,
        last_handshake: Option<Duration>,
        last_handshake_at: Option<Instant>,
        keepalive: Option<u16>,
        now: Instant,
    ) -> bool {
        Self::is_stale_at(
            self.started,
            self.interval,
            self.session_lifetime,
            last_handshake,
            last_handshake_at,
            keepalive,
            now,
        )
    }

    fn compatible(&self, address: SocketAddr) -> bool {
        crate::config::wireguard::can_reach_endpoint(self.listen, address)
            && (self.local.is_ipv6() || address.is_ipv4())
    }

    fn collect_due(&mut self, stats: &[PeerStats]) -> Vec<DuePeer> {
        let now = Instant::now();
        let started = self.started;
        let interval = self.interval;
        let session_lifetime = self.session_lifetime;
        let stats_by_key: HashMap<_, _> = stats
            .iter()
            .map(|entry| (entry.peer.public_key, entry))
            .collect();
        let mut due = Vec::new();
        for (index, peer) in self.peers.iter_mut().enumerate() {
            let Some(&current) = stats_by_key.get(&peer.public_key) else {
                continue;
            };
            if let Some(age) = current.stats.last_handshake {
                let observed = now.checked_sub(age).unwrap_or(now);
                peer.last_handshake_at = Some(
                    peer.last_handshake_at
                        .map_or(observed, |previous| previous.max(observed)),
                );
            }
            let stale = Self::is_stale_at(
                started,
                interval,
                session_lifetime,
                current.stats.last_handshake,
                peer.last_handshake_at,
                current.peer.keepalive,
                now,
            );
            if !stale {
                peer.retry_at = now;
                peer.backoff = interval;
                continue;
            }
            if now < peer.retry_at {
                continue;
            }
            peer.retry_at = now + peer.backoff;
            peer.backoff = (peer.backoff * 2).min(interval * MAX_REFRESH_BACKOFF_INTERVALS);
            due.push(DuePeer {
                index,
                previous: current.peer.endpoint,
                last_handshake_at: peer.last_handshake_at,
            });
        }
        due
    }

    async fn resolve_updates(&self, name: &str, due: &[DuePeer]) -> Vec<EndpointUpdate> {
        let resolved = futures::future::join_all(
            due.iter()
                .map(|entry| resolve_endpoint(&self.resolver, &self.peers[entry.index].location)),
        )
        .await;
        let mut updates = Vec::new();
        for (entry, result) in due.iter().zip(resolved) {
            let peer = &self.peers[entry.index];
            match result.map(|addresses| addresses.into_iter().find(|a| self.compatible(*a))) {
                Ok(Some(address)) if entry.previous != Some(address) => {
                    updates.push(EndpointUpdate {
                        public_key: peer.public_key,
                        previous: entry.previous,
                        address,
                        last_handshake_at: entry.last_handshake_at,
                    });
                }
                Ok(Some(_)) => {}
                Ok(None) => log::warn!(
                    "WireGuard endpoint {name} peer hostname {} has no address compatible with {}",
                    peer.location,
                    self.local
                ),
                Err(error) => log::warn!(
                    "WireGuard endpoint {name} peer hostname {} refresh failed: {error}",
                    peer.location
                ),
            }
        }
        updates
    }

    async fn apply_updates<T: DeviceTransports>(
        &self,
        name: &str,
        device: &Device<T>,
        updates: Vec<EndpointUpdate>,
    ) {
        let applied = device
            .write(async |device| {
                // Rechecks under the write lock so a handshake or roam since the snapshot wins.
                let current = device.peers().await;
                let current_by_key: HashMap<_, _> = current
                    .iter()
                    .map(|peer| (peer.peer.public_key, peer))
                    .collect();
                let now = Instant::now();
                let mut applied = Vec::new();
                for update in updates {
                    let unchanged = current_by_key.get(&update.public_key).is_some_and(|peer| {
                        peer.peer.endpoint == update.previous
                            && self.is_stale(
                                peer.stats.last_handshake,
                                update.last_handshake_at,
                                peer.peer.keepalive,
                                now,
                            )
                    });
                    if unchanged
                        && device
                            .modify_peer(&update.public_key, |peer| {
                                peer.set_endpoint(Some(update.address))
                            })
                            .await
                    {
                        applied.push(update);
                    }
                }
                applied
            })
            .await;
        match applied {
            Ok(applied) => {
                for update in applied {
                    log::info!(
                        "WireGuard endpoint {name} peer={} stale endpoint {:?} re-resolved to {}",
                        STANDARD.encode(update.public_key.as_bytes()),
                        update.previous,
                        update.address,
                    );
                }
            }
            Err(error) => {
                log::warn!("WireGuard endpoint {name} peer endpoint refresh failed: {error}");
            }
        }
    }

    async fn run<T: DeviceTransports>(
        &mut self,
        name: &str,
        device: &Device<T>,
        stats: &[PeerStats],
    ) {
        let due = self.collect_due(stats);
        if due.is_empty() {
            return;
        }
        let updates = self.resolve_updates(name, &due).await;
        if updates.is_empty() {
            return;
        }
        self.apply_updates(name, device, updates).await;
    }
}

fn spawn_inbound(
    tasks: &mut JoinSet<()>,
    stack: &mut PacketStack,
    selector: Arc<ClientProxySelector>,
    resolver: Arc<dyn Resolver>,
    limits: crate::config::tun::TunResourceLimits,
) -> Arc<crate::resources::Budget> {
    let udp = stack.udp.take().unwrap();
    let (reader, writer) = crate::tun::udp_handler::UdpHandler::new(
        udp,
        stack.replies.clone(),
        stack.handle.wake.clone(),
    )
    .split();
    let manager = crate::tun::udp_manager::TunUdpManager::new(
        reader,
        writer,
        selector.clone(),
        resolver.clone(),
        limits,
    );
    let udp_count = manager.destination_counter();
    crate::network_tasks::spawn_in(tasks, async move {
        if let Err(error) = manager.run().await {
            log::warn!("WireGuard UDP forwarding stopped: {error}");
        }
    });
    let mut tcp = stack.tcp.take().unwrap();
    crate::network_tasks::spawn_in(tasks, async move {
        let mut flows = JoinSet::new();
        loop {
            let connection = tokio::select! {
                connection = tcp.recv() => match connection {
                    Some(connection) => connection,
                    None => break,
                },
                _ = flows.join_next(), if !flows.is_empty() => continue,
            };
            let selector = selector.clone();
            let resolver = resolver.clone();
            crate::network_tasks::spawn_in(&mut flows, async move {
                log::debug!(
                    "WireGuard TCP {} -> {}",
                    connection.source,
                    connection.target
                );
                let target =
                    NetLocation::from_ip_addr(connection.target.ip(), connection.target.port());
                let _ = crate::tun::handle_tcp_connection(
                    connection.connection,
                    target,
                    selector,
                    resolver,
                    Some(connection.source),
                )
                .await;
            });
        }
    });
    udp_count
}
