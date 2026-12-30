// Allow the stack to send ICMP feedback for packets above the local MTU,
// but bound each queued packet by the largest supported peer MTU.
pub(crate) const MAX_IP_MTU: usize = 1500;

pub(crate) mod capsules;
mod carrier;
#[cfg(test)]
mod carrier_tests;
mod dns;
#[cfg(test)]
mod framing_tests;
pub(crate) mod h3;
mod http2;
mod l4;
#[cfg(test)]
mod l4_tests;
#[cfg(test)]
mod proxy_target_tests;
mod stack;
mod tcp_proxy;
#[cfg(test)]
mod tcp_proxy_tests;
#[cfg(test)]
mod tests;
mod transport;
mod udp_proxy;
#[cfg(test)]
mod udp_proxy_tests;

use std::{
    collections::{HashMap, VecDeque},
    fmt, io,
    net::SocketAddr,
    sync::{Arc, OnceLock},
    time::Duration,
};

use async_trait::async_trait;
use tokio::{
    sync::Mutex,
    time::{Instant, timeout},
};

use crate::{
    address::{NetLocation, ResolvedLocation},
    async_stream::{AsyncMessageStream, AsyncStream},
    client_proxy_chain::{ClientProxyChain, local_target},
    config::{GlobalLimits, MasqueNetwork, Transport},
    resolver::{Resolver, resolve_addresses},
    tcp::socket_connector::SocketConnector,
};

use tcp_proxy::{ConnectTcpH2Client, ConnectTcpH3Client, TcpProxyMode};
use udp_proxy::{ConnectUdpH2Client, ConnectUdpH3Client};

type ResolvedMasqueConfig = crate::config::MasqueClientConfig<crate::config::ResolvedClientChain>;

struct Connector {
    carrier: Option<Arc<OnceLock<ClientProxyChain>>>,
    endpoint: NetLocation,
    bind_interface: Option<String>,
    limits: GlobalLimits,
    outer: Arc<dyn Resolver>,
    config: ResolvedMasqueConfig,
    session: Mutex<Session>,
    cache: dns::Cache,
}

#[derive(Debug)]
struct Destinations {
    ready: VecDeque<SocketAddr>,
    pending: Option<(u16, dns::PendingLookup)>,
}

fn no_matching_family() -> io::Error {
    io::Error::new(
        io::ErrorKind::AddrNotAvailable,
        "MASQUE has no assigned address for the destination family",
    )
}

impl Destinations {
    async fn next(&mut self, stack: &stack::Stack) -> Option<SocketAddr> {
        loop {
            while let Some(mut addr) = self.ready.pop_front() {
                addr.set_ip(addr.ip().to_canonical());
                if stack
                    .addresses
                    .iter()
                    .any(|ip| ip.is_ipv4() == addr.is_ipv4())
                {
                    return Some(addr);
                }
            }
            // Only wait for late DNS after exhausting the first family's addresses.
            let (port, pending) = self.pending.take()?;
            let ips = pending.await.ok()?.ok()?;
            self.ready
                .extend(ips.into_iter().map(|ip| SocketAddr::new(ip, port)));
        }
    }
}

#[derive(Default)]
struct Session {
    created: Option<Instant>,
    stack: Option<Arc<stack::Stack>>,
    l4: Option<l4::Client>,
    proxy: Option<Arc<ProxyClient>>,
    retry_after: Option<Instant>,
}

enum ProxyClient {
    H2Tcp(ConnectTcpH2Client),
    H3Tcp(ConnectTcpH3Client),
    H2Udp(ConnectUdpH2Client, Option<ConnectTcpH2Client>),
    H3Udp(ConnectUdpH3Client, Option<ConnectTcpH3Client>),
}

impl ProxyClient {
    fn closed(&self) -> bool {
        match self {
            Self::H2Tcp(client) => client.closed(),
            Self::H3Tcp(client) => client.closed(),
            Self::H2Udp(client, _) => client.closed(),
            Self::H3Udp(client, _) => client.closed(),
        }
    }

    async fn connect_tcp(&self, target: &NetLocation) -> io::Result<Box<dyn AsyncStream>> {
        match self {
            Self::H2Tcp(client) | Self::H2Udp(_, Some(client)) => client.connect_tcp(target).await,
            Self::H3Tcp(client) | Self::H3Udp(_, Some(client)) => client.connect_tcp(target).await,
            _ => Err(io::ErrorKind::Unsupported.into()),
        }
    }

    async fn connect_udp(&self, target: &NetLocation) -> io::Result<Box<dyn AsyncMessageStream>> {
        match self {
            Self::H2Udp(client, _) => client.connect_udp(target).await,
            Self::H3Udp(client, _) => client.connect_udp(target).await,
            _ => Err(io::ErrorKind::Unsupported.into()),
        }
    }
}

fn proxy_modes<C>(
    config: &crate::config::MasqueClientConfig<C>,
) -> io::Result<(TcpProxyMode, String)> {
    let Some(uri) = &config.uri else {
        return Ok((
            TcpProxyMode::ClassicConnect,
            udp_proxy::default_template(&config.sni_authority()),
        ));
    };
    if config.network.is_dual_proxy() && !uri.contains(['{', '}']) {
        let origin = crate::config::client::parse_masque_uri(uri)?;
        if origin.path() != "/" || origin.query().is_some() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "expected a MASQUE HTTPS origin or URI template",
            ));
        }
        let authority = origin.authority().unwrap().as_str();
        return Ok((
            TcpProxyMode::connect_tcp(authority),
            udp_proxy::default_template(authority),
        ));
    }
    tcp_proxy::validate_template(uri)?;
    // A combined proxy can name either well-known endpoint. Custom templates
    // can serve both protocols, distinguished by the :protocol header.
    let (tcp, udp) = if config.network.is_dual_proxy() {
        (
            uri.replacen("/.well-known/masque/udp/", "/.well-known/masque/tcp/", 1),
            uri.replacen("/.well-known/masque/tcp/", "/.well-known/masque/udp/", 1),
        )
    } else {
        (uri.clone(), uri.clone())
    };
    Ok((TcpProxyMode::ConnectTcp { uri_template: tcp }, udp))
}

impl fmt::Debug for Connector {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Masque")
            .field("endpoint", &self.endpoint)
            .finish_non_exhaustive()
    }
}

pub(crate) fn validate_config(config: &crate::config::MasqueClientConfig) -> io::Result<()> {
    transport::headers(config)?;
    if !config.network.is_ip_tunnel() && config.network != MasqueNetwork::H3L4Proxy {
        proxy_modes(config)?;
    }
    let alpn = if config.network.transport() == Transport::Tcp {
        "h2"
    } else {
        "h3"
    };
    transport::tls_config(config, alpn).map(drop)
}

// The HTTP/3 driver can retain a connection after the caller cancels a dial.
struct PendingTunnel(Option<quinn::Connection>);

impl Drop for PendingTunnel {
    fn drop(&mut self) {
        if let Some(conn) = self.0.take() {
            conn.close(0u32.into(), b"MASQUE setup cancelled");
        }
    }
}

pub(crate) fn connector(
    endpoint: NetLocation,
    bind_interface: Option<String>,
    limits: GlobalLimits,
    outer: Arc<dyn Resolver>,
    config: impl Into<ResolvedMasqueConfig>,
) -> io::Result<Arc<dyn SocketConnector>> {
    let mut config = config.into();
    let carrier = config
        .peer_client_chain
        .take()
        .map(|chain| {
            crate::tcp_factory::chain_builder::build_client_proxy_chain_with_limits(
                chain.hops,
                outer.clone(),
                limits,
            )
            .map(|built| Arc::new(OnceLock::from(built)))
        })
        .transpose()?;
    Ok(Arc::new(Connector {
        carrier,
        endpoint,
        bind_interface,
        limits,
        outer,
        cache: Default::default(),
        config,
        session: Mutex::default(),
    }))
}

struct PreparedEndpoint {
    id: String,
    canonical_key: serde_yaml::Value,
    connector: Arc<Connector>,
    reusable: bool,
    outer_resolver: Arc<dyn Resolver>,
}

#[derive(Default)]
pub(crate) struct Prepared {
    endpoints: Vec<PreparedEndpoint>,
    limits: GlobalLimits,
    forbidden: Arc<[ipnetwork::IpNetwork]>,
    private: Option<Arc<crate::config::PrivateDns>>,
}

fn chain_contains_wireguard(chain: &crate::config::ResolvedClientChain) -> bool {
    chain.hops.iter().any(|hop| match hop {
        crate::config::ResolvedClientHop::Single(client) => {
            client.protocol.is_wireguard()
                || client
                    .protocol
                    .peer_chain()
                    .is_some_and(chain_contains_wireguard)
        }
        crate::config::ResolvedClientHop::Choice(choice) => {
            choice.members.iter().any(chain_contains_wireguard)
        }
    })
}

fn chain_is_generation_scoped(chain: &crate::config::ResolvedClientChain) -> bool {
    chain.hops.iter().any(|hop| match hop {
        crate::config::ResolvedClientHop::Single(client) => {
            client.protocol.is_wireguard()
                || client
                    .protocol
                    .peer_chain()
                    .is_some_and(chain_is_generation_scoped)
        }
        crate::config::ResolvedClientHop::Choice(choice) => {
            choice.group_type != crate::config::GroupType::RoundRobin
                || choice.members.iter().any(chain_is_generation_scoped)
        }
    })
}

fn attach_connector_to_client(
    client: &mut crate::config::ResolvedClientConfig,
    connectors: &HashMap<String, Arc<dyn SocketConnector>>,
    required: bool,
) -> io::Result<()> {
    if let crate::config::ResolvedClientProxyConfig::Masque(reference) = &mut client.protocol {
        if let Some(connector) = connectors.get(&reference.endpoint_id) {
            reference.connector = Some(connector.clone());
        } else if required {
            return Err(io::Error::other("unknown MASQUE endpoint"));
        }
    }
    Ok(())
}

impl Prepared {
    #[cfg_attr(not(any(test, feature = "ffi")), allow(dead_code))]
    pub(crate) fn new(
        validated: &mut crate::config::ValidatedConfigs,
        previous: Option<&Self>,
    ) -> io::Result<Self> {
        Self::with_forbidden(validated, &[], previous)
    }

    pub(crate) fn with_forbidden(
        validated: &mut crate::config::ValidatedConfigs,
        inherited: &[ipnetwork::IpNetwork],
        previous: Option<&Self>,
    ) -> io::Result<Self> {
        let ranges: Result<Vec<ipnetwork::IpNetwork>, _> = validated
            .dns_groups
            .iter()
            .filter_map(|group| group.fake_ip.as_ref())
            .flat_map(|options| options.ipv4_range.iter().chain(options.ipv6_range.iter()))
            .map(|range| range.parse())
            .collect();
        let mut ranges = ranges.map_err(io::Error::other)?;
        ranges.extend_from_slice(inherited);
        if !ranges.is_empty()
            || (!validated.masque_endpoints.is_empty()
                && crate::config::protects_tun_endpoints(&validated.configs))
        {
            ranges.extend(
                crate::config::tun_endpoint_ips(&validated.configs)
                    .map(|ip| ipnetwork::IpNetwork::from(ip.to_canonical())),
            );
            validated.validate_network_endpoints(&ranges)?;
        }
        ranges.sort_unstable();
        ranges.dedup();
        let forbidden: Arc<[_]> = ranges.into();
        let private = validated.dns_groups.private.clone();
        let limits = validated.global_limits;
        let resolver = crate::dns::direct_system_resolver(forbidden.clone(), private.as_deref());

        let previous_reusable: HashMap<&serde_yaml::Value, Arc<Connector>> = match previous {
            Some(prev)
                if prev.limits == limits
                    && prev.forbidden == forbidden
                    && prev.private == private =>
            {
                prev.endpoints
                    .iter()
                    .filter(|endpoint| endpoint.reusable)
                    .map(|endpoint| (&endpoint.canonical_key, endpoint.connector.clone()))
                    .collect()
            }
            _ => HashMap::new(),
        };

        let mut endpoints = Vec::with_capacity(validated.masque_endpoints.len());
        let mut connectors: HashMap<String, Arc<dyn SocketConnector>> =
            HashMap::with_capacity(validated.masque_endpoints.len());

        // masque_endpoints is populated in bottom-up post-order, so inner MASQUE
        // carriers are already present in `connectors` before building outer endpoints.
        for spec in &validated.masque_endpoints {
            let generation_scoped = spec
                .settings
                .peer_client_chain
                .as_ref()
                .is_some_and(chain_is_generation_scoped);
            let reusable = !generation_scoped;
            let connector = if reusable
                && let Some(existing) = previous_reusable.get(&spec.canonical_key)
            {
                existing.clone()
            } else {
                let mut settings = spec.settings.clone();
                let carrier = match settings.peer_client_chain.take() {
                    None => None,
                    Some(chain) if chain_contains_wireguard(&chain) => {
                        // WireGuard connectors are prepared right after MASQUE so WireGuard
                        // carrier snapshots also receive shared MASQUE connectors; finalize_carriers
                        // completes WireGuard-backed MASQUE carriers immediately afterward.
                        Some(Arc::new(OnceLock::new()))
                    }
                    Some(mut chain) => {
                        crate::config::resolved_visit::visit_chain(&mut chain, &mut |client| {
                            attach_connector_to_client(client, &connectors, true)
                        })?;
                        let built =
                            crate::tcp_factory::chain_builder::build_client_proxy_chain_with_limits(
                                chain.hops,
                                resolver.clone(),
                                limits,
                            )?;
                        Some(Arc::new(OnceLock::from(built)))
                    }
                };
                Arc::new(Connector {
                    carrier,
                    endpoint: spec.endpoint.clone(),
                    bind_interface: spec.bind_interface.clone(),
                    limits,
                    outer: resolver.clone(),
                    cache: Default::default(),
                    config: settings,
                    session: Mutex::default(),
                })
            };
            let shared: Arc<dyn SocketConnector> = connector.clone();
            connectors.insert(spec.id.clone(), shared);
            endpoints.push(PreparedEndpoint {
                id: spec.id.clone(),
                canonical_key: spec.canonical_key.clone(),
                connector,
                reusable,
                outer_resolver: resolver.clone(),
            });
        }

        validated
            .visit_clients(&mut |client| attach_connector_to_client(client, &connectors, true))?;
        if let Some(catalog) = &mut validated.catalog {
            for node in catalog.nodes.values_mut() {
                if let crate::control::catalog::CatalogNode::Leaf(client) = node {
                    crate::config::resolved_visit::visit_client(client, &mut |client| {
                        attach_connector_to_client(client, &connectors, false)
                    })?;
                }
            }
        }

        Ok(Self {
            endpoints,
            limits,
            forbidden,
            private,
        })
    }

    pub(crate) fn finalize_carriers(
        &self,
        validated: &crate::config::ValidatedConfigs,
    ) -> io::Result<()> {
        for (prepared, spec) in self.endpoints.iter().zip(&validated.masque_endpoints) {
            debug_assert_eq!(prepared.id, spec.id);
            if let Some(cell) = &prepared.connector.carrier
                && cell.get().is_none()
            {
                let chain = spec
                    .settings
                    .peer_client_chain
                    .as_ref()
                    .ok_or_else(|| io::Error::other("missing deferred MASQUE carrier chain"))?;
                let built =
                    crate::tcp_factory::chain_builder::build_client_proxy_chain_with_limits(
                        chain.hops.clone(),
                        prepared.outer_resolver.clone(),
                        self.limits,
                    )?;
                let _ = cell.set(built);
            }
        }
        Ok(())
    }
}

async fn open_endpoint<T, F: Future<Output = io::Result<T>>>(
    outer: &Arc<dyn Resolver>,
    endpoint: &NetLocation,
    setup_timeout: Duration,
    dial: impl Fn(SocketAddr) -> F,
) -> io::Result<T> {
    let deadline = Instant::now() + setup_timeout;
    // A configured DNS chain can itself use MASQUE. Pick up the current direct
    // bootstrap on every reconnect, keeping private names with their local resolver.
    let bootstrap = crate::socket_policy::bootstrap();
    let resolver = match (bootstrap.as_ref(), endpoint.address().hostname()) {
        (Some(direct), Some(host)) if !outer.is_private_name(host)? => direct,
        _ => outer,
    };
    let addresses = timeout(
        Duration::from_secs(5),
        resolve_addresses(resolver, endpoint),
    )
    .await
    .map_err(io::Error::from)
    .and_then(|r| r)
    .map_err(|e| {
        io::Error::new(
            e.kind(),
            format!("MASQUE endpoint lookup for {endpoint} failed: {e}"),
        )
    })?;
    let mut addresses = addresses.into_iter();
    let mut last = io::Error::other("no MASQUE endpoint");
    while let Some(addr) = addresses.next() {
        if let Err(error) = crate::socket_policy::check_outbound_address(addr.ip()) {
            last = error;
            continue;
        }
        // Divide the remaining budget so a black hole cannot starve later answers.
        let budget =
            deadline.saturating_duration_since(Instant::now()) / (addresses.len() as u32 + 1);
        match timeout(budget, dial(addr))
            .await
            .map_err(io::Error::from)
            .and_then(|r| r)
        {
            Ok(stack) => return Ok(stack),
            Err(e) => last = e,
        }
    }
    Err(last)
}

impl Connector {
    fn carrier(&self) -> io::Result<Option<&ClientProxyChain>> {
        match &self.carrier {
            None => Ok(None),
            Some(cell) => cell.get().map(Some).ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::NotConnected,
                    "MASQUE carrier chain has not been prepared",
                )
            }),
        }
    }

    fn setup_timeout(&self) -> Duration {
        Duration::from_secs(self.config.handshake_timeout_secs.into())
    }

    async fn dial_endpoint<T, F: Future<Output = io::Result<T>>>(
        &self,
        dial: impl Fn(SocketAddr) -> F,
    ) -> io::Result<T> {
        if self.carrier.is_some() {
            // The carrier resolves the real target. Quinn still needs a peer
            // address for its virtual socket, while H2 ignores it.
            let peer = self
                .endpoint
                .to_socket_addr_nonblocking()
                .unwrap_or_else(|| SocketAddr::from(([192, 0, 2, 1], self.endpoint.port())));
            return dial(peer).await;
        }
        open_endpoint(&self.outer, &self.endpoint, self.setup_timeout(), dial).await
    }

    async fn quic(&self, endpoint: SocketAddr) -> io::Result<quinn::Connection> {
        let socket = if let Some(chain) = self.carrier()? {
            let target = self.endpoint.clone().into();
            Some(chain.connect_udp_bidirectional(&self.outer, target).await?)
        } else {
            None
        };
        transport::connect(
            endpoint,
            &self.config,
            self.bind_interface.clone(),
            self.limits,
            socket,
        )
        .await
    }

    async fn tcp_carrier(&self) -> io::Result<Option<Box<dyn AsyncStream>>> {
        let Some(chain) = self.carrier()? else {
            return Ok(None);
        };
        let target = self.endpoint.clone().into();
        Ok(Some(
            chain.connect_tcp(target, &self.outer).await?.into_stream(),
        ))
    }

    async fn open(&self, endpoint: SocketAddr) -> io::Result<stack::Stack> {
        let c = &self.config;
        if c.network == MasqueNetwork::H2 {
            let socket = self.tcp_carrier().await?;
            let (tunnel, addresses) =
                http2::connect(endpoint, c, self.bind_interface.clone(), socket).await?;
            return stack::start_with_limits(
                tunnel,
                &addresses,
                c.mtu(),
                c.resource_limits.clone().unwrap_or_default(),
            );
        }
        let conn = self.quic(endpoint).await?;
        let mut pending = PendingTunnel(Some(conn.clone()));
        let (tunnel, addresses) = h3::handshake(&conn, c).await?;
        let stack = stack::start_with_limits(
            tunnel,
            &addresses,
            c.mtu(),
            c.resource_limits.clone().unwrap_or_default(),
        )?;
        pending.0 = None;
        Ok(stack)
    }

    fn rotation_due(&self, session: &Session) -> bool {
        self.config
            .connection_rotation_secs
            .zip(session.created)
            .is_some_and(|(secs, created)| created.elapsed() >= Duration::from_secs(secs.into()))
    }

    async fn open_proxy(&self, endpoint: SocketAddr) -> io::Result<ProxyClient> {
        let config = &self.config;
        let (tcp, udp) = proxy_modes(config)?;
        let headers = transport::headers(config)?
            .iter()
            .map(|(name, value)| (name.clone(), value.clone()))
            .collect();
        let network = config.network;
        // For combined proxies the UDP client negotiates Extended CONNECT
        // once. TCP reuses its H2 sender or its single H3 control stream.
        if network.transport() == Transport::Tcp {
            let tls = http2::dial_tls(
                endpoint,
                config,
                self.bind_interface.clone(),
                self.tcp_carrier().await?,
            )
            .await?;
            if !network.supports_udp() {
                return Ok(ProxyClient::H2Tcp(
                    ConnectTcpH2Client::new(tls, tcp, headers).await?,
                ));
            }
            let udp =
                ConnectUdpH2Client::new(tls, udp, headers, !config.include_context_id()).await?;
            let tcp = network.is_dual_proxy().then(|| udp.tcp_client(tcp));
            Ok(ProxyClient::H2Udp(udp, tcp))
        } else {
            let conn = self.quic(endpoint).await?;
            if !network.supports_udp() {
                return Ok(ProxyClient::H3Tcp(
                    ConnectTcpH3Client::new(conn, tcp, headers).await?,
                ));
            }
            let udp = ConnectUdpH3Client::new(conn, udp, headers).await?;
            let tcp = network.is_dual_proxy().then(|| udp.tcp_client(tcp));
            Ok(ProxyClient::H3Udp(udp, tcp))
        }
    }

    async fn proxy_client(&self) -> io::Result<(Arc<ProxyClient>, bool)> {
        let mut session = self.session.lock().await;
        if let Some(client) = &session.proxy
            && !client.closed()
            && !self.rotation_due(&session)
        {
            return Ok((client.clone(), true));
        }
        session.proxy = None;
        let client = Arc::new(
            self.establish(&mut session, |addr| self.open_proxy(addr))
                .await?,
        );
        session.created = Some(Instant::now());
        session.proxy = Some(client.clone());
        Ok((client, false))
    }

    async fn proxy_connect<T, F: Future<Output = io::Result<T>>>(
        &self,
        dial: impl Fn(Arc<ProxyClient>) -> F,
    ) -> io::Result<T> {
        let (client, cached) = self.proxy_client().await?;
        match timeout(self.setup_timeout(), dial(client.clone())).await? {
            Err(_) if cached && client.closed() => {
                let (next, _) = self.proxy_client().await?;
                timeout(self.setup_timeout(), dial(next)).await?
            }
            result => result,
        }
    }

    async fn l4_client(&self) -> io::Result<(l4::Client, bool)> {
        let mut session = self.session.lock().await;
        if let Some(client) = &session.l4
            && !client.closed()
            && !self.rotation_due(&session)
        {
            return Ok((client.clone(), true));
        }
        session.l4 = None;
        let client = self
            .establish(&mut session, |addr| async move {
                l4::Client::new(self.quic(addr).await?).await
            })
            .await?;
        session.created = Some(Instant::now());
        session.l4 = Some(client.clone());
        Ok((client, false))
    }

    async fn stack(&self) -> io::Result<Arc<stack::Stack>> {
        // Serialize only tunnel establishment. Each flow dials outside the lock.
        let mut session = self.session.lock().await;
        if let Some(stack) = &session.stack
            && !stack.is_closed()
            && !self.rotation_due(&session)
        {
            return Ok(stack.clone());
        }
        session.stack = None;
        let stack = Arc::new(self.establish(&mut session, |addr| self.open(addr)).await?);
        session.created = Some(Instant::now());
        session.stack = Some(stack.clone());
        Ok(stack)
    }

    async fn establish<T, F: Future<Output = io::Result<T>>>(
        &self,
        session: &mut Session,
        dial: impl Fn(SocketAddr) -> F,
    ) -> io::Result<T> {
        if session.retry_after.is_some_and(|t| t > Instant::now()) {
            return Err(io::Error::new(
                io::ErrorKind::WouldBlock,
                "MASQUE tunnel reconnect delayed after failure",
            ));
        }
        let result = timeout(self.setup_timeout(), self.dial_endpoint(dial))
            .await
            .map_err(io::Error::from)
            .and_then(|r| r);
        session.retry_after = result
            .is_err()
            .then(|| Instant::now() + Duration::from_secs(1));
        result
    }

    async fn destinations(
        &self,
        stack: &Arc<stack::Stack>,
        resolver: &Arc<dyn Resolver>,
        target: &ResolvedLocation,
    ) -> io::Result<Destinations> {
        let mut pending = None;
        let addresses =
            if let (Some(servers), Some(host)) = (&self.config.dns, target.address().hostname()) {
                // A routing rule may have attached an IP. The tunnel resolver owns this dial.
                if resolver.is_private_name(host)? {
                    return Err(io::Error::other(
                        "MASQUE tunnel DNS cannot forward a private tendns name",
                    ));
                }
                let (ips, other) = self
                    .cache
                    .lookup_with_fallback(stack, servers, &stack.addresses, host)
                    .await?;
                let port = target.location().port();
                pending = other.map(|query| (port, query));
                ips.into_iter()
                    .map(|ip| SocketAddr::new(ip, port))
                    .collect()
            } else if let Some(addr) = target.resolved_addr() {
                vec![addr]
            } else {
                resolve_addresses(resolver, target.location()).await?
            };
        Ok(Destinations {
            ready: addresses.into(),
            pending,
        })
    }
}

#[async_trait]
impl SocketConnector for Connector {
    fn record_demand(&self) {
        if let Ok(Some(carrier)) = self.carrier() {
            carrier.record_carrier_demand();
        }
    }

    fn supports_udp(&self) -> bool {
        self.config.network.supports_udp()
    }

    async fn connect(
        &self,
        resolver: &Arc<dyn Resolver>,
        target: &ResolvedLocation,
    ) -> io::Result<Box<dyn AsyncStream>> {
        if self.config.network == MasqueNetwork::H3L4Proxy {
            // Cloudflare answers 403 to CONNECT requests that name a host.
            let addresses = match target.resolved_addr() {
                Some(addr) => vec![addr],
                None => resolve_addresses(resolver, target.location()).await?,
            };
            // Release the session lock before opening a stream. A slow CONNECT
            // must not delay other destinations on this connection.
            let (mut client, mut cached) = self.l4_client().await?;
            // Address fallback shares one CONNECT budget per session. Only a
            // stale cached session can trigger a single reconnect.
            let mut deadline = Instant::now() + self.setup_timeout();
            let mut last = io::Error::other("no MASQUE destination");
            let mut addresses = addresses.into_iter();
            while let Some(addr) = addresses.next() {
                loop {
                    let budget = deadline.saturating_duration_since(Instant::now())
                        / (addresses.len() as u32 + 1);
                    match timeout(budget, client.clone().connect(addr.to_string()))
                        .await
                        .map_err(io::Error::from)
                        .and_then(|r| r)
                    {
                        Ok(stream) => return Ok(stream),
                        Err(_) if cached && client.closed() => {
                            // Recheck under the lock in case another flow already replaced it.
                            (client, _) = self.l4_client().await?;
                            deadline = Instant::now() + self.setup_timeout();
                            cached = false;
                        }
                        Err(err) => {
                            last = err;
                            break;
                        }
                    }
                }
            }
            return Err(last);
        }
        if matches!(
            self.config.network,
            MasqueNetwork::ConnectUdp | MasqueNetwork::H2ConnectUdp
        ) {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "CONNECT-UDP supports UDP only",
            ));
        }
        if !self.config.network.is_ip_tunnel() {
            // This may also be the next proxy in a chain. Only public names
            // can be delegated to the MASQUE peer.
            let target = local_target(target.clone(), resolver).await?;
            let target = target.location();
            return self
                .proxy_connect(|client| async move { client.connect_tcp(target).await })
                .await;
        }
        let stack = self.stack().await?;
        let mut addresses = self.destinations(&stack, resolver, target).await?;
        let mut last = None;
        while let Some(address) = addresses.next(&stack).await {
            match stack.connect_tcp(address).await {
                Ok(stream) => return Ok(stream),
                Err(err) => last = Some(err),
            }
        }
        Err(last.unwrap_or_else(no_matching_family))
    }

    async fn connect_udp_bidirectional(
        &self,
        resolver: &Arc<dyn Resolver>,
        target: ResolvedLocation,
    ) -> io::Result<Box<dyn AsyncMessageStream>> {
        if !self.supports_udp() {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "this MASQUE network supports TCP only",
            ));
        }
        if !self.config.network.is_ip_tunnel() {
            let target = local_target(target, resolver).await?;
            let target = target.location();
            return self
                .proxy_connect(|client| async move { client.connect_udp(target).await })
                .await;
        }
        let stack = self.stack().await?;
        let address = self
            .destinations(&stack, resolver, &target)
            .await?
            .next(&stack)
            .await
            .ok_or_else(no_matching_family)?;
        stack.connect_udp(address).await
    }

    fn bind_interface(&self) -> Option<&str> {
        None
    }
}

#[cfg(test)]
mod http2_tests;

#[cfg(test)]
mod prepared_tests {
    use super::*;
    use crate::config::{
        Config, ResolvedClientProxyConfig, ValidatedConfigs, create_server_configs,
    };
    use serde_json::{Value, json};

    fn compile(configs: Value) -> ValidatedConfigs {
        let configs: Vec<Config> = serde_json::from_value(configs).unwrap();
        create_server_configs(configs).unwrap()
    }

    fn masque_client(mut protocol: Value) -> Value {
        protocol["type"] = json!("masque");
        json!({
            "address": "edge.example:443",
            "protocol": protocol,
        })
    }

    fn attached_connectors(
        validated: &mut ValidatedConfigs,
    ) -> Vec<(String, Arc<dyn SocketConnector>)> {
        let mut found = Vec::new();
        validated
            .visit_clients(&mut |client| {
                if let ResolvedClientProxyConfig::Masque(masque) = &client.protocol {
                    found.push((
                        masque.endpoint_id.clone(),
                        masque
                            .connector
                            .clone()
                            .expect("MASQUE connector must be attached"),
                    ));
                }
                Ok(())
            })
            .unwrap();
        found
    }

    #[test]
    fn identical_configs_across_rules_groups_dns_and_probes_share_connector() {
        let mut client_a = masque_client(json!({
            "network": "h3-proxy",
            "username": "alice",
            "password": "secret",
            "headers": {"X-One": "1", "X-Two": "2"},
        }));
        client_a["name"] = json!("masque-a");
        let mut client_b = masque_client(json!({
            "network": "h3-proxy",
            "username": "alice",
            "password": "secret",
            "sni": "EDGE.EXAMPLE",
            "keepalive_secs": 15,
            "congestion_controller": "cubic",
            "headers": {"x-two": "2", "x-one": "1"},
        }));
        client_b["name"] = json!("masque-b");
        client_b["address"] = json!("EDGE.EXAMPLE:443");

        let mut validated = compile(json!([
            {"clash_api_address": "127.0.0.1:0", "secret": "test"},
            {"client_group": "g1", "client_chain": client_a},
            {"client_group": "g2", "client_chain": client_b},
            {"dns_group": "d1", "dns_servers": [{"url": "tcp://192.0.2.53", "client_chain": "g1"}]},
            {
                "address": "127.0.0.1:0",
                "protocol": {"type": "socks"},
                "dns": {"servers": "d1"},
                "rules": [
                    {"masks": "a.example", "action": "allow", "client_chain": "g1"},
                    {"masks": "b.example", "action": "allow", "client_chain": "g2"},
                    {"masks": "c.example", "action": "allow", "client_chain": masque_client(json!({
                        "network": "h3-proxy",
                        "username": "alice",
                        "password": "secret",
                        "headers": {"x-one": "1", "x-two": "2"},
                    }))},
                ]
            }
        ]));

        let prepared = Prepared::new(&mut validated, None).unwrap();
        assert_eq!(prepared.endpoints.len(), 1);
        assert_eq!(validated.masque_endpoints.len(), 1);

        let attached = attached_connectors(&mut validated);
        // 3 server rules + 1 DNS route.
        assert_eq!(attached.len(), 4);
        let (first_id, first_conn) = &attached[0];
        for (id, conn) in &attached[1..] {
            assert_eq!(id, first_id);
            assert!(Arc::ptr_eq(first_conn, conn));
        }

        // Controller catalog leaves for probes must share the exact same connector.
        let catalog = validated.catalog.as_ref().unwrap();
        for name in ["masque-a", "masque-b"] {
            let crate::control::catalog::CatalogNode::Leaf(leaf) = &catalog.nodes[name] else {
                panic!("expected catalog leaf {name}");
            };
            let ResolvedClientProxyConfig::Masque(masque) = &leaf.protocol else {
                panic!("expected MASQUE leaf {name}");
            };
            assert_eq!(&masque.endpoint_id, first_id);
            assert!(Arc::ptr_eq(
                first_conn,
                masque.connector.as_ref().expect("catalog leaf connector")
            ));
        }
    }

    #[test]
    fn distinct_configs_to_same_endpoint_get_distinct_ids_and_connectors() {
        let variants = [
            masque_client(json!({"network": "h3-proxy", "username": "alice", "password": "pw"})),
            masque_client(json!({"network": "h2-proxy", "username": "alice", "password": "pw"})),
            masque_client(
                json!({"network": "h3-proxy", "uri": "https://edge.example/", "username": "alice", "password": "pw"}),
            ),
            masque_client(json!({"network": "h3-proxy", "username": "bob", "password": "pw"})),
            masque_client(
                json!({"network": "h3-proxy", "username": "alice", "password": "pw", "headers": {"x-tag": "v2"}}),
            ),
            masque_client(
                json!({"network": "h3-proxy", "username": "alice", "password": "pw", "cwnd": 32}),
            ),
        ];
        let rules: Vec<Value> = variants
            .into_iter()
            .enumerate()
            .map(|(i, client)| {
                json!({
                    "masks": format!("r{i}.example"),
                    "action": "allow",
                    "client_chain": client,
                })
            })
            .collect();

        let mut validated = compile(json!([{
            "address": "127.0.0.1:0",
            "protocol": {"type": "socks"},
            "rules": rules,
        }]));
        let prepared = Prepared::new(&mut validated, None).unwrap();
        assert_eq!(prepared.endpoints.len(), 6);

        let attached = attached_connectors(&mut validated);
        assert_eq!(attached.len(), 6);
        for i in 0..attached.len() {
            for j in (i + 1)..attached.len() {
                assert_ne!(attached[i].0, attached[j].0);
                assert!(!Arc::ptr_eq(&attached[i].1, &attached[j].1));
            }
        }
    }

    #[test]
    fn hot_reload_reuses_unchanged_connector_and_rebuilds_on_any_change() {
        let base_protocol = json!({
            "network": "h3-proxy",
            "username": "alice",
            "password": "secret",
            "headers": {"X-Key": "1"},
            "keepalive_secs": 15,
            "idle_timeout_secs": 30,
            "connection_rotation_secs": 600,
            "handshake_timeout_secs": 15,
            "cwnd": 32,
            "congestion_controller": "cubic",
        });
        let make_config =
            |protocol: Value, extra_limit: Option<Value>, extra_rule: Option<Value>| {
                let mut rules = vec![json!({
                    "masks": "a.example",
                    "action": "allow",
                    "client_chain": masque_client(protocol),
                })];
                if let Some(extra) = extra_rule {
                    rules.push(extra);
                }
                let mut entries = Vec::new();
                if let Some(limits) = extra_limit {
                    entries.push(json!({"global_settings": limits}));
                }
                entries.push(json!({
                    "address": "127.0.0.1:0",
                    "protocol": {"type": "socks"},
                    "rules": rules,
                }));
                Value::Array(entries)
            };

        let mut v1 = compile(make_config(base_protocol.clone(), None, None));
        let p1 = Prepared::new(&mut v1, None).unwrap();
        let c1 = p1.endpoints[0].connector.clone();

        // Reload with canonically identical settings + an unrelated second MASQUE client.
        let mut equivalent = base_protocol.clone();
        equivalent["sni"] = json!("EDGE.EXAMPLE");
        equivalent["headers"] = json!({"x-key": "1"});
        let mut v2 = compile(make_config(
            equivalent,
            None,
            Some(json!({
                "masks": "other.example",
                "action": "allow",
                "client_chain": masque_client(json!({"network": "h2-proxy"})),
            })),
        ));
        let p2 = Prepared::new(&mut v2, Some(&p1)).unwrap();
        assert_eq!(p2.endpoints.len(), 2);
        assert!(Arc::ptr_eq(&c1, &p2.endpoints[0].connector));
        assert!(!Arc::ptr_eq(&c1, &p2.endpoints[1].connector));

        // Mutating any MASQUE setting must rebuild a fresh Connector.
        let mutations: Vec<(&str, Value)> = vec![
            ("network", {
                let mut m = base_protocol.clone();
                m["network"] = json!("connect-udp");
                m
            }),
            ("uri", {
                let mut m = base_protocol.clone();
                m["uri"] = json!("https://edge.example/");
                m
            }),
            ("username", {
                let mut m = base_protocol.clone();
                m["username"] = json!("bob");
                m
            }),
            ("password", {
                let mut m = base_protocol.clone();
                m["password"] = json!("other");
                m
            }),
            ("headers", {
                let mut m = base_protocol.clone();
                m["headers"] = json!({"x-key": "2"});
                m
            }),
            ("sni", {
                let mut m = base_protocol.clone();
                m["sni"] = json!("alt.example");
                m
            }),
            ("verify", {
                let mut m = base_protocol.clone();
                m["verify"] = json!(false);
                m
            }),
            ("keepalive_secs", {
                let mut m = base_protocol.clone();
                m["keepalive_secs"] = json!(30);
                m
            }),
            ("idle_timeout_secs", {
                let mut m = base_protocol.clone();
                m["idle_timeout_secs"] = json!(60);
                m
            }),
            ("connection_rotation_secs", {
                let mut m = base_protocol.clone();
                m["connection_rotation_secs"] = json!(1200);
                m
            }),
            ("handshake_timeout_secs", {
                let mut m = base_protocol.clone();
                m["handshake_timeout_secs"] = json!(25);
                m
            }),
            ("cwnd", {
                let mut m = base_protocol.clone();
                m["cwnd"] = json!(64);
                m
            }),
            ("congestion_controller", {
                let mut m = base_protocol.clone();
                m["congestion_controller"] = json!("bbr");
                m
            }),
        ];
        for (label, mutated) in mutations {
            let mut next = compile(make_config(mutated, None, None));
            let next_prepared = Prepared::new(&mut next, Some(&p1)).unwrap();
            assert!(
                !Arc::ptr_eq(&c1, &next_prepared.endpoints[0].connector),
                "expected rebuild when {label} changed"
            );
        }

        // Changing GlobalLimits must also rebuild a fresh Connector.
        let mut next = compile(make_config(
            base_protocol,
            Some(json!({"quic_memory_bytes": 16 * 1024 * 1024})),
            None,
        ));
        let next_prepared = Prepared::new(&mut next, Some(&p1)).unwrap();
        assert!(!Arc::ptr_eq(&c1, &next_prepared.endpoints[0].connector));
    }

    #[test]
    fn nested_masque_carrier_shares_connector_and_retains_on_reload() {
        let inner = masque_client(json!({
            "network": "h3-proxy",
            "username": "inner",
            "password": "pw",
        }));
        let outer = masque_client(json!({
            "network": "h2-proxy",
            "username": "outer",
            "password": "pw",
            "peer_client_chain": [inner.clone()],
        }));
        let config = json!([{
            "address": "127.0.0.1:0",
            "protocol": {"type": "socks"},
            "rules": [
                {"masks": "outer.example", "action": "allow", "client_chain": outer},
                {"masks": "inner.example", "action": "allow", "client_chain": inner},
            ]
        }]);

        let mut v1 = compile(config.clone());
        let p1 = Prepared::new(&mut v1, None).unwrap();
        assert_eq!(p1.endpoints.len(), 2);
        let attached = attached_connectors(&mut v1);
        // Visit order: outer's inner carrier, outer, standalone inner, plus masque_endpoints[1]'s inner carrier.
        let inner_id = &p1.endpoints[0].id;
        let inner_conns: Vec<_> = attached
            .iter()
            .filter(|(id, _)| id == inner_id)
            .map(|(_, c)| c)
            .collect();
        assert!(inner_conns.len() >= 2);
        for conn in &inner_conns[1..] {
            assert!(Arc::ptr_eq(inner_conns[0], conn));
        }

        let mut v2 = compile(config);
        let p2 = Prepared::new(&mut v2, Some(&p1)).unwrap();
        assert!(Arc::ptr_eq(
            &p1.endpoints[0].connector,
            &p2.endpoints[0].connector
        ));
        assert!(Arc::ptr_eq(
            &p1.endpoints[1].connector,
            &p2.endpoints[1].connector
        ));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn wireguard_over_masque_and_masque_over_wireguard_share_connectors() {
        use base64::Engine;
        let wg_key = base64::engine::general_purpose::STANDARD.encode([42u8; 32]);
        let wg_pub = base64::engine::general_purpose::STANDARD.encode(
            gotatun::x25519::PublicKey::from(&gotatun::x25519::StaticSecret::from([41u8; 32]))
                .as_bytes(),
        );
        let shared_masque = masque_client(json!({
            "network": "h3-proxy",
            "bearer_token": "tok",
        }));
        let wg_over_masque = json!({
            "address": "192.0.2.10:51820",
            "protocol": {
                "type": "wireguard",
                "private_key": wg_key,
                "public_key": wg_pub,
                "addresses": ["10.77.0.2/32"],
                "peer_client_chain": [shared_masque.clone()],
            }
        });
        let masque_over_wg = masque_client(json!({
            "network": "h2-proxy",
            "bearer_token": "outer-tok",
            "peer_client_chain": [wg_over_masque.clone()],
        }));

        let mut validated = compile(json!([{
            "address": "127.0.0.1:0",
            "protocol": {"type": "socks"},
            "rules": [
                {"masks": "a.example", "action": "allow", "client_chain": masque_over_wg},
                {"masks": "b.example", "action": "allow", "client_chain": shared_masque},
            ]
        }]));

        let masque = Prepared::new(&mut validated, None).unwrap();
        let _wireguard = crate::wireguard::Prepared::new(&mut validated)
            .await
            .unwrap();
        masque.finalize_carriers(&validated).unwrap();

        // Both the standalone rule and WireGuard's peer_client_chain must share the same MASQUE connector.
        let wg_carrier_chain = validated.wireguard_endpoints[0]
            .peer_client_chain
            .as_ref()
            .unwrap();
        let crate::config::ResolvedClientHop::Single(wg_carrier_client) =
            wg_carrier_chain.hops.iter().next().unwrap()
        else {
            panic!("expected single MASQUE carrier hop");
        };
        let ResolvedClientProxyConfig::Masque(wg_carrier_masque) = &wg_carrier_client.protocol
        else {
            panic!("expected MASQUE carrier");
        };
        let expected: Arc<dyn SocketConnector> = masque.endpoints[0].connector.clone();
        assert!(Arc::ptr_eq(
            &expected,
            wg_carrier_masque.connector.as_ref().unwrap()
        ));
        // The deferred carrier on outer MASQUE (over WireGuard) must now be initialized.
        assert!(masque.endpoints[1].connector.carrier().unwrap().is_some());
    }
}
