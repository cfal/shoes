pub(crate) mod capsules;
mod carrier;
#[cfg(test)]
mod carrier_tests;
mod dns;
#[cfg(test)]
mod framing_tests;
mod h3;
mod http2;
mod l4;
#[cfg(test)]
mod l4_tests;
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

use std::{fmt, io, net::SocketAddr, sync::Arc, time::Duration};

use async_trait::async_trait;
use tokio::{
    sync::Mutex,
    time::{Instant, timeout},
};

use crate::{
    address::{NetLocation, ResolvedLocation},
    async_stream::{AsyncMessageStream, AsyncStream},
    client_proxy_chain::ClientProxyChain,
    config::{GlobalLimits, MasqueNetwork, Transport},
    resolver::{Resolver, resolve_addresses},
    tcp::socket_connector::SocketConnector,
};

use tcp_proxy::{ConnectTcpH2Client, ConnectTcpH3Client, TcpProxyMode};
use udp_proxy::{ConnectUdpH2Client, ConnectUdpH3Client};

type MasqueClientConfig = crate::config::MasqueClientConfig<crate::config::ResolvedClientChain>;

struct Connector {
    carrier: Option<ClientProxyChain>,
    endpoint: NetLocation,
    bind_interface: Option<String>,
    limits: GlobalLimits,
    outer: Arc<dyn Resolver>,
    config: MasqueClientConfig,
    session: Mutex<Session>,
    cache: dns::Cache,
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
    mut config: MasqueClientConfig,
) -> io::Result<Arc<dyn SocketConnector>> {
    let carrier = config
        .peer_client_chain
        .take()
        .map(|chain| {
            crate::tcp_factory::chain_builder::build_client_proxy_chain_with_limits(
                chain.hops,
                outer.clone(),
                limits,
            )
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
        let socket = if let Some(chain) = &self.carrier {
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
        let Some(chain) = &self.carrier else {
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
        let deadline = Instant::now() + self.setup_timeout();
        let (client, cached) = self.proxy_client().await?;
        match tokio::time::timeout_at(deadline, dial(client.clone())).await? {
            Err(_) if cached && client.closed() => {
                let (next, _) = self.proxy_client().await?;
                tokio::time::timeout_at(deadline, dial(next)).await?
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
    ) -> io::Result<Vec<SocketAddr>> {
        let mut addresses =
            if let (Some(servers), Some(host)) = (&self.config.dns, target.address().hostname()) {
                // A routing rule may have attached an IP. The tunnel resolver owns this dial.
                if resolver.is_private_name(host)? {
                    return Err(io::Error::other(
                        "MASQUE tunnel DNS cannot forward a private tendns name",
                    ));
                }
                self.cache
                    .lookup(stack, servers, &stack.addresses, host)
                    .await?
                    .into_iter()
                    .map(|ip| SocketAddr::new(ip, target.location().port()))
                    .collect()
            } else if let Some(addr) = target.resolved_addr() {
                vec![addr]
            } else {
                resolve_addresses(resolver, target.location()).await?
            };
        addresses.retain_mut(|addr| {
            addr.set_ip(addr.ip().to_canonical());
            stack
                .addresses
                .iter()
                .any(|ip| ip.is_ipv4() == addr.is_ipv4())
        });
        if addresses.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::AddrNotAvailable,
                "MASQUE has no assigned address for the destination family",
            ));
        }
        Ok(addresses)
    }
}

#[async_trait]
impl SocketConnector for Connector {
    fn record_demand(&self) {
        if let Some(carrier) = &self.carrier {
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
            let deadline = Instant::now() + self.setup_timeout();
            let (mut client, mut cached) = self.l4_client().await?;
            let mut last = io::Error::other("no MASQUE destination");
            for addr in addresses {
                loop {
                    match tokio::time::timeout_at(
                        deadline,
                        client.clone().connect(addr.to_string()),
                    )
                    .await?
                    {
                        Ok(stream) => return Ok(stream),
                        Err(_) if cached && client.closed() => {
                            // Recheck under the lock in case another flow already replaced it.
                            (client, _) = self.l4_client().await?;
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
            let target = target.location();
            return self
                .proxy_connect(|client| async move { client.connect_tcp(target).await })
                .await;
        }
        let stack = self.stack().await?;
        let addresses = self.destinations(&stack, resolver, target).await?;
        let mut last = None;
        for address in addresses {
            match stack.connect_tcp(address).await {
                Ok(stream) => return Ok(stream),
                Err(err) => last = Some(err),
            }
        }
        Err(last.unwrap_or_else(|| io::Error::other("no MASQUE destination")))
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
            let target = target.location();
            return self
                .proxy_connect(|client| async move { client.connect_udp(target).await })
                .await;
        }
        let stack = self.stack().await?;
        let address = self.destinations(&stack, resolver, &target).await?[0];
        stack.connect_udp(address).await
    }

    fn bind_interface(&self) -> Option<&str> {
        None
    }
}

#[cfg(test)]
mod http2_tests;
