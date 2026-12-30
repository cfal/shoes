//! Resolver implementation using hickory-dns.
//!
//! Uses ProxyRuntimeProvider for all connections, which handles both direct
//! and proxied connections through ClientChainGroup.

use std::fmt::Debug;
use std::net::SocketAddr;
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant, SystemTime};

use hickory_resolver::Resolver;
use hickory_resolver::config::{NameServerConfig, ResolverConfig};
use hickory_resolver::net::{ConnectionConfig, NetworkConfig};

use crate::address::NetLocation;
use crate::client_proxy_chain::ClientChainGroup;
use crate::dns::parsed::{IpStrategy, ParsedDnsServer};
use crate::dns::proxy_runtime::ProxyRuntimeProvider;
use crate::resolver::Resolver as ShoesResolver;

/// Tuning options for hickory-backed resolvers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HickoryResolverOptions {
    pub quic_memory_bytes: usize,
    pub quic_socket_buffer: usize,
    pub ip_strategy: IpStrategy,
    /// Per-request timeout passed to hickory's NetworkConfig.timeout.
    /// None means use hickory's default.
    pub request_timeout: Option<Duration>,
    /// Timeout for establishing TCP/TLS connections to DNS upstreams.
    pub connect_timeout: Duration,
    /// Number of retry attempts for failed queries.
    pub attempts: usize,
    /// Minimum lifetime for successful upstream answers in seconds. 0 disables it.
    pub cache_min_ttl_secs: u32,
}

impl HickoryResolverOptions {
    pub(crate) fn network_config(&self) -> NetworkConfig {
        let mut network = NetworkConfig::default();
        // Keep DNS messages out of URLs and preserve configured endpoint parameters.
        network.doh_post_only = true;
        network.connect_timeout = self.connect_timeout;
        if let Some(timeout) = self.request_timeout {
            network.timeout = timeout;
        }
        network
    }
}

impl Default for HickoryResolverOptions {
    fn default() -> Self {
        Self {
            quic_memory_bytes: crate::resources::limits().quic_dns_memory_bytes,
            quic_socket_buffer: crate::resources::limits().quic_socket_buffer,
            ip_strategy: IpStrategy::default(),
            request_timeout: Some(Duration::from_secs(5)),
            connect_timeout: Duration::from_secs(5),
            attempts: 2,
            cache_min_ttl_secs: 0,
        }
    }
}

#[derive(Default)]
pub(super) struct LookupCache {
    responses: OnceLock<hickory_resolver::ResponseCache>,
    clocks: parking_lot::Mutex<Option<(Instant, SystemTime)>>,
}

impl LookupCache {
    #[cfg(test)]
    pub(super) fn responses(&self) -> &hickory_resolver::ResponseCache {
        self.responses.get().unwrap()
    }

    #[cfg(test)]
    pub(super) fn set_previous_clocks(&self, instant: Instant, wall: SystemTime) {
        *self.clocks.lock() = Some((instant, wall));
    }

    fn check_suspend(&self, resolver: &Resolver<ProxyRuntimeProvider>) {
        let mut clocks = self.clocks.lock();
        let now = (Instant::now(), SystemTime::now());
        if let Some((instant, wall)) = clocks.replace(now) {
            // Instant can stop during suspend while DNS records continue to age.
            let elapsed = now.0.duration_since(instant);
            if now
                .1
                .duration_since(wall)
                .is_ok_and(|delta| delta.saturating_sub(elapsed) > Duration::from_secs(1))
            {
                resolver.clear_cache();
            }
        }
    }
}

/// Resolver implementation using hickory-dns.
/// Uses ProxyRuntimeProvider for all connections (both direct and proxied).
pub struct HickoryResolver {
    inner: Resolver<ProxyRuntimeProvider>,
    cache: Arc<LookupCache>,
    exchange: Arc<super::exchange::RawDnsExchange>,
    provider: ProxyRuntimeProvider,
    description: String,
}

impl Debug for HickoryResolver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HickoryResolver")
            .field("description", &self.description)
            .field("transport", &self.provider.id())
            .finish()
    }
}

impl HickoryResolver {
    pub(super) fn server_description(server: &ParsedDnsServer, hostname: Option<&str>) -> String {
        let (scheme, addr, default_port, tls_name) = match server {
            ParsedDnsServer::System => {
                unreachable!("system resolver should not use hickory build path")
            }
            ParsedDnsServer::Udp { addr } => ("udp", addr, 53, None),
            ParsedDnsServer::Tcp { addr } => ("tcp", addr, 53, None),
            ParsedDnsServer::Tls { addr, server_name } => ("tls", addr, 853, Some(server_name)),
            ParsedDnsServer::Https {
                addr, server_name, ..
            } => ("https", addr, 443, Some(server_name)),
            ParsedDnsServer::H3 {
                addr, server_name, ..
            } => ("h3", addr, 443, Some(server_name)),
        };
        let mut description = match (hostname, tls_name) {
            (Some(host), _) if addr.port() == default_port => format!("{scheme}://{host}"),
            (Some(host), _) => format!("{scheme}://{host}:{}", addr.port()),
            (None, Some(name))
                if matches!(
                    server,
                    ParsedDnsServer::Https { .. } | ParsedDnsServer::H3 { .. }
                ) =>
            {
                return format!("{scheme}://{name}");
            }
            (None, _) => format!("{scheme}://{addr}"),
        };
        if let Some(name) = tls_name
            && Some(name.as_ref()) != hostname
        {
            description.push('#');
            description.push_str(name);
        }
        description
    }

    pub(super) fn from_server(
        server: ParsedDnsServer,
        chain_group: Arc<ClientChainGroup>,
        bootstrap: Arc<dyn ShoesResolver>,
        options: HickoryResolverOptions,
    ) -> std::io::Result<Self> {
        let description = Self::server_description(&server, None);
        let pair = super::builder::server_to_ns_config(&server).expect("non-system DNS server");
        Self::build_pooled(
            vec![pair],
            chain_group,
            bootstrap,
            options,
            description,
            Arc::default(),
        )
    }

    /// Create a resolver with multiple nameservers in a single hickory pool.
    /// Hickory's NameServerPool handles ordering and parallelism internally,
    /// avoiding the sequential fallback behavior of CompositeResolver.
    pub(super) fn build_pooled(
        servers: Vec<(std::net::IpAddr, ConnectionConfig)>,
        chain_group: Arc<ClientChainGroup>,
        bootstrap: Arc<dyn ShoesResolver>,
        options: HickoryResolverOptions,
        description: String,
        cache: Arc<LookupCache>,
    ) -> std::io::Result<Self> {
        let ns_configs: Vec<NameServerConfig> = servers
            .into_iter()
            .map(|(ip, conn_config)| NameServerConfig::new(ip, true, vec![conn_config]))
            .collect();

        Self::build_with_ns_configs(
            ns_configs,
            chain_group,
            bootstrap,
            options,
            description,
            cache,
        )
    }

    pub(super) fn build_with_ns_configs(
        ns_configs: Vec<NameServerConfig>,
        chain_group: Arc<ClientChainGroup>,
        bootstrap: Arc<dyn ShoesResolver>,
        options: HickoryResolverOptions,
        description: String,
        cache: Arc<LookupCache>,
    ) -> std::io::Result<Self> {
        if chain_group.may_connect_directly() {
            for server in &ns_configs {
                crate::socket_policy::check_dns_endpoint(server.ip)?;
            }
        }
        let config = ResolverConfig::from_parts(None, vec![], ns_configs.clone());
        let provider =
            ProxyRuntimeProvider::with_bootstrap(chain_group, bootstrap, options.connect_timeout)
                .with_quic_memory(options.quic_memory_bytes)
                .with_quic_socket_buffer(options.quic_socket_buffer);

        let mut builder = Resolver::builder_with_config(config, provider.clone());
        let resolver_opts = builder.options_mut();
        resolver_opts.ip_strategy = options.ip_strategy.to_hickory();
        let network = options.network_config();
        resolver_opts.attempts = options.attempts;
        resolver_opts.positive_min_ttl =
            Some(Duration::from_secs(options.cache_min_ttl_secs.into()));
        let responses = cache.responses.get_or_init(|| {
            hickory_resolver::ResponseCache::new(
                resolver_opts.cache_size,
                hickory_resolver::TtlConfig::from_opts(resolver_opts),
            )
        });
        let exchange = Arc::new(super::exchange::RawDnsExchange::new(
            ns_configs,
            provider.clone(),
            resolver_opts.clone(),
            network.clone(),
        ));
        let builder = builder
            .with_network(network)
            .with_tls_config(crate::rustls_config_util::create_dns_client_config());
        let resolver = builder
            .with_cache(responses.clone())
            .build()
            .map_err(|e| std::io::Error::other(format!("failed to build resolver: {e}")))?;

        Ok(Self {
            inner: resolver,
            cache,
            exchange,
            provider,
            description,
        })
    }
}

impl ShoesResolver for HickoryResolver {
    fn request_timeout(&self) -> Option<Duration> {
        Some(self.exchange.request_timeout())
    }

    fn retire(&self) {
        self.exchange.retire();
        self.provider.retire();
    }

    fn exchange(&self, request: Vec<u8>) -> crate::resolver::DnsExchangeFuture {
        let exchange = self.exchange.clone();
        Box::pin(async move { exchange.exchange(request).await })
    }

    fn exchange_with_deadline(
        &self,
        request: Vec<u8>,
        deadline: tokio::time::Instant,
    ) -> crate::resolver::DnsExchangeFuture {
        let exchange = self.exchange.clone();
        Box::pin(async move { exchange.exchange_with_deadline(request, deadline).await })
    }

    fn resolve_location(
        &self,
        location: &NetLocation,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = std::io::Result<Vec<SocketAddr>>> + Send>>
    {
        // Fast path: if already an IP address, return immediately without DNS lookup
        if let Some(socket_addr) = location.to_socket_addr_nonblocking() {
            return Box::pin(std::future::ready(Ok(vec![socket_addr])));
        }

        let name = location.address().to_string();
        let port = location.port();
        let description = self.description.clone();
        let transport_id = self.provider.id();
        let resolver = self.inner.clone();
        let cache = self.cache.clone();

        Box::pin(async move {
            let started = std::time::Instant::now();

            cache.check_suspend(&resolver);
            let response = resolver.lookup_ip(&name).await.map_err(|e| {
                let elapsed = started.elapsed();
                log::debug!(
                    "DNS transport {transport_id} lookup failed via {}: {}:{} in {:?}: {}",
                    description,
                    name,
                    port,
                    elapsed,
                    e
                );
                super::exchange::net_error(e)
            })?;

            let addrs: Vec<SocketAddr> = response
                .iter()
                .filter(|ip| !ip.is_unspecified())
                .map(|ip| SocketAddr::new(ip, port))
                .collect();

            if addrs.is_empty() {
                return Err(std::io::Error::other(format!(
                    "DNS lookup returned no addresses for {name}"
                )));
            }

            let elapsed = started.elapsed();
            if elapsed > Duration::from_millis(500) {
                log::info!(
                    "slow DNS lookup via {}: {}:{} -> {:?} in {:?}",
                    description,
                    name,
                    port,
                    addrs,
                    elapsed
                );
            } else {
                log::debug!(
                    "DNS lookup via {}: {}:{} -> {:?} in {:?}",
                    description,
                    name,
                    port,
                    addrs,
                    elapsed
                );
            }
            Ok(addrs)
        })
    }
}

impl Drop for HickoryResolver {
    fn drop(&mut self) {
        self.retire();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use shoes_test_support::HANG_LIMIT;

    async fn dot_response_after_unsolicited_burst(raw: bool) {
        use hickory_resolver::proto::{
            op::{Message, Query},
            rr::{Name, RData, Record, RecordType, rdata::A},
        };
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        for unsolicited in [0, 99, 100] {
            let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
            let mut roots = rustls::RootCertStore::empty();
            roots.add(cert.cert.der().clone()).unwrap();
            let mut tls = shoes_test_support::tls::server_builder(rustls::DEFAULT_VERSIONS)
                .with_no_client_auth()
                .with_single_cert(
                    vec![cert.cert.der().clone()],
                    rustls::pki_types::PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der())
                        .into(),
                )
                .unwrap();
            tls.alpn_protocols = vec![b"dot".to_vec()];
            let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(tls));
            let listener = tokio::net::TcpListener::bind("0.0.0.0:0").await.unwrap();
            let address = SocketAddr::from(([127, 0, 0, 1], listener.local_addr().unwrap().port()));
            let bootstrap: Arc<dyn ShoesResolver> =
                Arc::new(crate::resolver::NativeResolver::new());
            let chain = Arc::new(crate::tcp_factory::chain_builder::build_direct_chain_group(
                bootstrap.clone(),
            ));
            let resolver = crate::rustls_config_util::with_test_roots(roots, || {
                HickoryResolver::from_server(
                    ParsedDnsServer::Tls {
                        addr: address,
                        server_name: "localhost".into(),
                    },
                    chain,
                    bootstrap,
                    HickoryResolverOptions {
                        ip_strategy: IpStrategy::Ipv4Only,
                        request_timeout: Some(Duration::from_secs(1)),
                        connect_timeout: Duration::from_secs(1),
                        attempts: 0,
                        ..Default::default()
                    },
                )
                .unwrap()
            });
            let network = resolver.exchange.network_config();
            assert_eq!(network.max_active_requests, 32);
            assert_eq!(network.connect_timeout, Duration::from_secs(1));
            assert_eq!(network.timeout, Duration::from_secs(1));
            assert!(network.doh_post_only);
            let (stop, stopped) = tokio::sync::oneshot::channel();
            let server = tokio_util::task::AbortOnDropHandle::new(tokio::spawn(async move {
                let (tcp, _) = listener.accept().await.unwrap();
                let mut stream = acceptor.accept(tcp).await.unwrap();
                let length = stream.read_u16().await.unwrap();
                let mut bytes = vec![0; length as usize];
                stream.read_exact(&mut bytes).await.unwrap();
                let mut answer = Message::from_vec(&bytes).unwrap().into_response();
                answer.add_answer(Record::from_rdata(
                    answer.queries[0].name.clone(),
                    60,
                    RData::A(A::new(192, 0, 2, 42)),
                ));
                let mut unrelated = answer.clone();
                unrelated.metadata.id ^= 1;
                let unrelated = unrelated.to_vec().unwrap();
                let answer = answer.to_vec().unwrap();
                let mut batch = Vec::new();
                for _ in 0..unsolicited {
                    batch.extend_from_slice(&(unrelated.len() as u16).to_be_bytes());
                    batch.extend_from_slice(&unrelated);
                }
                batch.extend_from_slice(&(answer.len() as u16).to_be_bytes());
                batch.extend_from_slice(&answer);
                // One TLS write leaves the real answer buffered without another network wakeup.
                stream.write_all(&batch).await.unwrap();
                stream.flush().await.unwrap();
                let _ = stopped.await;
            }));
            let result = if raw {
                let mut request = Message::query();
                request.add_query(Query::new(
                    Name::from_ascii("burst.test.").unwrap(),
                    RecordType::A,
                ));
                resolver
                    .exchange(request.to_vec().unwrap())
                    .await
                    .map(|bytes| {
                        let answer = Message::from_vec(&bytes).unwrap();
                        assert_eq!(answer.answers[0].data, RData::A(A::new(192, 0, 2, 42)));
                    })
            } else {
                resolver
                    .resolve_location(&NetLocation::from_str("burst.test.:443", None).unwrap())
                    .await
                    .map(|addresses| {
                        assert_eq!(addresses, ["192.0.2.42:443".parse::<SocketAddr>().unwrap()]);
                    })
            };
            result.unwrap_or_else(|error| panic!("raw={raw}, unsolicited={unsolicited}: {error}"));
            stop.send(()).unwrap();
            server.await.unwrap();
        }
    }

    #[tokio::test]
    async fn dot_hostname_lookup_drains_unsolicited_burst() {
        tokio::time::timeout(HANG_LIMIT, dot_response_after_unsolicited_burst(false))
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn dot_raw_exchange_drains_unsolicited_burst() {
        tokio::time::timeout(HANG_LIMIT, dot_response_after_unsolicited_burst(true))
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn hostname_lookup_refreshes_only_transport_failures() {
        use crate::resolver::{RefreshPolicy, RefreshingResolver, ResolverFactory};
        use hickory_resolver::proto::{
            op::{Message, ResponseCode},
            rr::{RData, Record, rdata},
        };
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        #[derive(Clone, Copy)]
        enum Failure {
            Timeout,
            NoConnections,
            NxDomain,
        }

        let location = NetLocation::from_str("recovery.example.:443", None).unwrap();
        let expected_addresses: [SocketAddr; 1] = ["198.51.100.7:443".parse().unwrap()];

        for failure in [Failure::Timeout, Failure::NoConnections, Failure::NxDomain] {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let address = listener.local_addr().unwrap();
            let server = tokio_util::task::AbortOnDropHandle::new(tokio::spawn(async move {
                // Keeps the unanswered connection open so the lookup fails by timeout, not EOF.
                let _unanswered_connection = if matches!(failure, Failure::Timeout) {
                    let (mut stream, _) = listener.accept().await.unwrap();
                    let length = stream.read_u16().await.unwrap();
                    let mut bytes = vec![0; length as usize];
                    stream.read_exact(&mut bytes).await.unwrap();
                    Some(stream)
                } else {
                    None
                };
                let (mut stream, _) = listener.accept().await.unwrap();
                let length = stream.read_u16().await.unwrap();
                let mut bytes = vec![0; length as usize];
                stream.read_exact(&mut bytes).await.unwrap();
                let mut reply = Message::from_vec(&bytes).unwrap().into_response();
                if matches!(failure, Failure::NxDomain) {
                    reply.metadata.response_code = ResponseCode::NXDomain;
                } else {
                    reply.add_answer(Record::from_rdata(
                        reply.queries[0].name.clone(),
                        60,
                        RData::A(rdata::A("198.51.100.7".parse().unwrap())),
                    ));
                }
                let bytes = reply.to_vec().unwrap();
                stream.write_u16(bytes.len() as u16).await.unwrap();
                stream.write_all(&bytes).await.unwrap();
            }));
            let builds = Arc::new(AtomicUsize::new(0));
            let factory_builds = builds.clone();
            let factory: ResolverFactory = Arc::new(move || {
                let generation = factory_builds.fetch_add(1, Ordering::Relaxed);
                Box::pin(async move {
                    let bootstrap: Arc<dyn ShoesResolver> =
                        Arc::new(crate::resolver::NativeResolver::new());
                    let chain =
                        Arc::new(crate::tcp_factory::chain_builder::build_direct_chain_group(
                            bootstrap.clone(),
                        ));
                    let options = HickoryResolverOptions {
                        ip_strategy: IpStrategy::Ipv4Only,
                        request_timeout: Some(Duration::from_millis(250)),
                        attempts: 0,
                        ..Default::default()
                    };
                    let resolver = if matches!(failure, Failure::NoConnections) && generation == 0 {
                        HickoryResolver::build_pooled(
                            vec![],
                            chain,
                            bootstrap,
                            options,
                            "empty test pool".into(),
                            Arc::default(),
                        )?
                    } else {
                        HickoryResolver::from_server(
                            ParsedDnsServer::Tcp { addr: address },
                            chain,
                            bootstrap,
                            options,
                        )?
                    };
                    Ok(Arc::new(resolver) as Arc<dyn ShoesResolver>)
                })
            });
            let resolver = RefreshingResolver::new(
                factory,
                RefreshPolicy {
                    max_idle: Duration::from_secs(3600),
                },
                "hostname refresh regression".into(),
            )
            .await
            .unwrap();
            let result = tokio::time::timeout(HANG_LIMIT, resolver.resolve_location(&location))
                .await
                .unwrap();
            match failure {
                Failure::NxDomain => {
                    let error = result.unwrap_err();
                    assert_eq!(error.kind(), std::io::ErrorKind::Other);
                    assert!(
                        error
                            .get_ref()
                            .unwrap()
                            .is::<hickory_resolver::net::NetError>()
                    );
                    assert_eq!(builds.load(Ordering::Relaxed), 1);
                }
                Failure::Timeout | Failure::NoConnections => {
                    assert!(RefreshingResolver::should_refresh_for_error(
                        &result.unwrap_err()
                    ));
                    assert_eq!(builds.load(Ordering::Relaxed), 1);
                    assert_eq!(
                        resolver.resolve_location(&location).await.unwrap(),
                        expected_addresses
                    );
                    assert_eq!(builds.load(Ordering::Relaxed), 2);
                }
            }
            server.await.unwrap();
        }
    }

    #[test]
    fn test_dns_cache_min_ttl_reaches_hickory() {
        let bootstrap: Arc<dyn ShoesResolver> = Arc::new(crate::resolver::NativeResolver::new());
        let chain = Arc::new(crate::tcp_factory::chain_builder::build_direct_chain_group(
            bootstrap.clone(),
        ));
        for seconds in [0, 60, 3600] {
            let resolver = HickoryResolver::from_server(
                ParsedDnsServer::Tcp {
                    addr: "192.0.2.1:53".parse().unwrap(),
                },
                chain.clone(),
                bootstrap.clone(),
                HickoryResolverOptions {
                    cache_min_ttl_secs: seconds,
                    ..Default::default()
                },
            )
            .unwrap();
            let options = resolver.inner.options();
            assert_eq!(
                options.positive_min_ttl,
                Some(Duration::from_secs(seconds.into()))
            );
            assert_eq!(options.positive_max_ttl, None);
            assert_eq!(options.negative_min_ttl, None);
        }
    }

    #[test]
    fn test_hickory_resolver_options_default() {
        let opts = HickoryResolverOptions::default();
        assert_eq!(opts.ip_strategy, IpStrategy::default());
        assert_eq!(opts.request_timeout, Some(Duration::from_secs(5)));
        assert_eq!(opts.connect_timeout, Duration::from_secs(5));
        assert_eq!(opts.attempts, 2);
    }

    #[test]
    fn test_hickory_resolver_options_zero_timeout() {
        let opts = HickoryResolverOptions {
            request_timeout: None,
            ..Default::default()
        };
        assert!(opts.request_timeout.is_none());
    }

    #[test]
    fn test_hickory_resolver_options_custom() {
        let opts = HickoryResolverOptions {
            ip_strategy: IpStrategy::Ipv4Only,
            request_timeout: Some(Duration::from_secs(3)),
            connect_timeout: Duration::from_secs(1),
            attempts: 1,
            ..Default::default()
        };
        assert_eq!(opts.ip_strategy, IpStrategy::Ipv4Only);
        assert_eq!(opts.request_timeout, Some(Duration::from_secs(3)));
        assert_eq!(opts.connect_timeout, Duration::from_secs(1));
        assert_eq!(opts.attempts, 1);
    }
}
