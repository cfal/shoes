use super::*;
use crate::async_stream::AsyncMessageStream;
use crate::client_proxy_chain::{ClientProxyChain, InitialHopEntry};
use crate::resolver::NativeResolver;
use crate::tcp::socket_connector::SocketConnector;
use crate::tcp_factory::chain_builder::build_direct_chain_group;
use async_trait::async_trait;
use shoes_test_support::HANG_LIMIT;

#[tokio::test]
async fn dns_spawn_preserves_background_probe_context() {
    for background in [false, true] {
        let (send, receive) = tokio::sync::oneshot::channel();
        let spawn = async move {
            TokioSpawnHandle::default().spawn_bg(async move {
                send.send(crate::control::url_test::is_background())
                    .unwrap();
            });
        };
        if background {
            crate::control::url_test::BACKGROUND.scope((), spawn).await;
        } else {
            spawn.await;
        }
        assert_eq!(receive.await.unwrap(), background);
    }
}

#[tokio::test]
async fn downstream_dns_proxy_names_remain_remote_for_forwarding() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[derive(Debug)]
    struct RemoteOnly;
    impl Resolver for RemoteOnly {
        fn resolve_location(&self, location: &NetLocation) -> crate::resolver::ResolveFuture {
            assert_eq!(location.address().to_string(), "second.invalid");
            Box::pin(async { Err(io::Error::other("proxy name is only resolvable remotely")) })
        }
    }
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let first = listener.local_addr().unwrap();
    let fixture = tokio::spawn(async move {
        tokio::time::timeout(HANG_LIMIT, async {
            let (mut stream, _) = listener.accept().await.unwrap();
            for downstream in [true, false] {
                let mut greeting = [0; 3];
                stream.read_exact(&mut greeting).await.unwrap();
                assert_eq!(greeting, [5, 1, 0]);
                stream.write_all(&[5, 0]).await.unwrap();
                let mut header = [0; 4];
                stream.read_exact(&mut header).await.unwrap();
                assert_eq!(header, [5, 1, 0, if downstream { 3 } else { 1 }]);
                if downstream {
                    let length = stream.read_u8().await.unwrap();
                    let mut name = vec![0; length as usize];
                    stream.read_exact(&mut name).await.unwrap();
                    assert_eq!(name, b"second.invalid");
                    assert_eq!(stream.read_u16().await.unwrap(), 1080);
                } else {
                    let mut address = [0; 4];
                    stream.read_exact(&mut address).await.unwrap();
                    assert_eq!(address, [192, 0, 2, 53]);
                    assert_eq!(stream.read_u16().await.unwrap(), 80);
                }
                stream
                    .write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0, 0])
                    .await
                    .unwrap();
            }
            assert!(stream.read_u8().await.is_err());
        })
        .await
        .unwrap();
    });
    let resolver: Arc<dyn Resolver> = Arc::new(RemoteOnly);
    let chain = crate::config::test_support::from_json(serde_json::json!([
        {"address": first.to_string(), "protocol": {"type": "socks"}},
        {"address": "second.invalid:1080", "protocol": {"type": "socks"}}
    ]))
    .unwrap();
    let chains = Arc::new(
        crate::tcp_factory::chain_builder::build_client_chain_group_with_limits(
            crate::option_util::NoneOrSome::One(chain),
            resolver.clone(),
            Default::default(),
        )
        .unwrap(),
    );
    let provider = ProxyRuntimeProvider::with_bootstrap(chains, resolver, Duration::from_secs(2));
    drop(
        provider
            .connect_tcp("192.0.2.53:80".parse().unwrap(), None, None)
            .await
            .unwrap(),
    );
    fixture.await.unwrap();
}

#[derive(Debug, Default)]
struct TestSocketConnector {
    delay: Duration,
    stream: parking_lot::Mutex<Option<tokio::io::DuplexStream>>,
}

#[async_trait]
impl SocketConnector for TestSocketConnector {
    async fn connect(
        &self,
        _resolver: &Arc<dyn Resolver>,
        _address: &crate::address::ResolvedLocation,
    ) -> io::Result<Box<dyn AsyncStream>> {
        let stream = self.stream.lock().take();
        let Some(stream) = stream else {
            return std::future::pending().await;
        };
        tokio::time::sleep(self.delay).await;
        Ok(Box::new(stream))
    }

    async fn connect_udp_bidirectional(
        &self,
        _resolver: &Arc<dyn Resolver>,
        _target: crate::address::ResolvedLocation,
    ) -> io::Result<Box<dyn AsyncMessageStream>> {
        unreachable!("TCP timeout tests do not open UDP streams")
    }

    fn bind_interface(&self) -> Option<&str> {
        None
    }
}

fn test_chain_group(connector: TestSocketConnector) -> Arc<ClientChainGroup> {
    Arc::new(ClientChainGroup::new(vec![ClientProxyChain::new(
        vec![InitialHopEntry::Direct(Arc::new(connector))],
        vec![],
    )]))
}

#[test]
fn test_provider_is_clone() {
    // RuntimeProvider requires Clone
    let resolver = Arc::new(NativeResolver::new());
    let chain_group = Arc::new(build_direct_chain_group(resolver.clone()));
    let provider =
        ProxyRuntimeProvider::with_bootstrap(chain_group, resolver, TEST_CONNECT_TIMEOUT);
    let _cloned = provider.clone();
}

#[test]
fn test_spawn_handle_is_clone() {
    let handle = TokioSpawnHandle::default();
    let _cloned = handle.clone();
}

#[tokio::test]
async fn direct_udp_connects_to_the_selected_server() {
    let resolver = Arc::new(NativeResolver::new());
    let chain_group = Arc::new(build_direct_chain_group(resolver.clone()));
    let provider =
        ProxyRuntimeProvider::with_bootstrap(chain_group, resolver, TEST_CONNECT_TIMEOUT);

    let local_addr: SocketAddr = "127.0.0.1:0".parse().unwrap();
    let server = tokio::net::UdpSocket::bind(local_addr).await.unwrap();
    let server_addr = server.local_addr().unwrap();
    let socket = provider.connect_udp(local_addr, server_addr).await.unwrap();
    assert_eq!(socket.peer_addr().unwrap(), server_addr);
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[tokio::test]
async fn new_dns_sockets_follow_direct_selector_changes() {
    let config = r#"
- client_group: dns-route
  type: selector
  default: usable
  client_chains:
    - chain:
        - name: unavailable
          bind_interface: shoes-missing
          protocol: {type: direct}
    - chain:
        - name: usable
          protocol: {type: direct}
- dns_group: upstream
  dns_servers:
    - url: udp://192.0.2.1
      client_chain: dns-route
"#;
    let mut validated =
        crate::config::create_server_configs(serde_yaml::from_str(config).unwrap()).unwrap();
    let mut owner = crate::control::selection::SelectionOwner::new(None).unwrap();
    owner
        .activate(validated.catalog.take().unwrap().selection)
        .unwrap();
    let resolver: Arc<dyn Resolver> = Arc::new(NativeResolver::new());
    let chains = validated.dns_groups.remove(0).specs.remove(0).client_chains;
    let group = crate::tcp_factory::chain_builder::try_build_client_chain_group(
        crate::option_util::NoneOrSome::Some(chains),
        resolver.clone(),
    )
    .unwrap();
    let provider =
        ProxyRuntimeProvider::with_bootstrap(Arc::new(group), resolver, TEST_CONNECT_TIMEOUT)
            .with_quic_memory(0);
    let local = "0.0.0.0:0".parse().unwrap();
    let server = "127.0.0.1:53".parse().unwrap();
    let udp = provider.connect_udp(local, server).await.unwrap();
    let quic_local = std::net::UdpSocket::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap();
    let quic = provider
        .quic_binder()
        .unwrap()
        .bind_quic(quic_local, server)
        .unwrap();
    owner.select("dns-route", "unavailable").unwrap();
    assert!(provider.connect_udp(local, server).await.is_err());
    assert!(
        provider
            .quic_binder()
            .unwrap()
            .bind_quic(local, server)
            .is_err()
    );
    assert!(udp.local_addr().is_ok());
    assert_eq!(udp.peer_addr().unwrap(), server);
    assert!(std::net::UdpSocket::bind(quic_local).is_err());
    drop(quic);
    assert!(std::net::UdpSocket::bind(quic_local).is_ok());
    owner.select("dns-route", "usable").unwrap();
    assert!(provider.connect_udp(local, server).await.is_ok());
    assert!(
        provider
            .quic_binder()
            .unwrap()
            .bind_quic(local, server)
            .is_ok()
    );
}

#[tokio::test]
async fn test_connect_tcp_with_direct_chain_connects_to_target() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let server_addr = listener.local_addr().unwrap();
    let resolver = Arc::new(NativeResolver::new());
    let chain_group = Arc::new(build_direct_chain_group(resolver.clone()));
    let provider =
        ProxyRuntimeProvider::with_bootstrap(chain_group, resolver, TEST_CONNECT_TIMEOUT);

    let result = provider.connect_tcp(server_addr, None, None).await;
    assert!(result.is_ok());
    assert!(
        tokio::time::timeout(TEST_CONNECT_TIMEOUT, listener.accept())
            .await
            .is_ok()
    );
}

#[test]
fn test_create_handle() {
    let resolver = Arc::new(NativeResolver::new());
    let chain_group = Arc::new(build_direct_chain_group(resolver.clone()));
    let provider =
        ProxyRuntimeProvider::with_bootstrap(chain_group, resolver, TEST_CONNECT_TIMEOUT);
    let _handle = provider.create_handle();
}

#[test]
fn test_quic_binder_available() {
    let resolver = Arc::new(NativeResolver::new());
    let chain_group = Arc::new(build_direct_chain_group(resolver.clone()));
    let provider =
        ProxyRuntimeProvider::with_bootstrap(chain_group, resolver, TEST_CONNECT_TIMEOUT);
    assert!(provider.quic_binder().is_some());
}

fn run_quic_test_in_child(name: &str) -> bool {
    if std::env::var("SHOES_DNS_QUIC_TEST_CHILD").as_deref() == Ok(name) {
        crate::resources::configure(crate::config::GlobalLimits {
            quic_memory_bytes: Some(16 << 20),
            ..Default::default()
        })
        .unwrap();
        return false;
    }
    shoes_test_support::isolated::run_isolated(
        &format!("dns::proxy_runtime::tests::{name}"),
        "SHOES_DNS_QUIC_TEST_CHILD",
        name,
    );
    true
}

#[tokio::test]
async fn quic_binder_keeps_candidate_reservation_without_publishing_limits() {
    if run_quic_test_in_child("quic_binder_keeps_candidate_reservation_without_publishing_limits") {
        return;
    }
    let resolver = Arc::new(NativeResolver::new());
    let provider = ProxyRuntimeProvider::with_bootstrap(
        Arc::new(build_direct_chain_group(resolver.clone())),
        resolver,
        TEST_CONNECT_TIMEOUT,
    )
    .with_quic_memory(1 << 20)
    .with_quic_socket_buffer(65536);
    assert_eq!(crate::resources::limits().quic_dns_memory_bytes, 16 << 20);
    assert_eq!(crate::resources::limits().quic_socket_buffer, 8 << 20);
    assert_eq!(provider.quic_binder.socket_buffer, 65536);
    let binder = provider.quic_binder().unwrap();
    let bind = || {
        binder.bind_quic(
            "0.0.0.0:0".parse().unwrap(),
            "127.0.0.1:443".parse().unwrap(),
        )
    };
    crate::resources::configure(crate::config::GlobalLimits {
        quic_memory_bytes: Some(512 << 10),
        ..Default::default()
    })
    .unwrap();
    let error = bind().unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::ConnectionRefused);
    assert!(
        error
            .to_string()
            .contains("requested 1048576 bytes, active 0 bytes, live cap 524288")
    );
    crate::resources::configure(crate::config::GlobalLimits {
        quic_memory_bytes: Some(2 << 20),
        ..Default::default()
    })
    .unwrap();
    let socket = bind().unwrap();
    assert_eq!(
        crate::resources::snapshot().quic_buffer_bytes.active,
        1 << 20
    );
    let second = bind().unwrap();
    crate::resources::configure(crate::config::GlobalLimits {
        quic_memory_bytes: Some(1 << 20),
        ..Default::default()
    })
    .unwrap();
    assert_eq!(
        crate::resources::snapshot().quic_buffer_bytes.active,
        2 << 20
    );
    assert!(bind().is_err());
    drop(second);
    assert!(bind().is_err());
    drop(socket);
    assert_eq!(crate::resources::snapshot().quic_buffer_bytes.active, 0);
    assert!(bind().is_ok());
}

#[tokio::test]
async fn quic_binder_reserves_shared_memory_until_last_socket_drop() {
    if run_quic_test_in_child("quic_binder_reserves_shared_memory_until_last_socket_drop") {
        return;
    }
    let binder = ProxyQuicBinder {
        retirement: tokio_util::sync::CancellationToken::new(),
        chain_group: Arc::new(build_direct_chain_group(Arc::new(NativeResolver::new()))),
        memory_bytes: crate::resources::limits().quic_dns_memory_bytes,
        socket_buffer: crate::resources::limits().quic_socket_buffer,
    };
    let local_addr = "0.0.0.0:0".parse().unwrap();
    let server_addr = "127.0.0.1:443".parse().unwrap();
    let memory_bytes =
        crate::resources::configure_quic_transport(&mut quinn::TransportConfig::default());
    assert!(crate::resources::try_quic_memory(memory_bytes).is_some());
    let socket = binder.bind_quic(local_addr, server_addr).unwrap();
    assert_eq!(
        crate::resources::snapshot().quic_buffer_bytes.active,
        16 << 20
    );
    assert!(crate::resources::try_quic_memory(memory_bytes).is_none());
    assert_eq!(
        binder
            .bind_quic(local_addr, server_addr)
            .unwrap_err()
            .kind(),
        io::ErrorKind::ConnectionRefused,
    );
    let clone = socket.clone();
    drop(socket);
    assert_eq!(
        crate::resources::snapshot().quic_buffer_bytes.active,
        16 << 20
    );
    drop(clone);
    assert_eq!(crate::resources::snapshot().quic_buffer_bytes.active, 0);

    let occupied = std::net::UdpSocket::bind(local_addr).unwrap();
    assert!(
        binder
            .bind_quic(occupied.local_addr().unwrap(), server_addr)
            .is_err()
    );
    assert_eq!(crate::resources::snapshot().quic_buffer_bytes.active, 0);
    assert!(binder.bind_quic(local_addr, server_addr).is_ok());
}

#[tokio::test]
async fn h3_lookup_uses_budgeted_socket_and_releases_it_on_teardown() {
    if run_quic_test_in_child("h3_lookup_uses_budgeted_socket_and_releases_it_on_teardown") {
        return;
    }
    for stall in [false, true] {
        tokio::time::timeout(HANG_LIMIT, check_h3_connection(stall))
            .await
            .unwrap();
    }
}

async fn h3_fixture() -> (
    hickory_resolver::net::h3::h3_server::H3Server,
    hickory_resolver::net::ConnectionConfig,
    ProxyRuntimeProvider,
    rustls::ClientConfig,
) {
    use hickory_resolver::net::h3::h3_server::H3Server;
    use hickory_resolver::net::{ConnectionConfig, ProtocolConfig};

    let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let mut roots = rustls::RootCertStore::empty();
    roots.add(cert.cert.der().clone()).unwrap();
    let mut tls = shoes_test_support::tls::server_builder(rustls::DEFAULT_VERSIONS)
        .with_no_client_auth()
        .with_single_cert(
            vec![cert.cert.der().clone()],
            rustls::pki_types::PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der()).into(),
        )
        .unwrap();
    tls.alpn_protocols = vec![b"h3".to_vec()];
    let server = H3Server::new(
        tokio::net::UdpSocket::bind("0.0.0.0:0")
            .await
            .unwrap()
            .try_into()
            .unwrap(),
        Arc::new(tls),
    )
    .unwrap();
    let mut connection_config = ConnectionConfig::new(ProtocolConfig::H3 {
        server_name: "localhost".into(),
        path: "/dns-query".into(),
        disable_grease: true,
        disable_sni: false,
    });
    connection_config.port = server.local_addr().unwrap().port();
    let bootstrap = Arc::new(NativeResolver::new());
    let provider = ProxyRuntimeProvider::with_bootstrap(
        Arc::new(build_direct_chain_group(bootstrap.clone())),
        bootstrap,
        Duration::from_secs(5),
    );
    let tls = shoes_test_support::tls::client_builder(rustls::DEFAULT_VERSIONS)
        .with_root_certificates(roots)
        .with_no_client_auth();
    (server, connection_config, provider, tls)
}

async fn wait_for_h3_socket_release() {
    // A cached resolver must not keep a retired socket's memory lease.
    tokio::time::timeout(HANG_LIMIT, async {
        while crate::resources::snapshot().quic_buffer_bytes.active != 0 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn h3_retirement_interrupts_setup_and_active_siblings() {
    use futures::StreamExt;
    use hickory_resolver::net::{ConnectionProvider, NetworkContext};
    use hickory_resolver::proto::op::{Message, Query};
    use hickory_resolver::proto::rr::{Name, RecordType};

    if run_quic_test_in_child("h3_retirement_interrupts_setup_and_active_siblings") {
        return;
    }
    for handshake in [true, false] {
        let (mut server, config, provider, tls) = h3_fixture().await;
        let options = crate::dns::HickoryResolverOptions {
            connect_timeout: HANG_LIMIT,
            request_timeout: Some(HANG_LIMIT),
            ..Default::default()
        };
        let context = NetworkContext::with_tls(options.network_config(), tls);
        let connecting = provider
            .connect("127.0.0.1".parse().unwrap(), &config, &context)
            .unwrap();
        let serve = async {
            let incoming = server.accept().await.unwrap();
            if handshake {
                provider.retire();
                // Keep the peer silent until the client has actually released its socket.
                wait_for_h3_socket_release().await;
                drop(incoming);
                return;
            }
            let quic = incoming.accept().unwrap().await.unwrap();
            let mut connection = h3::server::Connection::<_, bytes::Bytes>::new(
                h3_quinn::Connection::new(quic.clone()),
            )
            .await
            .unwrap();
            let mut requests = Vec::new();
            for _ in 0..2 {
                let request = connection.accept().await.unwrap().unwrap();
                requests.push(request.resolve_request().await.unwrap());
            }
            provider.retire();
            quic.closed().await;
        };
        let client = async {
            let result = connecting.await;
            if handshake {
                assert!(matches!(
                    result,
                    Err(hickory_resolver::net::NetError::ConnectionClosed)
                ));
                return;
            }
            let sender = result.unwrap();
            let request = async |name: &str| {
                let mut query = Message::query();
                query.add_query(Query::new(Name::from_ascii(name).unwrap(), RecordType::A));
                let error = sender.send(query.into()).next().await.unwrap().unwrap_err();
                let error = crate::dns::exchange::net_error(error);
                assert_eq!(
                    error.kind(),
                    std::io::ErrorKind::ConnectionAborted,
                    "{error:?}"
                );
            };
            tokio::join!(request("one.test."), request("two.test."));
            wait_for_h3_socket_release().await;
        };
        tokio::time::timeout(Duration::from_secs(8), async {
            tokio::join!(serve, client)
        })
        .await
        .unwrap();
    }
}

async fn check_h3_connection(stall: bool) {
    use bytes::Buf;
    use hickory_resolver::config::{NameServerConfig, ResolverConfig};
    use hickory_resolver::proto::op::{Message, MessageType};
    use hickory_resolver::proto::rr::{RData, Record, rdata::A};

    let (mut server, connection_config, provider, tls) = h3_fixture().await;
    let config = ResolverConfig::from_parts(
        None,
        vec![],
        vec![NameServerConfig::new(
            "127.0.0.1".parse().unwrap(),
            true,
            vec![connection_config],
        )],
    );
    let options = crate::dns::HickoryResolverOptions {
        request_timeout: Some(Duration::from_secs(1)),
        ..Default::default()
    };
    let mut builder = hickory_resolver::Resolver::builder_with_config(config, provider.clone());
    builder.options_mut().attempts = if stall { 0 } else { 2 };
    let resolver = builder
        .with_network(options.network_config())
        .with_tls_config(tls)
        .build()
        .unwrap();
    let answer = RData::A(A::new(192, 0, 2, 42));
    let serve = async {
        let incoming = server.accept().await.unwrap();
        let quic = incoming.accept().unwrap().await.unwrap();
        let mut connection =
            h3::server::Connection::<_, bytes::Bytes>::new(h3_quinn::Connection::new(quic.clone()))
                .await
                .unwrap();
        let closed = async {
            let reason = quic.closed().await;
            assert!(
                matches!(&reason, quinn::ConnectionError::ApplicationClosed(close)
                if close.error_code.into_inner() == h3::error::Code::H3_NO_ERROR.value()),
                "{reason:?}"
            );
        };
        let expected: &[&str] = if stall {
            &["memory.test.", "stall.test."]
        } else {
            &["status.test.", "cancel.test.", "memory.test."]
        };
        for expected_name in expected {
            let request = connection.accept().await.unwrap().unwrap();
            let (request, mut stream) = request.resolve_request().await.unwrap();
            assert_eq!(request.method(), "POST");
            assert_eq!(request.uri().path(), "/dns-query");
            let mut body = Vec::new();
            while let Some(mut data) = stream.recv_data().await.unwrap() {
                body.extend_from_slice(&data.copy_to_bytes(data.remaining()));
            }
            let mut response = Message::from_vec(&body).unwrap();
            let name = &response.queries[0].name;
            assert_eq!(name.to_string(), *expected_name);
            let (status, body) = match *expected_name {
                "stall.test." => {
                    closed.await;
                    return;
                }
                "cancel.test." => {
                    stream.stop_stream(h3::error::Code::H3_REQUEST_CANCELLED);
                    continue;
                }
                "status.test." => (503, b"private upstream diagnostics".to_vec()),
                "memory.test." => {
                    response.metadata.message_type = MessageType::Response;
                    response.add_answer(Record::from_rdata(name.clone(), 60, answer.clone()));
                    (200, response.to_vec().unwrap())
                }
                _ => panic!("unexpected H3 query {name}"),
            };
            stream
                .send_response(
                    http::Response::builder()
                        .status(status)
                        .header("content-type", "application/dns-message")
                        .header("content-length", body.len())
                        .body(())
                        .unwrap(),
                )
                .await
                .unwrap();
            stream.send_data(body.into()).await.unwrap();
            stream.finish().await.unwrap();
        }
        closed.await;
    };
    let lookup = async {
        if !stall {
            let status = resolver.ipv4_lookup("status.test.").await.unwrap_err();
            assert!(status.is_terminal_doh_error(), "{status:?}");
            assert!(status.to_string().contains("503"));
            assert!(!format!("{status:?}").contains("private upstream diagnostics"));
            let cancelled = resolver.ipv4_lookup("cancel.test.").await.unwrap_err();
            assert!(cancelled.is_terminal_doh_error(), "{cancelled:?}");
        }
        let result = resolver.ipv4_lookup("memory.test.").await.unwrap();
        assert_eq!(result.answers()[0].data, answer);
        assert_eq!(
            crate::resources::snapshot().quic_buffer_bytes.active,
            16 << 20
        );
        if stall {
            let error = resolver.ipv4_lookup("stall.test.").await.unwrap_err();
            assert!(
                matches!(error, hickory_resolver::net::NetError::Timeout),
                "{error:?}"
            );
        } else {
            provider.retire();
        }
    };
    tokio::join!(serve, lookup);
    wait_for_h3_socket_release().await;
    drop(resolver);
}

#[tokio::test(start_paused = true)]
async fn dot_tcp_setup_and_handshake_share_one_deadline() {
    use hickory_resolver::net::{ConnectionConfig, ConnectionProvider, NetError, NetworkContext};
    use tokio::io::AsyncReadExt;

    let budget = Duration::from_secs(5);
    for delay in [Duration::from_secs(3), budget] {
        let (client, mut peer) = tokio::io::duplex(8192);
        let chain = test_chain_group(TestSocketConnector {
            delay,
            stream: parking_lot::Mutex::new(Some(client)),
        });
        let provider =
            ProxyRuntimeProvider::with_bootstrap(chain, Arc::new(NativeResolver::new()), budget);
        let options = crate::dns::HickoryResolverOptions {
            connect_timeout: budget,
            ..Default::default()
        };
        let context = NetworkContext::with_tls(
            options.network_config(),
            crate::rustls_config_util::create_dns_client_config(),
        );
        let config = ConnectionConfig::tls("dns.example".into());
        let start = tokio::time::Instant::now();
        let result = provider
            .connect("192.0.2.1".parse().unwrap(), &config, &context)
            .unwrap()
            .await;
        assert!(matches!(result, Err(NetError::Timeout)));
        assert_eq!(start.elapsed(), budget);

        // If TCP consumed the entire budget, TLS must not send a ClientHello.
        let mut hello = Vec::new();
        peer.read_to_end(&mut hello).await.unwrap();
        assert_eq!(hello.is_empty(), delay == budget);
    }
}

#[tokio::test]
async fn test_connect_tcp_respects_timeout() {
    let resolver = Arc::new(NativeResolver::new());
    let chain_group = test_chain_group(TestSocketConnector::default());
    let provider =
        ProxyRuntimeProvider::with_bootstrap(chain_group, resolver, TEST_CONNECT_TIMEOUT);

    let server_addr: SocketAddr = "192.0.2.1:53".parse().unwrap();

    let start = std::time::Instant::now();
    let result = provider
        .connect_tcp(server_addr, None, Some(Duration::from_millis(100)))
        .await;
    let elapsed = start.elapsed();

    let err = match result {
        Err(e) => e,
        Ok(_) => panic!("connection should fail"),
    };
    assert_eq!(
        err.kind(),
        std::io::ErrorKind::TimedOut,
        "should be timeout error"
    );

    // Verify timeout was respected (should complete in ~100ms, not 5+ seconds)
    assert!(
        elapsed < Duration::from_secs(1),
        "timeout should fire quickly, but took {:?}",
        elapsed
    );
}

#[tokio::test]
async fn test_connect_tcp_caps_passed_timeout_by_configured_connect_timeout() {
    let resolver = Arc::new(NativeResolver::new());
    let chain_group = test_chain_group(TestSocketConnector::default());
    let provider =
        ProxyRuntimeProvider::with_bootstrap(chain_group, resolver, Duration::from_millis(100));

    let server_addr: SocketAddr = "192.0.2.1:53".parse().unwrap();

    let start = std::time::Instant::now();
    let result = provider
        .connect_tcp(server_addr, None, Some(Duration::from_secs(5)))
        .await;
    let elapsed = start.elapsed();

    let err = match result {
        Err(e) => e,
        Ok(_) => panic!("connection should fail"),
    };
    assert_eq!(err.kind(), std::io::ErrorKind::TimedOut);
    assert!(
        elapsed < Duration::from_secs(1),
        "configured connect timeout should cap a longer request timeout, but took {:?}",
        elapsed
    );
}

#[tokio::test]
async fn test_connect_tcp_uses_configured_timeout_when_none() {
    let resolver = Arc::new(NativeResolver::new());
    let chain_group = test_chain_group(TestSocketConnector::default());
    let provider =
        ProxyRuntimeProvider::with_bootstrap(chain_group, resolver, TEST_CONNECT_TIMEOUT);

    let server_addr: SocketAddr = "192.0.2.1:53".parse().unwrap();

    let start = std::time::Instant::now();
    let result = provider.connect_tcp(server_addr, None, None).await;
    let elapsed = start.elapsed();

    let err = match result {
        Err(e) => e,
        Ok(_) => panic!("connection should fail"),
    };
    assert_eq!(
        err.kind(),
        std::io::ErrorKind::TimedOut,
        "should be timeout error"
    );

    assert!(
        elapsed < Duration::from_secs(1),
        "configured timeout should apply, but took {:?}",
        elapsed
    );
    assert!(
        elapsed >= Duration::from_millis(50),
        "configured timeout fired too early after {:?}",
        elapsed
    );
}
