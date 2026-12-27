use super::*;
use crate::{
    config::{self, ResolvedConfig, ResolvedRuleConfig, ResolvedServerConfig},
    http2::stream::H2MultiStream,
    resolver::NativeResolver,
    tcp::tcp_handler::TcpServerSetupResult,
    tcp_factory::{
        tcp_client_handler_factory::create_test_selector,
        tcp_server_handler_factory::create_tcp_server_handler,
    },
};
use serde_json::{Value, json};
use shoes_test_support::HANG_LIMIT;
use tokio::{
    io::AsyncReadExt,
    net::{TcpListener, UdpSocket},
    time::timeout,
};

pub(super) fn routing() -> (Arc<ClientProxySelector>, Arc<dyn Resolver>) {
    let resolver: Arc<dyn Resolver> = Arc::new(NativeResolver::new());
    let selector =
        create_test_selector(vec![ResolvedRuleConfig::default()], resolver.clone()).unwrap();
    (Arc::new(selector), resolver)
}

fn listener(mut protocol: Value, quic: bool) -> (Value, rustls::ClientConfig) {
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let mut roots = rustls::RootCertStore::empty();
    roots.add(cert.cert.der().clone()).unwrap();
    let mut client = shoes_test_support::tls::client_builder(rustls::DEFAULT_VERSIONS)
        .with_root_certificates(roots)
        .with_no_client_auth();
    protocol["type"] = json!("masque");
    let mut tls = json!({"cert":cert.cert.pem(),"key":cert.signing_key.serialize_pem()});
    let mut server = json!({"address":"127.0.0.1:443"});
    if quic {
        client.alpn_protocols = vec![b"h3".to_vec()];
        server["transport"] = json!("quic");
        server["quic_settings"] = tls;
        server["protocol"] = protocol;
    } else {
        client.alpn_protocols = vec![b"h2".to_vec()];
        tls["protocol"] = protocol;
        server["protocol"] = json!({"type":"tls","default_tls_target":tls});
    }
    (server, client)
}

pub(super) fn compile(server: Value) -> io::Result<ResolvedServerConfig> {
    let config = serde_json::from_value(server).map_err(io::Error::other)?;
    let ResolvedConfig::Server(server) = config::create_server_configs(vec![config])?
        .configs
        .remove(0)
    else {
        panic!()
    };
    Ok(server)
}

#[test]
fn config_and_redaction() {
    let (mut quic, _) = listener(json!({}), true);
    assert_eq!(
        compile(quic.clone())
            .unwrap()
            .quic_settings
            .unwrap()
            .alpn_protocols
            .into_vec(),
        ["h3"]
    );
    quic["quic_settings"]["alpn_protocols"] = json!("h2");
    assert!(compile(quic).is_err());
    let (mut tls, _) = listener(json!({"connect_ip":true,"ip_pool":"10.0.0.0/24"}), false);
    assert!(compile(tls.clone()).is_ok());
    tls["protocol"]["default_tls_target"]["alpn_protocols"] = json!("http/1.1");
    assert!(compile(tls).is_err());
    for invalid in [
        json!({"users":[{}]}),
        json!({"users":{"username":"a"}}),
        json!({"users":{"username":"a","password":"b","bearer_token":"c"}}),
        json!({"connect_ip":true}),
        json!({"ip_pool":"broken/24"}),
        json!({"ip_pool":"10.0.0.0/31"}),
        json!({"routes":"bad"}),
        json!({"mtu":1279}),
        json!({"mtu":1501}),
        json!({"resource_limits":{"max_udp_sessions":0}}),
    ] {
        assert!(
            compile(listener(invalid.clone(), true).0).is_err(),
            "{invalid}"
        );
    }
    let config: MasqueServerConfig = serde_yaml::from_str(
        "users: [{username: alice, password: private}, {bearer_token: secret}]",
    )
    .unwrap();
    assert!(!format!("{config:?}").contains("private"));
    assert!(!format!("{config:?}").contains("secret"));
    assert!(config.connect_tcp && config.connect_udp && !config.connect_ip);
}

#[test]
fn many_pools_share_one_gateway_per_family() {
    let mut pools: Vec<_> = (0..10).map(|i| format!("10.0.{i}.0/30")).collect();
    pools.extend(["fd00::/64".to_owned(), "fd01::/64".to_owned()]);
    let config: MasqueServerConfig =
        serde_json::from_value(json!({"connect_ip":true,"ip_pool":pools})).unwrap();
    let pool = ip_pool::IpPool::new(ip_pool::networks(&config).unwrap().0);
    assert_eq!(
        pool.gateways(),
        [
            "10.0.0.1".parse::<std::net::IpAddr>().unwrap(),
            "fd00::1".parse().unwrap()
        ]
    );
    let mut leases: Vec<_> = (0..10).map(|_| pool.lease().unwrap()).collect();
    assert_eq!(leases[9].addresses[0].to_string(), "10.0.9.2");
    assert!(leases[9].request("10.0.9.1".parse().unwrap()).is_none());
    let requested = "fd01::2".parse().unwrap();
    assert_eq!(leases[9].request(requested), Some(requested));
}

#[test]
fn dual_stack_pool_releases_and_honors_requests() {
    let config: MasqueServerConfig =
        serde_yaml::from_str("ip_pool: ['10.0.0.0/30','fd00::/64']").unwrap();
    let pool = ip_pool::IpPool::new(ip_pool::networks(&config).unwrap().0);
    let mut lease = pool.lease().unwrap();
    assert_eq!(lease.addresses[0].to_string(), "10.0.0.2");
    assert_eq!(lease.addresses[1].to_string(), "fd00::2");
    assert!(pool.lease().is_none());
    for invalid in ["10.0.0.0", "10.0.0.1", "10.0.0.3", "10.0.0.4", "fd00::1"] {
        assert!(lease.request(invalid.parse().unwrap()).is_none());
    }
    let requested = "fd00::abcd".parse().unwrap();
    assert_eq!(lease.request(requested), Some(requested));
    drop(lease);
    assert_eq!(pool.lease().unwrap().request(requested), Some(requested));
}

pub(super) async fn tcp_echo(bind: &str) -> SocketAddr {
    let listener = TcpListener::bind(bind).await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                let (mut read, mut write) = stream.split();
                let _ = tokio::io::copy(&mut read, &mut write).await;
            });
        }
    });
    addr
}

pub(super) async fn udp_echo() -> SocketAddr {
    let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = udp.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buf = vec![0; 65536];
        while let Ok((n, peer)) = udp.recv_from(&mut buf).await {
            udp.send_to(&buf[..n], peer).await.unwrap();
        }
    });
    addr
}

async fn h2_client(config: Value) -> ::h2::client::SendRequest<Bytes> {
    let (server, client) = listener(config, false);
    let (selector, resolver) = routing();
    let handler = create_tcp_server_handler(
        compile(server).unwrap().protocol,
        &selector,
        &resolver,
        None,
    )
    .unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.unwrap();
        let TcpServerSetupResult::Session(session) =
            handler.setup_server_stream(Box::new(tcp)).await.unwrap()
        else {
            panic!()
        };
        session.await;
    });
    let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
    let tls = tokio_rustls::TlsConnector::from(Arc::new(client))
        .connect("localhost".try_into().unwrap(), tcp)
        .await
        .unwrap();
    assert_eq!(tls.get_ref().1.alpn_protocol(), Some(b"h2".as_slice()));
    let (client, driver) = ::h2::client::handshake(tls).await.unwrap();
    tokio::spawn(driver);
    while !client.is_extended_connect_protocol_enabled() {
        tokio::task::yield_now().await;
    }
    client
}

async fn h2_request(
    client: &mut ::h2::client::SendRequest<Bytes>,
    protocol: Option<&'static str>,
    target: &str,
    auth: Option<&str>,
    expected: u16,
) -> H2MultiStream {
    let mut request = http::Request::builder()
        .method("CONNECT")
        .version(http::Version::HTTP_2);
    if let Some(protocol) = protocol {
        request = request
            .extension(::h2::ext::Protocol::from_static(protocol))
            .uri(format!("https://localhost{target}"));
    } else {
        request = request.uri(target);
    }
    if let Some(value) = auth {
        request = request.header("proxy-authorization", value);
    }
    let (response, send) = client
        .send_request(request.body(()).unwrap(), false)
        .unwrap();
    let response = response.await.unwrap();
    assert_eq!(response.status(), expected);
    if protocol.is_some() && expected == 200 {
        assert_eq!(response.headers()["capsule-protocol"], "?1");
    }
    H2MultiStream::new(send, response.into_body())
}

async fn tcp_roundtrip(mut stream: impl AsyncRead + AsyncWrite + Unpin) {
    let data = vec![42; 35000];
    stream.write_all(&data).await.unwrap();
    stream.shutdown().await.unwrap();
    let mut echoed = Vec::new();
    stream.read_to_end(&mut echoed).await.unwrap();
    assert_eq!(echoed, data);
}

#[tokio::test]
async fn h2_challenges_advertise_each_configured_scheme_once() {
    timeout(HANG_LIMIT, async {
        let basic = json!({"username":"u","password":"p"});
        let bearer = json!({"bearer_token":"token"});
        let basic_challenge = r#"Basic realm="masque""#;
        let bearer_challenge = r#"Bearer realm="masque""#;
        for (users, expected) in [
            (json!([basic]), vec![basic_challenge]),
            (json!([bearer]), vec![bearer_challenge]),
            (
                json!([bearer, basic, {"bearer_token":"other"}]),
                vec![basic_challenge, bearer_challenge],
            ),
        ] {
            let mut client = h2_client(json!({"users":users})).await;
            let request = http::Request::builder()
                .method("CONNECT")
                .version(http::Version::HTTP_2)
                .uri("127.0.0.1:80")
                .body(())
                .unwrap();
            let (response, _send) = client.send_request(request, false).unwrap();
            let response = response.await.unwrap();
            assert_eq!(response.status(), 407);
            let challenges: Vec<_> = response
                .headers()
                .get_all("proxy-authenticate")
                .iter()
                .map(|h| h.to_str().unwrap())
                .collect();
            assert_eq!(challenges, expected);
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn h2_reset_releases_half_closed_tcp_relay_on_live_session() {
    timeout(HANG_LIMIT, async {
        let budget = Arc::new(crate::resources::Budget::new(Some(1)));
        let _clear = crate::relay_contract::install_stream_budget(budget.clone());
        let mut client = h2_client(json!({})).await;
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let request = http::Request::builder()
            .method("CONNECT")
            .version(http::Version::HTTP_2)
            .uri(listener.local_addr().unwrap().to_string())
            .body(())
            .unwrap();
        let (response, mut send) = client.send_request(request, false).unwrap();
        let response = response.await.unwrap();
        assert_eq!(response.status(), 200);
        send.send_data(Bytes::from_static(b"tail"), true).unwrap();

        // Leave the upstream write half open and silent after the relay forwards FIN.
        let (mut upstream, _) = listener.accept().await.unwrap();
        let mut upload = Vec::new();
        upstream.read_to_end(&mut upload).await.unwrap();
        assert_eq!(upload, b"tail");
        assert_eq!(budget.available_permits(), 0);
        let released = budget.released();
        send.send_reset(::h2::Reason::CANCEL);
        released.await;
        assert_eq!(budget.available_permits(), 1);

        let target = tcp_echo("127.0.0.1:0").await;
        let stream = h2_request(&mut client, None, &target.to_string(), None, 200).await;
        tcp_roundtrip(stream).await;
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn h2_tls_auth_and_tcp() {
    timeout(HANG_LIMIT,async {
        let target = tcp_echo("127.0.0.1:0").await;
        let mut client = h2_client(json!({"users":[{"username":"u","password":"p"},{"name":"test","bearer_token":"token"}]})).await;
        for auth in [None,Some("Basic dTpx"),Some("Bearer invalid")] {
            h2_request(&mut client,None,&target.to_string(),auth,407).await;
        }
        let plain = h2_request(&mut client,None,&target.to_string(),Some("Basic dTpw"),200).await;
        let path = format!("/.well-known/masque/tcp/127.0.0.1/{}/",target.port());
        let extended = h2_request(&mut client,Some("connect-tcp"),&path,Some("Bearer token"),200).await;
        tokio::join!(tcp_roundtrip(plain),tcp_roundtrip(extended));
    }).await.unwrap();
}

async fn capsule_echo(stream: &mut (impl AsyncRead + AsyncWrite + Unpin), data: &[u8]) {
    stream.write_all(&[0x21, 2, 1, 2]).await.unwrap();
    let frame = capsules::encode(0, data).unwrap();
    stream.write_all(&frame[..1]).await.unwrap();
    stream.write_all(&frame[1..]).await.unwrap();
    let (kind, body) = capsules::read(stream).await.unwrap().unwrap();
    assert_eq!(kind, 0);
    assert_eq!(payload(&body).unwrap().unwrap(), data);
}

#[tokio::test]
async fn h2_open_udp_capsules() {
    timeout(HANG_LIMIT, async {
        let udp = udp_echo().await;
        let mut client = h2_client(json!({"udp_path_prefix":"/udp/"})).await;
        let path = format!("/udp/127.0.0.1/{}/", udp.port());
        let mut stream = h2_request(&mut client, Some("connect-udp"), &path, None, 200).await;
        capsule_echo(&mut stream, b"hello").await;
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn h2_connect_udp_discards_replies_from_other_sources() {
    timeout(HANG_LIMIT, async {
        let target = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let port = target.local_addr().unwrap().port();
        let mut client = h2_client(json!({})).await;
        let path = format!("/.well-known/masque/udp/127.0.0.1/{port}/");
        let mut stream = h2_request(&mut client, Some("connect-udp"), &path, None, 200).await;
        tokio::join!(capsule_echo(&mut stream, b"valid"), async {
            let (_, peer) = target.recv_from(&mut [0; 16]).await.unwrap();
            let wrong_port = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            wrong_port.send_to(b"wrong port", peer).await.unwrap();
            // Some platforms only configure a single loopback address.
            #[cfg(target_os = "linux")]
            {
                let wrong_ip = UdpSocket::bind(("127.0.0.2", port)).await.unwrap();
                wrong_ip.send_to(b"wrong IP", peer).await.unwrap();
            }
            target.send_to(b"valid", peer).await.unwrap();
        });
    })
    .await
    .unwrap();
}

async fn ip_negotiation(stream: &mut (impl AsyncRead + AsyncWrite + Unpin)) {
    let (kind, assigned) = capsules::read(stream).await.unwrap().unwrap();
    assert_eq!(kind, 1);
    assert_eq!(&assigned[..], &[0, 4, 10, 200, 0, 2, 32]);
    let (kind, routes) = capsules::read(stream).await.unwrap().unwrap();
    assert_eq!(kind, 3);
    assert_eq!(&routes[..], &[4, 0, 0, 0, 0, 255, 255, 255, 255, 0]);
    let requested = [7, 4, 10, 200, 0, 8, 32];
    stream
        .write_all(&capsules::encode(2, &requested).unwrap())
        .await
        .unwrap();
    stream.flush().await.unwrap();
    let (kind, assigned) = capsules::read(stream).await.unwrap().unwrap();
    assert_eq!(kind, 1);
    assert_eq!(&assigned[..], &requested);
}

async fn ip_roundtrip(
    stream: impl AsyncRead + AsyncWrite + Unpin,
    quic: Option<(quinn::Connection, u8)>,
) {
    use crate::{
        async_stream::{AsyncReadMessage, AsyncWriteMessage},
        ip_stack::{driver::PacketStack, packet::PacketBuffer},
    };
    let mut stack = PacketStack::new(
        vec!["10.200.0.8".parse().unwrap()],
        1280,
        false,
        Default::default(),
    )
    .unwrap();
    let (reader, mut writer) = tokio::io::split(stream);
    let mut frames = std::pin::pin!(incoming(reader));
    let mut output = stack.output.take().unwrap();
    let mut batch = Vec::new();
    let traffic = async {
        let mut udp = stack.handle.open_udp(udp_echo().await).await.unwrap();
        poll_fn(|cx| Pin::new(&mut udp).poll_write_message(cx, b"udp"))
            .await
            .unwrap();
        let mut data = [0; 64];
        let mut buf = ReadBuf::new(&mut data);
        poll_fn(|cx| Pin::new(&mut udp).poll_read_message(cx, &mut buf))
            .await
            .unwrap();
        assert_eq!(buf.filled(), b"udp");
        let mut tcp = stack
            .handle
            .connect(tcp_echo("127.0.0.1:0").await)
            .await
            .unwrap();
        tcp.write_all(b"through tunnel").await.unwrap();
        let mut data = [0; 14];
        tcp.read_exact(&mut data).await.unwrap();
        assert_eq!(&data, b"through tunnel");
    };
    let forward = async {
        loop {
            let data = tokio::select! {
                n = output.recv_batch(&mut batch,32) => {
                    assert!(n>0);
                    for packet in batch.drain(..) {
                        if let Some((conn,id)) = &quic {
                            let mut frame = vec![*id,0];
                            frame.extend_from_slice(&packet);
                            conn.send_datagram(frame.into()).unwrap();
                        } else {
                            writer.write_all(&capsules::encode(0,&packet).unwrap()).await.unwrap();
                        }
                    }
                    continue;
                },
                data = async { quic.as_ref().unwrap().0.read_datagram().await.unwrap() }, if quic.is_some() => {
                    assert_eq!(data[0],quic.as_ref().unwrap().1);
                    data.slice(1..)
                }
                frame = frames.next() => {
                    let (kind,data) = frame.unwrap().unwrap();
                    assert_eq!(kind,0);
                    assert!(quic.is_none());
                    data
                }
            };
            stack
                .input
                .send(PacketBuffer::copy_from_slice(
                    payload(&data).unwrap().unwrap(),
                ))
                .await
                .unwrap();
            stack.handle.wake.notify();
        }
    };
    tokio::select! { _ = traffic => (), _ = forward => panic!() }
}

#[tokio::test]
async fn h2_ip_assign_request_udp_and_tcp() {
    timeout(HANG_LIMIT, async {
        // More CIDRs than smoltcp interface slots must still allow packet forwarding.
        let pools: Vec<_> = (0..10).map(|i| format!("10.200.{i}.0/24")).collect();
        let mut client = h2_client(json!({"connect_ip":true,"ip_pool":pools})).await;
        let mut stream = h2_request(
            &mut client,
            Some("connect-ip"),
            "/.well-known/masque/ip/*/*/",
            None,
            200,
        )
        .await;
        ip_negotiation(&mut stream).await;
        ip_roundtrip(stream, None).await;
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn h2_connect_ip_mtu_feedback_only_for_leased_source() {
    timeout(HANG_LIMIT, async {
        let mut client =
            h2_client(json!({"connect_ip":true,"ip_pool":["10.200.0.0/24"],"mtu":1280})).await;
        let mut stream = h2_request(
            &mut client,
            Some("connect-ip"),
            "/.well-known/masque/ip/*/*/",
            None,
            200,
        )
        .await;
        ip_negotiation(&mut stream).await;
        // The old lease must not trigger an ICMP response.
        for src in ["10.200.0.2:1234", "10.200.0.8:1234"] {
            let packet = crate::ip_stack::udp::build_udp_packet(
                &[42; 1300],
                src.parse().unwrap(),
                "192.0.2.1:53".parse().unwrap(),
            )
            .unwrap();
            stream
                .write_all(&capsules::encode(capsules::DATAGRAM, &packet).unwrap())
                .await
                .unwrap();
        }
        stream.flush().await.unwrap();
        let (kind, data) = capsules::read(&mut stream).await.unwrap().unwrap();
        assert_eq!(kind, capsules::DATAGRAM);
        let reply = payload(&data).unwrap().unwrap();
        assert_eq!(&reply[16..20], &[10, 200, 0, 8]);
        assert_eq!(&reply[20..22], &[3, 4]); // IPv4 fragmentation needed
        assert_eq!(&reply[26..28], &1280u16.to_be_bytes());
    })
    .await
    .unwrap();
}

struct H3Client {
    conn: quinn::Connection,
    _endpoint: quinn::Endpoint,
    _control: quinn::SendStream,
    _peer: quinn::RecvStream,
    _tasks: Vec<tokio_util::task::AbortOnDropHandle<()>>,
}

impl H3Client {
    async fn new(datagrams: bool, config: Value) -> Self {
        let (mut server, client) = listener(config, true);
        let addr = std::net::UdpSocket::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap();
        server["address"] = json!(addr.to_string());
        server["quic_settings"]["num_endpoints"] = json!(1);
        let tasks = crate::quic_server::start_quic_servers(compile(server).unwrap(), routing().1)
            .await
            .unwrap();
        let mut endpoint = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
        let crypto = quinn::crypto::rustls::QuicClientConfig::try_from(client).unwrap();
        endpoint.set_default_client_config(quinn::ClientConfig::new(Arc::new(crypto)));
        let conn = endpoint.connect(addr, "localhost").unwrap().await.unwrap();
        let mut control = conn.open_uni().await.unwrap();
        let settings: &[u8] = if datagrams {
            &[0, 4, 4, 8, 1, 0x33, 1]
        } else {
            &[0, 4, 2, 8, 1]
        };
        control.write_all(settings).await.unwrap();
        let mut peer = conn.accept_uni().await.unwrap();
        let mut received = [0; 7];
        peer.read_exact(&mut received).await.unwrap();
        assert_eq!(received, [0, 4, 4, 8, 1, 0x33, 1]);
        Self {
            conn,
            _endpoint: endpoint,
            _control: control,
            _peer: peer,
            _tasks: tasks
                .into_iter()
                .map(tokio_util::task::AbortOnDropHandle::new)
                .collect(),
        }
    }

    async fn request(
        &self,
        protocol: Option<&str>,
        target: &str,
        auth: Option<&str>,
        expected: u16,
    ) -> (u8, super::h3::DataStream) {
        use ::h3::qpack::{HeaderField, decode_stateless, encode_stateless};
        let (mut send, mut recv) = self.conn.open_bi().await.unwrap();
        let id = send.id().index() as u8;
        let mut headers = vec![HeaderField::new(":method", "CONNECT")];
        if let Some(protocol) = protocol {
            headers.extend([
                HeaderField::new(":authority", "localhost"),
                HeaderField::new(":scheme", "https"),
                HeaderField::new(":protocol", protocol),
                HeaderField::new(":path", target),
                HeaderField::new("capsule-protocol", "?1"),
            ]);
        } else {
            headers.push(HeaderField::new(":authority", target));
        }
        if let Some(auth) = auth {
            headers.push(HeaderField::new("proxy-authorization", auth));
        }
        let mut block = Vec::new();
        encode_stateless(&mut block, &headers).unwrap();
        // Exercise GREASE padding before HEADERS on real classic CONNECT streams.
        let mut frame = if protocol.is_none() {
            vec![0x21, 2, 0, 0, 1]
        } else {
            vec![1]
        };
        capsules::put(&mut frame, block.len() as u64);
        frame.extend(block);
        send.write_all(&frame).await.unwrap();
        let (kind, data) = capsules::read(&mut recv).await.unwrap().unwrap();
        assert_eq!(kind, 1);
        let fields = decode_stateless(&mut &data[..], 16384).unwrap().fields;
        assert!(
            fields.contains(&HeaderField::new(":status", expected.to_string())),
            "{fields:?}"
        );
        if expected == 407 {
            let challenges: Vec<_> = fields
                .iter()
                .filter(|h| h.name.as_ref() == b"proxy-authenticate")
                .map(|h| std::str::from_utf8(&h.value).unwrap())
                .collect();
            assert_eq!(challenges, [r#"Bearer realm="masque""#]);
        }
        if expected == 200 && protocol.is_some() {
            assert!(fields.contains(&HeaderField::new("capsule-protocol", "?1")));
        }
        (id, super::h3::DataStream::new(send, recv))
    }
}

#[tokio::test]
async fn h3_tcp_and_extended_ipv6_auth() {
    timeout(HANG_LIMIT, async {
        let client = H3Client::new(true, json!({"users":[{"bearer_token":"token"}]})).await;
        let addr = tcp_echo("127.0.0.1:0").await;
        client
            .request(None, &addr.to_string(), Some("Bearer wrong"), 407)
            .await;
        let (_, plain) = client
            .request(None, &addr.to_string(), Some("Bearer token"), 200)
            .await;
        // A mapped literal exercises IPv6 parsing even on hosts with ::1 disabled.
        let path = format!(
            "/.well-known/masque/tcp/%5B%3A%3Affff%3A127.0.0.1%5D/{}/",
            addr.port()
        );
        let (_, extended) = client
            .request(Some("connect-tcp"), &path, Some("Bearer token"), 200)
            .await;
        tokio::join!(tcp_roundtrip(plain), tcp_roundtrip(extended));
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn h3_udp_datagrams_demux_and_oversize_fallback() {
    timeout(HANG_LIMIT, async {
        let client = H3Client::new(true, json!({})).await;
        let addr = udp_echo().await;
        let path = format!("/.well-known/masque/udp/127.0.0.1/{}/", addr.port());
        let (a, mut first) = client.request(Some("connect-udp"), &path, None, 200).await;
        let (b, mut second) = client.request(Some("connect-udp"), &path, None, 200).await;
        assert_eq!((a, b), (0, 1));
        client.conn.send_datagram(vec![a, 0, 42].into()).unwrap();
        client.conn.send_datagram(vec![b, 0, 7].into()).unwrap();
        let mut replies = Vec::new();
        for _ in 0..2 {
            replies.push(client.conn.read_datagram().await.unwrap().to_vec());
        }
        replies.sort();
        assert_eq!(replies, [vec![a, 0, 42], vec![b, 0, 7]]);
        // Interleave a datagram with a fragmented capsule on the same stream.
        second.write_all(&[0, 2]).await.unwrap();
        client.conn.send_datagram(vec![b, 0, 9].into()).unwrap();
        assert_eq!(&client.conn.read_datagram().await.unwrap()[..], &[b, 0, 9]);
        second.write_all(&[0, 12]).await.unwrap();
        assert_eq!(&client.conn.read_datagram().await.unwrap()[..], &[b, 0, 12]);
        capsule_echo(&mut first, &[5; 4096]).await;
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn h3_capsule_only_udp() {
    timeout(HANG_LIMIT, async {
        let client = H3Client::new(false, json!({})).await;
        let addr = udp_echo().await;
        let path = format!("/.well-known/masque/udp/127.0.0.1/{}/", addr.port());
        let (_, mut stream) = client.request(Some("connect-udp"), &path, None, 200).await;
        capsule_echo(&mut stream, b"no SETTINGS_H3_DATAGRAM").await;
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn h3_connect_ip_udp_and_tcp() {
    timeout(HANG_LIMIT, async {
        let client =
            H3Client::new(true, json!({"connect_ip":true,"ip_pool":"10.200.0.0/24"})).await;
        let (id, mut stream) = client
            .request(Some("connect-ip"), "/.well-known/masque/ip/*/*/", None, 200)
            .await;
        ip_negotiation(&mut stream).await;
        ip_roundtrip(stream, Some((client.conn.clone(), id))).await;
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn h3_cf_ip_capsule_fallback() {
    timeout(HANG_LIMIT, async {
        let client =
            H3Client::new(false, json!({"connect_ip":true,"ip_pool":"10.200.0.0/24"})).await;
        let (_, mut stream) = client.request(Some("cf-connect-ip"), "/", None, 200).await;
        ip_negotiation(&mut stream).await;
        ip_roundtrip(stream, None).await;
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn h3_rejects_disabled_modes_and_malformed_targets() {
    timeout(HANG_LIMIT, async {
        let client = H3Client::new(true, json!({"connect_tcp":false})).await;
        client.request(None, "localhost:80", None, 403).await;
        client.request(Some("connect-ip"), "/", None, 403).await;
        client
            .request(
                Some("connect-tcp"),
                "/.well-known/masque/tcp/localhost/80/",
                None,
                403,
            )
            .await;
        for target in [
            "localhost/0/",
            "host%2Fname/53/",
            "[::1]/99999/",
            "127.0.0.1/53/extra/",
        ] {
            client
                .request(
                    Some("connect-udp"),
                    &format!("/.well-known/masque/udp/{target}"),
                    None,
                    400,
                )
                .await;
        }
    })
    .await
    .unwrap();
}

#[test]
fn ipv6_uri_template_literals() {
    assert_eq!(
        path_target("/tcp/%5B%3A%3Affff%3A127.0.0.1%5D/443/", "/tcp/"),
        Some(NetLocation::from_ip_addr("127.0.0.1".parse().unwrap(), 443))
    );

    for literal in ["%5B::1%5D", "::1", "%3A%3A1"] {
        let path = format!("/tcp/{literal}/443/");
        assert_eq!(
            path_target(&path, "/tcp/"),
            Some(NetLocation::from_ip_addr("::1".parse().unwrap(), 443))
        );
    }
}
