mod dns;

use std::{future::poll_fn, pin::Pin, sync::Arc, time::Duration};

use crate::async_stream::{AsyncReadMessage, AsyncWriteMessage};
use tokio::io::ReadBuf;

use super::{h3, stack};

#[tokio::test]
async fn connect_ip_udp_echo_and_tcp_handshake() {
    connect_ip("cloudflareaccess.com", "/").await;
    connect_ip("connect.test:8443", "/tunnel?x=1").await;
}

async fn connect_ip(authority: &str, path: &str) {
    let config = config(serde_json::json!({
        "protocol_mode":"cf-connect-ip","addresses":["192.0.2.1"],"uri":format!("https://{authority}{path}")
    }));
    tokio::time::timeout(Duration::from_secs(5), async {
        let (_client, _server, client_conn, peer) = pair().await;
        let mut control = peer.open_uni().await.unwrap();
        // HTTP/3 control stream, SETTINGS enabling extended CONNECT and datagrams.
        control.write_all(&[0, 4, 4, 8, 1, 0x33, 1]).await.unwrap();
        let (result, _streams) = tokio::join!(h3::handshake(&client_conn, &config), async {
            let (mut send, mut recv) = peer.accept_bi().await.unwrap();
            assert_eq!(send.id().index(), 0);
            let mut first = [0; 1];
            recv.read_exact(&mut first).await.unwrap();
            assert_eq!(first, [1]); // HEADERS
            use quinn_proto::coding::Codec;
            let mut size = [0; 8];
            recv.read_exact(&mut size[..1]).await.unwrap();
            let width = 1 << (size[0] >> 6);
            recv.read_exact(&mut size[1..width]).await.unwrap();
            let len = quinn::VarInt::decode(&mut &size[..width])
                .unwrap()
                .into_inner();
            assert!(len < 4096);
            let mut block = vec![0; len as usize];
            recv.read_exact(&mut block).await.unwrap();
            let headers = ::h3::qpack::decode_stateless(&mut block.as_slice(), 8192).unwrap();
            for (name, value) in [
                (":method", "CONNECT"),
                (":protocol", "cf-connect-ip"),
                (":authority", authority),
                (":scheme", "https"),
                (":path", path),
            ] {
                assert!(
                    headers
                        .fields
                        .contains(&::h3::qpack::HeaderField::new(name, value)),
                    "{name}"
                );
            }
            // A static QPACK block with :status 200. Keep CONNECT open for the echo.
            send.write_all(&[1, 3, 0, 0, 0xd9]).await.unwrap();
            (send, recv)
        });
        let (tunnel, addresses) = result.unwrap();
        let stack = stack::start(tunnel, &addresses, 1280).unwrap();
        let mut udp = stack
            .connect_udp("192.0.2.2:53".parse().unwrap())
            .await
            .unwrap();
        poll_fn(|cx| Pin::new(&mut udp).poll_write_message(cx, b"ping"))
            .await
            .unwrap();
        let mut data = peer.read_datagram().await.unwrap().to_vec();
        assert_eq!(&data[..2], &[0, 0]);
        let ip = &mut data[2..];
        assert_eq!(ip[0], 0x45);
        assert_eq!(ip[9], 17);
        assert_eq!(&ip[12..20], &[192, 0, 2, 1, 192, 0, 2, 2]);
        assert_eq!(&ip[22..24], &53u16.to_be_bytes());
        assert_eq!(&ip[28..], b"ping");
        // Swapping endpoints preserves both IPv4 and UDP checksums.
        ip[12..20].rotate_left(4);
        ip[20..24].rotate_left(2);
        peer.send_datagram(data.into()).unwrap();
        let mut bytes = [0; 32];
        let mut buf = ReadBuf::new(&mut bytes);
        poll_fn(|cx| Pin::new(&mut udp).poll_read_message(cx, &mut buf))
            .await
            .unwrap();
        assert_eq!(buf.filled(), b"ping");

        // A TCP flow on the same tunnel must use a separate inner socket.
        let (stream, ()) =
            tokio::join!(stack.connect_tcp("192.0.2.2:443".parse().unwrap()), async {
                let frame = peer.read_datagram().await.unwrap();
                assert_eq!(&frame[..2], &[0, 0]);
                let ip = etherparse::Ipv4HeaderSlice::from_slice(&frame[2..]).unwrap();
                let syn =
                    etherparse::TcpHeaderSlice::from_slice(&frame[2 + ip.slice().len()..]).unwrap();
                assert!(syn.syn() && !syn.ack());
                assert_eq!(syn.destination_port(), 443);
                let mut reply = vec![0, 0];
                etherparse::PacketBuilder::ipv4(ip.destination(), ip.source(), 64)
                    .tcp(443, syn.source_port(), 1234, 4096)
                    .syn()
                    .ack(syn.sequence_number().wrapping_add(1))
                    .write(&mut reply, &[])
                    .unwrap();
                peer.send_datagram(reply.into()).unwrap();
            });
        let _stream = stream.unwrap();
        peer.close(0u32.into(), b"test complete");
        while !stack.is_closed() {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("local CONNECT-IP exchange timed out");
}

#[tokio::test]
async fn insufficient_datagram_capacity() {
    let (_client, _server, conn, _peer) = pair().await;
    let mtu = conn.max_datagram_size().unwrap() - 1;
    let error = stack::start(
        stack::Tunnel::H3(conn),
        &["192.0.2.1".parse().unwrap()],
        mtu,
    )
    .err()
    .unwrap();
    assert!(
        error
            .to_string()
            .contains(&format!("requires {}-byte", mtu + 2))
    );
}

async fn pair() -> (
    quinn::Endpoint,
    quinn::Endpoint,
    quinn::Connection,
    quinn::Connection,
) {
    pair_with_mtu(1400).await
}

async fn pair_with_mtu(
    mtu: u16,
) -> (
    quinn::Endpoint,
    quinn::Endpoint,
    quinn::Connection,
    quinn::Connection,
) {
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let mut roots = rustls::RootCertStore::empty();
    roots.add(cert.cert.der().clone()).unwrap();
    let mut server_config = quinn::ServerConfig::with_single_cert(
        vec![cert.cert.der().clone()],
        rustls::pki_types::PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der()).into(),
    )
    .unwrap();
    let mut client_config = quinn::ClientConfig::with_root_certificates(Arc::new(roots)).unwrap();
    let mut transport = quinn::TransportConfig::default();
    transport.initial_mtu(mtu).mtu_discovery_config(None);
    let transport = Arc::new(transport);
    server_config.transport_config(transport.clone());
    client_config.transport_config(transport);
    let bind = "127.0.0.1:0".parse().unwrap();
    let server = quinn::Endpoint::server(server_config, bind).unwrap();
    let mut client = quinn::Endpoint::client(bind).unwrap();
    client.set_default_client_config(client_config);
    let dial = client
        .connect(server.local_addr().unwrap(), "localhost")
        .unwrap();
    let (client_conn, peer) = tokio::join!(dial, async { server.accept().await.unwrap().await });
    let (client_conn, peer) = (client_conn.unwrap(), peer.unwrap());

    (client, server, client_conn, peer)
}

use crate::{
    address::{NetLocation, ResolvedLocation},
    resolver::{ResolveFuture, Resolver},
};
use std::net::SocketAddr;

#[derive(Debug)]
struct NoDns;
impl Resolver for NoDns {
    fn resolve_location(&self, _: &NetLocation) -> ResolveFuture {
        panic!("unexpected external lookup")
    }
}

#[tokio::test(start_paused = true)]
async fn endpoint_failover_refresh_and_errors() {
    #[derive(Debug)]
    struct Changing(std::sync::Mutex<std::vec::IntoIter<Vec<SocketAddr>>>);
    impl Resolver for Changing {
        fn resolve_location(&self, _: &NetLocation) -> ResolveFuture {
            let answers = self.0.lock().unwrap().next().unwrap();
            Box::pin(async move { Ok(answers) })
        }
    }
    let dead = "192.0.2.1:443".parse().unwrap();
    let live = "192.0.2.2:443".parse().unwrap();
    let moved = "192.0.2.3:443".parse().unwrap();
    let resolver: Arc<dyn Resolver> = Arc::new(Changing(std::sync::Mutex::new(
        vec![vec![dead, live], vec![moved], vec![]].into_iter(),
    )));
    let name = NetLocation::from_str("peer.test:443", None).unwrap();
    let dial = |addr| async move {
        if addr == dead {
            std::future::pending::<()>().await;
        }
        Ok(addr)
    };
    let start = tokio::time::Instant::now();
    assert_eq!(
        super::open_endpoint(&resolver, &name, Duration::from_secs(15), dial)
            .await
            .unwrap(),
        live
    );
    assert!(start.elapsed() < Duration::from_secs(15));
    assert_eq!(
        super::open_endpoint(&resolver, &name, Duration::from_secs(15), dial)
            .await
            .unwrap(),
        moved
    );
    assert!(
        super::open_endpoint(&resolver, &name, Duration::from_secs(15), dial)
            .await
            .unwrap_err()
            .to_string()
            .contains("peer.test")
    );
    let ip = NetLocation::from_str("192.0.2.2:443", None).unwrap();
    assert_eq!(
        super::open_endpoint(&resolver, &ip, Duration::from_secs(15), dial)
            .await
            .unwrap(),
        live
    );
}

#[tokio::test]
async fn tunnel_dns_timeout_tcp_retry_cache_and_no_leak() {
    use crate::ip_stack::{driver::PacketStack, packet::PacketBuffer};
    use hickory_resolver::proto::{
        op::MessageType,
        rr::{RData, Record, RecordType, rdata::A},
    };
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let (_client, _server, conn, peer) = pair().await;
    let assigned = vec!["192.0.2.1".parse().unwrap()];
    let stack = stack::start(stack::Tunnel::H3(conn), &assigned, 1280).unwrap();
    let resolver: Arc<dyn Resolver> = Arc::new(NoDns);
    let mut connector = super::Connector {
        bind_interface: None,
        limits: Default::default(),
        outer: resolver.clone(),
        endpoint: NetLocation::from_str("127.0.0.1:443", None).unwrap(),
        session: tokio::sync::Mutex::new(super::Session {
            stack: Some(Arc::new(stack)),
            l4: None,
            retry_after: None,
            created: None,
        }),
        carrier: None,
        cache: Default::default(),
        config: super::MasqueClientConfig {
            handshake_timeout_secs: 15,
            protocol_mode: Default::default(),
            verify: true,
            key_exchange_groups: Default::default(),
            ca_certs: Default::default(),
            server_fingerprints: Default::default(),
            cert: None,
            key: None,
            disable_capsule_context_id: None,
            username: None,
            password: None,
            bearer_token: None,
            headers: None,
            keepalive_secs: None,
            idle_timeout_secs: None,
            connection_rotation_secs: None,
            uri: None,
            network: Default::default(),
            addresses: Some(assigned),
            mtu: Some(1280),
            resource_limits: None,
            congestion_controller: None,
            cwnd: None,
            peer_client_chain: None,
            private_key: None,
            peer_public_key: None,
            sni: None,
            dns: Some(vec![
                "::1".parse().unwrap(),
                "192.0.2.3".parse().unwrap(),
                "192.0.2.2".parse().unwrap(),
            ]),
        },
    };
    let target = ResolvedLocation::with_resolved(
        NetLocation::from_str("inside.test:443", None).unwrap(),
        "192.0.2.99:443".parse().unwrap(),
    );
    let serve = async {
        let dropped = peer.read_datagram().await.unwrap();
        assert_eq!(&dropped[18..22], &[192, 0, 2, 3]);
        let frame = peer.read_datagram().await.unwrap();
        let ip = h3::decode(&frame).unwrap();
        assert_eq!(&ip[16..20], &[192, 0, 2, 2]);
        assert_eq!(&ip[22..24], &53u16.to_be_bytes());
        let mut msg = crate::dns::decode_message(&ip[28..]).unwrap();
        assert_eq!(msg.queries[0].query_type, RecordType::A);
        assert_eq!(msg.queries[0].name.to_string(), "inside.test.");
        msg.metadata.message_type = MessageType::Response;
        msg.metadata.truncation = true;
        let mut reply = Vec::new();
        etherparse::PacketBuilder::ipv4([192, 0, 2, 2], [192, 0, 2, 1], 64)
            .udp(53, u16::from_be_bytes([ip[20], ip[21]]))
            .write(&mut reply, &msg.to_vec().unwrap())
            .unwrap();
        peer.send_datagram(h3::encode(&reply)).unwrap();

        let mut remote = PacketStack::new(
            vec!["192.0.2.2".parse().unwrap()],
            1280,
            true,
            Default::default(),
        )
        .unwrap();
        let mut accepted = remote.tcp.take().unwrap();
        let mut output = remote.output.take().unwrap();
        let forward = async {
            let mut batch = Vec::new();
            loop {
                tokio::select! {
                    frame = peer.read_datagram() => {
                        remote.input.send(PacketBuffer::copy_from_slice(h3::decode(&frame.unwrap()).unwrap())).await.unwrap();
                        remote.handle.wake.notify();
                    }
                    _ = output.recv_batch(&mut batch,32) => {
                        for packet in batch.drain(..) {peer.send_datagram(h3::encode(&packet)).unwrap();}
                    }
                }
            }
        };
        let respond = async {
            let flow = accepted.recv().await.unwrap();
            assert_eq!(flow.target.port(), 53);
            let mut tcp = flow.connection;
            let mut bytes = vec![0; tcp.read_u16().await.unwrap() as usize];
            tcp.read_exact(&mut bytes).await.unwrap();
            assert_eq!(bytes, &ip[28..]);
            msg.metadata.truncation = false;
            msg.add_answer(Record::from_rdata(
                msg.queries[0].name.clone(),
                60,
                RData::A(A("192.0.2.4".parse().unwrap())),
            ));
            let bytes = msg.to_vec().unwrap();
            tcp.write_u16(bytes.len() as u16).await.unwrap();
            tcp.write_all(&bytes).await.unwrap();
            tcp.flush().await.unwrap();
            std::future::pending::<()>().await;
        };
        tokio::join!(forward, respond);
    };
    let lookup = async {
        for _ in 0..2 {
            assert_eq!(
                connector
                    .destinations(&connector.stack().await.unwrap(), &resolver, &target)
                    .await
                    .unwrap(),
                vec!["192.0.2.4:443".parse::<SocketAddr>().unwrap()]
            );
        }
    };
    tokio::select! {
        _ = serve => panic!("server stopped"),
        _ = lookup => {}
        _ = tokio::time::sleep(Duration::from_secs(6)) => panic!("lookup timed out"),
    }
    connector.config.dns = Some(vec!["192.0.2.3".parse().unwrap()]);
    let missing = NetLocation::from_str("missing.test:80", None)
        .unwrap()
        .into();
    assert_eq!(
        connector
            .destinations(&connector.stack().await.unwrap(), &resolver, &missing)
            .await
            .unwrap_err()
            .kind(),
        std::io::ErrorKind::TimedOut
    );
}

#[tokio::test]
async fn ipv6_only_dns_uses_aaaa_and_expires_zero_ttl() {
    use hickory_resolver::proto::{
        op::MessageType,
        rr::{RData, Record, RecordType, rdata::AAAA},
    };
    let (_client, _server, conn, peer) = pair().await;
    let assigned = ["2001:db8::1".parse().unwrap()];
    let stack = Arc::new(stack::start(stack::Tunnel::H3(conn), &assigned, 1280).unwrap());
    let cache = super::dns::Cache::default();
    let servers = ["192.0.2.2".parse().unwrap(), "2001:db8::2".parse().unwrap()];
    for suffix in [3, 4] {
        let address = format!("2001:db8::{suffix}").parse().unwrap();
        let reply = async {
            let frame = peer.read_datagram().await.unwrap();
            let ip = h3::decode(&frame).unwrap();
            assert_eq!(ip[0] >> 4, 6);
            let mut msg = crate::dns::decode_message(&ip[48..]).unwrap();
            assert_eq!(msg.queries[0].query_type, RecordType::AAAA);
            msg.metadata.message_type = MessageType::Response;
            msg.add_answer(Record::from_rdata(
                msg.queries[0].name.clone(),
                0,
                RData::AAAA(AAAA(address)),
            ));
            let mut data = Vec::new();
            etherparse::PacketBuilder::ipv6(
                ip[24..40].try_into().unwrap(),
                ip[8..24].try_into().unwrap(),
                64,
            )
            .udp(53, u16::from_be_bytes([ip[40], ip[41]]))
            .write(&mut data, &msg.to_vec().unwrap())
            .unwrap();
            peer.send_datagram(h3::encode(&data)).unwrap();
        };
        let (ips, ()) = tokio::time::timeout(Duration::from_secs(3), async {
            tokio::join!(
                cache.lookup(&stack, &servers, &assigned, "inside.test"),
                reply
            )
        })
        .await
        .unwrap();
        assert_eq!(ips.unwrap(), vec![std::net::IpAddr::V6(address)]);
    }
}

#[cfg(target_os = "linux")]
pub(super) fn install_policy(bootstrap: Arc<dyn Resolver>) -> crate::socket_policy::SocketPolicy {
    crate::socket_policy::SocketPolicy::install(
        "shoes0".into(),
        0x55,
        0xff,
        vec!["10.233.0.1/30".parse().unwrap()],
        bootstrap,
        vec!["192.0.2.53:53".parse().unwrap()],
    )
    .unwrap()
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn managed_endpoint_refreshes_bootstrap_and_skips_tun_addresses() {
    const CHILD: &str = "SHOES_MASQUE_BOOTSTRAP";
    if std::env::var_os(CHILD).is_none() {
        return shoes_test_support::isolated::run_isolated(
            "masque::tests::managed_endpoint_refreshes_bootstrap_and_skips_tun_addresses",
            CHILD,
            "1",
        );
    }

    #[derive(Debug)]
    struct Bootstrap(SocketAddr);
    impl Resolver for Bootstrap {
        fn resolve_location(&self, _: &NetLocation) -> ResolveFuture {
            let endpoint = self.0;
            Box::pin(async move { Ok(vec!["10.233.0.2:443".parse().unwrap(), endpoint]) })
        }
    }

    #[derive(Debug)]
    struct Local(SocketAddr);
    impl Resolver for Local {
        fn is_private_name(&self, host: &str) -> std::io::Result<bool> {
            Ok(host == "private.test")
        }

        fn resolve_location(&self, location: &NetLocation) -> ResolveFuture {
            assert_eq!(location.address().hostname(), Some("private.test"));
            let endpoint = self.0;
            Box::pin(async move { Ok(vec![endpoint]) })
        }
    }

    let local = "192.0.2.3:443".parse().unwrap();
    let outer: Arc<dyn Resolver> = Arc::new(Local(local));
    let private = NetLocation::from_str("private.test:443", None).unwrap();
    let name = NetLocation::from_str("peer.test:443", None).unwrap();
    let blocked = NetLocation::from_str("10.233.0.2:443", None).unwrap();
    for address in ["192.0.2.1:443", "192.0.2.2:443"] {
        let address = address.parse().unwrap();
        let _policy = install_policy(Arc::new(Bootstrap(address)));
        let dial = |addr| async move {
            assert_eq!(addr, address);
            Ok(())
        };
        super::open_endpoint(&outer, &name, Duration::from_secs(15), dial)
            .await
            .unwrap();
        let addr = super::open_endpoint(
            &outer,
            &private,
            Duration::from_secs(15),
            |addr| async move { Ok(addr) },
        )
        .await
        .unwrap();
        assert_eq!(addr, local);
        let err = super::open_endpoint(&outer, &blocked, Duration::from_secs(15), dial)
            .await
            .unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
    }
}

#[tokio::test]
async fn carrier_receives_unresolved_endpoint() {
    use crate::config::{MasqueNetwork, ResolvedClientChain};
    use tokio::{io::AsyncReadExt, net::TcpListener, time::timeout};

    for network in [
        MasqueNetwork::H2,
        MasqueNetwork::H3,
        MasqueNetwork::H3L4Proxy,
    ] {
        let proxy = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let route: ResolvedClientChain = crate::config::test_support::from_json(serde_json::json!([{
            "address": proxy.local_addr().unwrap().to_string(),
            "protocol": {"type":"vless","user_id":"00112233-4455-4677-8899-aabbccddeeff","udp_enabled":true}
        }])).unwrap();
        let (mut client, _peer) = super::http2_tests::setup(true).await;
        client.config.network = network;
        client.endpoint = NetLocation::from_str("remote.invalid:8443", None).unwrap();
        client.outer = Arc::new(NoDns);
        client.carrier = Some(crate::tcp_factory::chain_builder::build_client_proxy_chain(
            route.hops,
            client.outer.clone(),
        ));
        let dial = async {
            if network == MasqueNetwork::H3L4Proxy {
                client.l4_client().await.map(drop)
            } else {
                client.stack().await.map(drop)
            }
        };
        tokio::select! {
            result = dial => panic!("unexpected dial result: {result:?}"),
            request = timeout(Duration::from_secs(3), async {
                let mut socket = proxy.accept().await.unwrap().0;
                let mut header = [0; 23];
                socket.read_exact(&mut header).await.unwrap();
                assert_eq!(header[18], if network == MasqueNetwork::H2 { 1 } else { 2 });
                assert_eq!(header[19..21], 8443u16.to_be_bytes());
                assert_eq!(header[21], 2);
                let mut host = vec![0; usize::from(header[22])];
                socket.read_exact(&mut host).await.unwrap();
                assert_eq!(host, b"remote.invalid");
            }) => request.unwrap(),
        }
    }
}

fn config(mut input: serde_json::Value) -> super::MasqueClientConfig {
    input["type"] = serde_json::json!("masque");
    let crate::config::ResolvedClientProxyConfig::Masque(config) =
        crate::config::test_support::from_json(input).unwrap()
    else {
        panic!()
    };
    *config
}

#[tokio::test]
async fn standard_h3_assigns_addresses_and_falls_back_to_data_frames() {
    use super::capsules::{self, Address, Capsule, Route};

    for (advertise, path_mtu, dynamic) in [
        (false, 1400, true),
        (true, 1200, true),
        (true, 1400, true),
        (true, 1400, false),
    ] {
        tokio::time::timeout(Duration::from_secs(6), async {
            let (_client, _server, conn, peer) = pair_with_mtu(path_mtu).await;
            let shrink = advertise && dynamic && path_mtu == 1400;
            let mtu = if shrink {
                conn.max_datagram_size().unwrap()
            } else {
                1280
            };
            let mut settings = config(serde_json::json!({
                "sni":"edge.test", "mtu":mtu, "bearer_token":"token", "headers":{"x-connect":"test"}
            }));
            let source = "192.0.2.1".parse().unwrap();
            if !dynamic {
                settings.addresses = Some(vec![source]);
            }
            let mut control = peer.open_uni().await.unwrap();
            let settings_frame: &[u8] = if advertise {
                &[0, 4, 4, 8, 1, 0x33, 1]
            } else {
                &[0, 4, 2, 8, 1]
            };
            control.write_all(settings_frame).await.unwrap();
            let (result, (mut send, mut recv)) =
                tokio::join!(h3::handshake(&conn, &settings), async {
                    let (mut send, mut recv) = peer.accept_bi().await.unwrap();
                    let (kind, data) = h3::frame(&mut recv).await.unwrap();
                    assert_eq!(kind, 1);
                    let headers =
                        ::h3::qpack::decode_stateless(&mut data.as_slice(), 8192).unwrap();
                    for (name, value) in [
                        (":protocol", "connect-ip"),
                        (":path", "/.well-known/masque/ip/*/*/"),
                        ("capsule-protocol", "?1"),
                        ("proxy-authorization", "Bearer token"),
                        ("x-connect", "test"),
                    ] {
                        assert!(
                            headers
                                .fields
                                .contains(&::h3::qpack::HeaderField::new(name, value)),
                            "{name}"
                        );
                    }
                    send.write_all(&[1, 3, 0, 0, 0xd9]).await.unwrap();
                    if dynamic {
                        let mut wire = Capsule::RouteAdvertisement(vec![Route {
                            start: "0.0.0.0".parse().unwrap(),
                            end: "255.255.255.255".parse().unwrap(),
                            protocol: 0,
                        }])
                        .encode(true)
                        .unwrap();
                        wire.extend(
                            Capsule::AddressAssign(vec![Address {
                                request_id: 0,
                                ip: source,
                                prefix_len: 32,
                            }])
                            .encode(true)
                            .unwrap(),
                        );
                        // Split the assignment across frames and leave part of a following capsule buffered.
                        let split = wire.len() - 2;
                        wire.push(7);
                        h3::write_data(&mut send, &wire[..split]).await.unwrap();
                        h3::write_data(&mut send, &wire[split..]).await.unwrap();
                    } else {
                        let (kind, data) = h3::frame(&mut recv).await.unwrap();
                        assert_eq!(kind, 0);
                        assert_eq!(
                            Capsule::read(&mut data.as_slice(), true).await.unwrap(),
                            Capsule::AddressRequest(vec![Address {
                                request_id: 1,
                                ip: source,
                                prefix_len: 32
                            }])
                        );
                    }
                    (send, recv)
                });
            let (tunnel, assigned) = result.unwrap();
            assert_eq!(assigned, [source]);
            let stack = stack::start(tunnel, &assigned, mtu).unwrap();
            let mut udp = stack
                .connect_udp("192.0.2.2:53".parse().unwrap())
                .await
                .unwrap();
            if shrink {
                // The first packet was queued at the configured MTU. It needs a
                // capsule, but subsequent packets should use the reduced path.
                let payload = vec![1; mtu - 28];
                poll_fn(|cx| Pin::new(&mut udp).poll_write_message(cx, &payload))
                    .await
                    .unwrap();
                let (kind, data) = h3::frame(&mut recv).await.unwrap();
                assert_eq!(kind, 0);
                let Capsule::Datagram(packet) =
                    Capsule::read(&mut data.as_slice(), true).await.unwrap()
                else {
                    panic!()
                };
                assert_eq!(&packet[28..], payload);
            }
            poll_fn(|cx| Pin::new(&mut udp).poll_write_message(cx, b"ping"))
                .await
                .unwrap();
            let mut packet = if advertise && path_mtu == 1400 {
                h3::decode(&peer.read_datagram().await.unwrap())
                    .unwrap()
                    .to_vec()
            } else {
                let (kind, data) = h3::frame(&mut recv).await.unwrap();
                assert_eq!(kind, 0);
                let Capsule::Datagram(packet) =
                    Capsule::read(&mut data.as_slice(), true).await.unwrap()
                else {
                    panic!()
                };
                packet
            };
            assert_eq!(&packet[28..], b"ping");
            packet[12..20].rotate_left(4);
            packet[20..24].rotate_left(2);
            let mut reply = if dynamic { vec![0] } else { Vec::new() };
            reply.extend(capsules::datagram(&packet, true).unwrap());
            h3::write_data(&mut send, &reply).await.unwrap();
            let mut bytes = [0; 32];
            let mut buf = ReadBuf::new(&mut bytes);
            poll_fn(|cx| Pin::new(&mut udp).poll_read_message(cx, &mut buf))
                .await
                .unwrap();
            assert_eq!(buf.filled(), b"ping");
        })
        .await
        .unwrap();
    }
}
