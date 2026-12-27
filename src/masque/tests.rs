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

#[tokio::test]
async fn connect_ip_client_reports_ipv6_packet_too_big() {
    let (_client, _server, conn, peer) = pair().await;
    let local: SocketAddr = "[2001:db8::1]:1234".parse().unwrap();
    let _stack = stack::start(stack::Tunnel::H3(conn), &[local.ip()], 1280).unwrap();
    let packet = crate::ip_stack::udp::build_udp_packet(
        &[42; 1250],
        "[2001:db8::2]:53".parse().unwrap(),
        local,
    )
    .unwrap();
    peer.send_datagram(h3::encode(&packet)).unwrap();
    let frame = tokio::time::timeout(Duration::from_secs(5), peer.read_datagram())
        .await
        .unwrap()
        .unwrap();
    let reply = h3::decode(&frame).unwrap();
    assert_eq!(&reply[40..42], &[2, 0]); // ICMPv6 Packet Too Big
    assert_eq!(&reply[44..48], &1280u32.to_be_bytes());
    assert_eq!(&reply[48..], &packet[..1232]);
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
            proxy: None,
            retry_after: None,
            created: None,
        }),
        carrier: None,
        cache: Default::default(),
        config: super::ResolvedMasqueConfig {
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
            let stack = connector.stack().await.unwrap();
            let mut addresses = connector
                .destinations(&stack, &resolver, &target)
                .await
                .unwrap();
            assert_eq!(
                addresses.next(&stack).await,
                Some("192.0.2.4:443".parse::<SocketAddr>().unwrap())
            );
            assert_eq!(addresses.next(&stack).await, None);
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
        client.carrier = Some(Arc::new(std::sync::OnceLock::from(
            crate::tcp_factory::chain_builder::build_client_proxy_chain(
                route.hops,
                client.outer.clone(),
            ),
        )));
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

fn config(mut input: serde_json::Value) -> super::ResolvedMasqueConfig {
    input["type"] = serde_json::json!("masque");
    let crate::config::ResolvedClientProxyConfig::Masque(config) =
        crate::config::test_support::from_json(input).unwrap()
    else {
        panic!()
    };
    config.settings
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
                        let requested = vec![Address::host(1, source)];
                        assert_eq!(
                            Capsule::read(&mut data.as_slice(), true).await.unwrap(),
                            Capsule::AddressRequest(requested.clone())
                        );
                        let reply = Capsule::AddressAssign(requested).encode(true).unwrap();
                        h3::write_data(&mut send, &reply).await.unwrap();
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
            // Refreshing the lease or widening its prefix still permits the active source.
            for assignment in [
                Address::host(0, source),
                Address {
                    request_id: 0,
                    ip: "192.0.2.0".parse().unwrap(),
                    prefix_len: 24,
                },
            ] {
                reply.extend(
                    Capsule::AddressAssign(vec![assignment])
                        .encode(true)
                        .unwrap(),
                );
            }
            reply.extend(capsules::datagram(&packet, true).unwrap());
            h3::write_data(&mut send, &reply).await.unwrap();
            let mut bytes = [0; 32];
            let mut buf = ReadBuf::new(&mut bytes);
            poll_fn(|cx| Pin::new(&mut udp).poll_read_message(cx, &mut buf))
                .await
                .unwrap();
            assert_eq!(buf.filled(), b"ping");

            let replacement = if dynamic {
                vec![]
            } else {
                vec![Address::host(0, "192.0.2.3".parse().unwrap())]
            };
            let revoke = Capsule::AddressAssign(replacement).encode(true).unwrap();
            h3::write_data(&mut send, &revoke).await.unwrap();
            while !stack.is_closed() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
    }
}

mod proxy {
    use super::*;
    use crate::{
        async_stream::AsyncFlushMessage,
        config::MasqueNetwork::*,
        masque::{Connector, tcp_proxy_tests, transport},
        tcp::socket_connector::SocketConnector,
    };
    use serde_json::json;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    fn client(endpoint: SocketAddr, settings: serde_json::Value) -> Connector {
        Connector {
            endpoint: NetLocation::from_ip_addr(endpoint.ip(), endpoint.port()),
            bind_interface: None,
            carrier: None,
            limits: Default::default(),
            outer: Arc::new(NoDns),
            session: Default::default(),
            cache: Default::default(),
            config: config(settings),
        }
    }

    #[test]
    fn udp_support_by_network() {
        let mut client = client("127.0.0.1:443".parse().unwrap(), json!({}));
        for (network, expected) in [
            (H3, true),
            (H2, true),
            (H3L4Proxy, false),
            (ConnectUdp, true),
            (H2ConnectUdp, true),
            (ConnectTcp, false),
            (H2ConnectTcp, false),
            (H3Proxy, true),
            (H2Proxy, true),
        ] {
            client.config.network = network;
            assert_eq!(client.supports_udp(), expected, "{network:?}");
        }
    }

    #[test]
    fn dual_proxy_derives_sibling_templates_from_either_protocol_or_origin() {
        use crate::masque::{proxy_modes, tcp_proxy::TcpProxyMode};
        let tcp = "https://proxy.test:8443/.well-known/masque/tcp/{target_host}/{target_port}/";
        let udp = "https://proxy.test:8443/.well-known/masque/udp/{target_host}/{target_port}/";
        for uri in [tcp, udp, "https://proxy.test:8443"] {
            let settings = config(json!({"network":"h3-proxy","uri":uri}));
            let (mode, template) = proxy_modes(&settings).unwrap();
            let TcpProxyMode::ConnectTcp { uri_template } = mode else {
                panic!()
            };
            assert_eq!(uri_template, tcp);
            assert_eq!(template, udp);
        }
    }

    async fn exchange(client: &Connector) {
        let target: ResolvedLocation = NetLocation::from_str("example.test:443", None)
            .unwrap()
            .into();
        let tcp = async {
            let result = client.connect(&client.outer, &target).await;
            if matches!(client.config.network, ConnectUdp | H2ConnectUdp) {
                assert_eq!(
                    result.err().unwrap().kind(),
                    std::io::ErrorKind::Unsupported
                );
                return;
            }
            let mut stream = result.unwrap();
            stream.write_all(b"tcp").await.unwrap();
            stream.flush().await.unwrap();
            let mut data = [0; 3];
            stream.read_exact(&mut data).await.unwrap();
            assert_eq!(&data, b"tcp");
        };
        let udp = async {
            let result = client
                .connect_udp_bidirectional(&client.outer, target.clone())
                .await;
            if !client.supports_udp() {
                assert_eq!(
                    result.err().unwrap().kind(),
                    std::io::ErrorKind::Unsupported
                );
                return;
            }
            let mut stream = result.unwrap();
            poll_fn(|cx| Pin::new(&mut stream).poll_write_message(cx, b"udp"))
                .await
                .unwrap();
            poll_fn(|cx| Pin::new(&mut stream).poll_flush_message(cx))
                .await
                .unwrap();
            let mut data = [0; 8];
            let mut buf = ReadBuf::new(&mut data);
            poll_fn(|cx| Pin::new(&mut stream).poll_read_message(cx, &mut buf))
                .await
                .unwrap();
            assert_eq!(buf.filled(), b"udp");
        };
        tokio::join!(tcp, udp);
    }

    fn check_request(
        network: crate::config::MasqueNetwork,
        protocol: Option<&str>,
        authority: &str,
        path: Option<&str>,
    ) {
        if matches!(network, ConnectTcp | H2ConnectTcp) {
            assert_eq!(protocol, Some("connect-tcp"));
        } else if network.is_dual_proxy() {
            assert_ne!(protocol, Some("connect-tcp"));
        }
        match protocol {
            Some("connect-udp") => {
                assert_eq!(authority, "proxy.test");
                assert_eq!(path, Some("/.well-known/masque/udp/example.test/443/"));
            }
            Some("connect-tcp") => {
                assert_eq!(authority, "proxy.test");
                assert_eq!(path, Some("/t/example.test?port=443"));
            }
            None => {
                assert_eq!(authority, "example.test:443");
                assert_eq!(path, None);
            }
            other => panic!("unexpected protocol {other:?}"),
        }
    }

    async fn accept_h3(server: &quinn::Endpoint) -> (quinn::Connection, quinn::SendStream) {
        let peer = server.accept().await.unwrap().await.unwrap();
        let mut control = peer.open_uni().await.unwrap();
        control.write_all(&[0, 4, 4, 8, 1, 0x33, 1]).await.unwrap();
        (peer, control)
    }

    #[tokio::test]
    async fn cached_proxy_retries_a_disconnect_and_rotates_for_new_flows() {
        tokio::time::timeout(Duration::from_secs(8), async {
            let (server, key) = transport::tests::server();
            let client = client(
                server.local_addr().unwrap(),
                json!({
                    "network":"connect-tcp", "sni":"proxy.test", "peer_public_key":key,
                    "connection_rotation_secs":60
                }),
            );
            let target = NetLocation::from_str("example.test:443", None)
                .unwrap()
                .into();
            let (first, (peer, _control)) = tokio::join!(client.proxy_client(), accept_h3(&server));
            assert!(!first.unwrap().1);
            let (result, (_peer, _control, mut send, _recv)) =
                tokio::join!(client.connect(&client.outer, &target), async {
                    let _stream = peer.accept_bi().await.unwrap();
                    peer.close(0u32.into(), b"retired");
                    let (peer, control) = accept_h3(&server).await;
                    let (mut send, mut recv) = peer.accept_bi().await.unwrap();
                    assert_eq!(h3::frame(&mut recv).await.unwrap().0, 1);
                    tcp_proxy_tests::respond(&mut send, "200").await;
                    (peer, control, send, recv)
                });
            let mut stream = result.unwrap();
            client.session.lock().await.created =
                Some(tokio::time::Instant::now() - Duration::from_secs(61));
            let (next, _peer) = tokio::join!(client.proxy_client(), accept_h3(&server));
            assert!(!next.unwrap().1);
            h3::write_data(&mut send, b"alive").await.unwrap();
            let mut data = [0; 5];
            stream.read_exact(&mut data).await.unwrap();
            assert_eq!(&data, b"alive");
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn h3_proxy_flows_share_one_control_stream_and_connection() {
        for network in [ConnectUdp, ConnectTcp, H3Proxy] {
            let (server, key) = transport::tests::server();
            let client = client(
                server.local_addr().unwrap(),
                json!({
                    "network":network, "sni":"proxy.test", "peer_public_key":key,
                    "bearer_token":"test", "headers":{"x-tunnel":"custom"},
                    "uri":(network == ConnectTcp).then_some("https://proxy.test/t/{target_host}?port={target_port}")
                }),
            );
            let serve = async {
                let (peer, _control) = accept_h3(&server).await;
                let mut remote = peer.accept_uni().await.unwrap();
                let mut settings = [0; 7];
                remote.read_exact(&mut settings).await.unwrap();
                assert_eq!(settings, [0, 4, 4, 8, 1, 0x33, 1]);
                let mut streams = Vec::new();
                // Hold responses until both requests arrive on this connection.
                for _ in 0..if network == H3Proxy { 2 } else { 1 } {
                    let (send, mut recv) = peer.accept_bi().await.unwrap();
                    let (kind, data) = h3::frame(&mut recv).await.unwrap();
                    assert_eq!(kind, 1);
                    let fields: tcp_proxy_tests::DecodedFields =
                        ::h3::qpack::decode_stateless(&mut data.as_slice(), 8192)
                            .unwrap()
                            .fields
                            .into_iter()
                            .map(|f| {
                                (
                                    String::from_utf8(f.name.into_owned()).unwrap(),
                                    String::from_utf8(f.value.into_owned()).unwrap(),
                                )
                            })
                            .collect();
                    assert_eq!(fields[":method"], "CONNECT");
                    assert_eq!(fields["proxy-authorization"], "Bearer test");
                    assert_eq!(fields["x-tunnel"], "custom");
                    let protocol = fields.get(":protocol").map(String::as_str);
                    check_request(
                        network,
                        protocol,
                        &fields[":authority"],
                        fields.get(":path").map(String::as_str),
                    );
                    streams.push((protocol == Some("connect-udp"), send, recv));
                }
                for (udp, send, recv) in &mut streams {
                    tcp_proxy_tests::respond(send, "200").await;
                    if *udp {
                        let packet = peer.read_datagram().await.unwrap();
                        assert_eq!(packet[0] as u64, send.id().index());
                        assert_eq!(&packet[1..], b"\0udp");
                        peer.send_datagram(packet).unwrap();
                    } else {
                        let (kind, data) = h3::frame(recv).await.unwrap();
                        assert_eq!((kind, &data[..]), (0, b"tcp".as_slice()));
                        h3::write_data(send, &data).await.unwrap();
                    }
                }
                tokio::select! {
                    _ = peer.accept_uni() => panic!("duplicate control stream"),
                    _ = server.accept() => panic!("extra QUIC connection"),
                }
            };
            tokio::select! {
                _ = exchange(&client) => (),
                _ = serve => unreachable!(),
                _ = tokio::time::sleep(Duration::from_secs(8)) => panic!("{network:?} timed out"),
            }
        }
    }

    #[tokio::test]
    async fn h2_proxy_flows_share_one_tls_connection() {
        for network in [H2ConnectUdp, H2ConnectTcp, H2Proxy] {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let cert = rcgen::generate_simple_self_signed(vec!["proxy.test".into()]).unwrap();
            let mut tls = rustls::ServerConfig::builder_with_provider(Arc::new(
                rustls::crypto::aws_lc_rs::default_provider(),
            ))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![cert.cert.der().clone()],
                rustls::pki_types::PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der())
                    .into(),
            )
            .unwrap();
            tls.alpn_protocols = vec![b"h2".to_vec()];
            let client = client(
                listener.local_addr().unwrap(),
                json!({
                    "network":network, "sni":"proxy.test", "ca_certs":[cert.cert.pem()],
                    "username":"user", "password":"pass", "headers":{"x-tunnel":"custom"},
                    "uri":(network == H2ConnectTcp).then_some("https://proxy.test/t/{target_host}?port={target_port}")
                }),
            );
            let serve = async {
                let socket = listener.accept().await.unwrap().0;
                let tls = tokio_rustls::TlsAcceptor::from(Arc::new(tls))
                    .accept(socket)
                    .await
                    .unwrap();
                let mut connection = h2::server::Builder::new()
                    .enable_connect_protocol()
                    .handshake(tls)
                    .await
                    .unwrap();
                let mut requests = Vec::new();
                for _ in 0..if network == H2Proxy { 2 } else { 1 } {
                    let (req, respond) = connection.accept().await.unwrap().unwrap();
                    assert_eq!(req.method(), "CONNECT");
                    assert_eq!(req.headers()["proxy-authorization"], "Basic dXNlcjpwYXNz");
                    assert_eq!(req.headers()["x-tunnel"], "custom");
                    let protocol = req
                        .extensions()
                        .get::<h2::ext::Protocol>()
                        .map(|p| p.as_str());
                    check_request(
                        network,
                        protocol,
                        req.uri().authority().unwrap().as_str(),
                        req.uri().path_and_query().map(|p| p.as_str()),
                    );
                    requests.push((protocol == Some("connect-udp"), (req, respond)));
                }
                let echo = async {
                    for (udp, request) in requests {
                        let mut stream = tcp_proxy_tests::h2_ok(request);
                        let expected: &[u8] = if udp { b"\0\x04\0udp" } else { b"tcp" };
                        let mut data = vec![0; expected.len()];
                        stream.read_exact(&mut data).await.unwrap();
                        assert_eq!(data, expected);
                        stream.write_all(&data).await.unwrap();
                        stream.shutdown().await.unwrap();
                    }
                    std::future::pending::<()>().await
                };
                tokio::select! {
                    _ = echo => unreachable!(),
                    _ = connection.accept() => panic!("unexpected H2 stream or disconnect"),
                    _ = listener.accept() => panic!("extra TLS connection"),
                }
            };
            tokio::select! {
                _ = exchange(&client) => (),
                _ = serve => unreachable!(),
                _ = tokio::time::sleep(Duration::from_secs(8)) => panic!("{network:?} timed out"),
            }
        }
    }
}
