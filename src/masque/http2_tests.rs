use std::{future::poll_fn, pin::Pin, sync::Arc, time::Duration};

use tokio::{
    io::{AsyncReadExt, ReadBuf},
    net::TcpListener,
    time::timeout,
};
use tokio_rustls::TlsAcceptor;

use super::{Connector, transport::tests::usque_key};
use crate::{
    async_stream::{AsyncReadMessage, AsyncWriteMessage},
    config::MasqueNetwork,
    http2::stream::H2MultiStream,
};

pub(super) struct Peer {
    pub(super) listener: TcpListener,
    tls: TlsAcceptor,
    authority: &'static str,
}

pub(super) async fn setup(alpn: bool) -> (Connector, Peer) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let pair = rcgen::KeyPair::generate().unwrap();
    let cert = rcgen::CertificateParams::new(vec!["server.test".into()])
        .unwrap()
        .self_signed(&pair)
        .unwrap();
    let mut tls = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13])
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(
        vec![cert.into()],
        rustls::pki_types::PrivateKeyDer::Pkcs8(pair.serialize_der().into()),
    )
    .unwrap();
    if alpn {
        tls.alpn_protocols = vec![b"h2".to_vec()];
    }
    let connector = Connector {
        bind_interface: None,
        limits: Default::default(),
        endpoint: crate::address::NetLocation::from_str(
            &listener.local_addr().unwrap().to_string(),
            None,
        )
        .unwrap(),
        outer: Arc::new(crate::resolver::NativeResolver),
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
            network: MasqueNetwork::H2,
            private_key: Some(usque_key()),
            peer_public_key: Some(pair.public_key_pem()),
            sni: Some("client.test".into()),
            addresses: Some(vec!["192.0.2.1".parse().unwrap()]),
            mtu: Some(1280),
            resource_limits: None,
            congestion_controller: None,
            cwnd: None,
            peer_client_chain: None,
            dns: None,
        },
        session: Default::default(),
    };
    (
        connector,
        Peer {
            listener,
            authority: "cloudflareaccess.com:443",
            tls: TlsAcceptor::from(Arc::new(tls)),
        },
    )
}

impl Peer {
    async fn accept(
        &self,
    ) -> std::io::Result<tokio_rustls::server::TlsStream<tokio::net::TcpStream>> {
        self.tls.accept(self.listener.accept().await?.0).await
    }

    pub(super) async fn serve(&self, status: u16, exchange: impl AsyncFnOnce(H2MultiStream)) {
        let socket = self.accept().await.unwrap();
        assert_eq!(socket.get_ref().1.alpn_protocol(), Some(b"h2".as_slice()));
        let mut connection = crate::http2::server_builder()
            .initial_window_size(16)
            .handshake(socket)
            .await
            .unwrap();
        let (req, mut respond) = connection.accept().await.unwrap().unwrap();
        assert_eq!(req.method(), "CONNECT");
        assert_eq!(req.uri().to_string(), self.authority);
        assert!(req.extensions().get::<h2::ext::Protocol>().is_none());
        assert_eq!(req.headers()["cf-connect-proto"], "cf-connect-ip");
        assert_eq!(req.headers()["pq-enabled"], "false");
        assert_eq!(req.headers()["user-agent"], "");
        let send = respond
            .send_response(
                http::Response::builder().status(status).body(()).unwrap(),
                false,
            )
            .unwrap();
        tokio::select! {
            _ = exchange(H2MultiStream::new(send, req.into_body())) => (),
            _ = connection.accept() => (),
        }
    }
}

#[tokio::test]
async fn rejects_wrong_pin_and_missing_alpn() {
    timeout(Duration::from_secs(5), async {
        for alpn in [true, false] {
            let (mut client, peer) = setup(alpn).await;
            if alpn {
                client.config.peer_public_key =
                    Some(rcgen::KeyPair::generate().unwrap().public_key_pem());
            }
            let (result, server) = tokio::join!(client.stack(), peer.accept());
            assert!(result.is_err());
            if !alpn {
                assert!(server.is_ok());
            }
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn setup_timeout_closes_stalled_tls() {
    timeout(Duration::from_secs(4), async {
        let (mut client, peer) = setup(true).await;
        client.config.handshake_timeout_secs = 1;
        let (result, hello) = tokio::join!(client.stack(), async {
            let mut socket = peer.listener.accept().await.unwrap().0;
            let mut hello = Vec::new();
            socket.read_to_end(&mut hello).await.unwrap();
            hello
        });
        assert!(!hello.is_empty());
        assert_eq!(result.err().unwrap().kind(), std::io::ErrorKind::TimedOut);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn rejects_non_success() {
    timeout(Duration::from_secs(5), async {
        let (client, peer) = setup(true).await;
        let (result, _) = tokio::join!(
            client.stack(),
            peer.serve(403, async |_| std::future::pending::<()>().await)
        );
        assert!(result.err().unwrap().to_string().contains("403"));
    })
    .await
    .unwrap();
}

async fn packet(stream: &mut H2MultiStream) -> Vec<u8> {
    assert_eq!(stream.read_u8().await.unwrap(), 0);
    let len = stream.read_u8().await.unwrap();
    assert!(len < 64);
    let mut data = vec![0; len as usize];
    stream.read_exact(&mut data).await.unwrap();
    data
}

#[tokio::test]
async fn full_size_capsule() {
    timeout(Duration::from_secs(5), async {
        let (mut client, peer) = setup(true).await;
        client.config.mtu = Some(1500);
        let mut peer = peer;
        client.config.uri = Some("https://connect.test:8443".into());
        peer.authority = "connect.test:8443";
        tokio::join!(
            async {
                let stack = client.stack().await.unwrap();
                let mut udp = stack
                    .connect_udp("192.0.2.2:53".parse().unwrap())
                    .await
                    .unwrap();
                poll_fn(|cx| Pin::new(&mut udp).poll_write_message(cx, &[42; 1472]))
                    .await
                    .unwrap();
                while !stack.is_closed() {
                    tokio::task::yield_now().await;
                }
            },
            peer.serve(200, async |mut stream| {
                let super::capsules::Capsule::Datagram(packet) =
                    super::capsules::Capsule::read(&mut stream, false)
                        .await
                        .unwrap()
                else {
                    panic!()
                };
                assert_eq!(&packet[28..], &[42; 1472]);
            })
        );
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn udp_tcp_and_reconnect() {
    use tokio::io::AsyncWriteExt;
    timeout(Duration::from_secs(8), async {
        let (client, peer) = setup(true).await;
        let (done, wait) = tokio::sync::oneshot::channel();
        let server = peer.serve(201, async |mut stream| {
            let mut ip = packet(&mut stream).await;
            assert_eq!(ip[0], 0x45);
            assert_eq!(ip[9], 17);
            assert_eq!(&ip[28..], b"ping");
            ip[12..20].rotate_left(4);
            ip[20..24].rotate_left(2);
            // WARP addresses are configured out of band. An empty ADDRESS_ASSIGN has no effect.
            stream.write_all(&[1, 0]).await.unwrap();
            // Split a multibyte length and an IP packet, coalescing the unknown and data capsules.
            stream.write_all(&[7, 0x40]).await.unwrap();
            let mut frame = vec![1, 42, 0, ip.len() as u8];
            frame.extend_from_slice(&ip[..5]);
            stream.write_all(&frame).await.unwrap();
            stream.write_all(&ip[5..]).await.unwrap();
            let data = packet(&mut stream).await;
            let ip = etherparse::Ipv4HeaderSlice::from_slice(&data).unwrap();
            let syn = etherparse::TcpHeaderSlice::from_slice(&data[ip.slice().len()..]).unwrap();
            assert!(syn.syn() && !syn.ack());
            let mut reply = vec![0, 0];
            etherparse::PacketBuilder::ipv4(ip.destination(), ip.source(), 64)
                .tcp(443, syn.source_port(), 1234, 4096)
                .syn()
                .ack(syn.sequence_number().wrapping_add(1))
                .write(&mut reply, &[])
                .unwrap();
            reply[1] = (reply.len() - 2) as u8;
            stream.write_all(&reply).await.unwrap();
            wait.await.unwrap();
        });
        let (first, _) = tokio::join!(
            async {
                let stack = client.stack().await.unwrap();
                let mut udp = stack
                    .connect_udp("192.0.2.2:53".parse().unwrap())
                    .await
                    .unwrap();
                poll_fn(|cx| Pin::new(&mut udp).poll_write_message(cx, b"ping"))
                    .await
                    .unwrap();
                let mut bytes = [0; 32];
                let mut buf = ReadBuf::new(&mut bytes);
                poll_fn(|cx| Pin::new(&mut udp).poll_read_message(cx, &mut buf))
                    .await
                    .unwrap();
                assert_eq!(buf.filled(), b"ping");
                assert!(Arc::ptr_eq(&stack, &client.stack().await.unwrap()));
                let _tcp = stack
                    .connect_tcp("192.0.2.2:443".parse().unwrap())
                    .await
                    .unwrap();
                done.send(()).unwrap();
                stack
            },
            server
        );
        while !first.is_closed() {
            tokio::task::yield_now().await;
        }
        tokio::join!(
            async {
                let second = client.stack().await.unwrap();
                assert!(!Arc::ptr_eq(&first, &second));
                while !second.is_closed() {
                    tokio::task::yield_now().await;
                }
            },
            peer.serve(200, async |mut stream| {
                stream.write_all(&[0, 0x80, 1, 0, 0]).await.unwrap();
                std::future::pending::<()>().await;
            })
        );
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn cancelled_connect_releases_socket() {
    timeout(Duration::from_secs(5), async {
        let (client, peer) = setup(true).await;
        let mut connection = tokio::select! {
            _ = client.stack() => panic!("CONNECT completed without a response"),
            conn = async {
                let mut conn = crate::http2::server_builder().handshake::<_, bytes::Bytes>(peer.accept().await.unwrap()).await.unwrap();
                let request = conn.accept().await.unwrap().unwrap();
                (conn, request)
            } => conn,
        };
        // Keep the request alive so only cancellation can end this connection.
        assert!(!matches!(connection.0.accept().await, Some(Ok(_))));
    }).await.unwrap();
}

#[cfg(feature = "ffi")]
const PROTECTION_TEST: &str = "masque::http2_tests::both_transports_require_protection";

#[cfg(all(feature = "ffi", target_os = "linux"))]
#[test]
#[ignore = "requires SO_MARK, run with unshare -Urn and --features ffi"]
fn both_transports_get_managed_mark() {
    shoes_test_support::isolated::run_isolated(PROTECTION_TEST, "SHOES_MASQUE_PROTECTION", "mark");
}

#[cfg(feature = "ffi")]
#[tokio::test]
async fn both_transports_require_protection() {
    use crate::socket_protector::{FnSocketProtector, set_global_socket_protector};
    use std::{io, os::fd::BorrowedFd, sync::mpsc};

    const CHILD: &str = "SHOES_MASQUE_PROTECTION";
    let Ok(_mode) = std::env::var(CHILD) else {
        return shoes_test_support::isolated::run_isolated(PROTECTION_TEST, CHILD, "deny");
    };
    let (mut client, _peer) = setup(true).await;
    #[cfg(target_os = "linux")]
    let _policy = (_mode == "mark").then(|| super::tests::install_policy(client.outer.clone()));

    let (tx, rx) = mpsc::channel();
    set_global_socket_protector(Arc::new(FnSocketProtector::new(move |fd| {
        // The socket stays owned by the dialer throughout this callback.
        let fd = unsafe { BorrowedFd::borrow_raw(fd) };
        let socket = socket2::SockRef::from(&fd);
        #[cfg(target_os = "linux")]
        if _mode == "mark" {
            assert_eq!(socket.mark()?, 0x55);
        }
        tx.send(socket.r#type()?).unwrap();
        Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "VPN rejected socket",
        ))
    })));
    let endpoint = client.endpoint.to_socket_addr_nonblocking().unwrap();
    for (network, kind) in [
        (MasqueNetwork::H3, socket2::Type::DGRAM),
        (MasqueNetwork::H2, socket2::Type::STREAM),
    ] {
        client.config.network = network;
        let error = timeout(Duration::from_secs(2), client.open(endpoint))
            .await
            .unwrap()
            .err()
            .unwrap();
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
        assert_eq!(error.to_string(), "VPN rejected socket");
        assert_eq!(rx.try_recv().unwrap(), kind);
        assert!(rx.try_recv().is_err());
    }
}

#[tokio::test]
async fn extended_connect_assigns_an_address_and_echoes_capsules() {
    use super::capsules::{self, Address, Capsule};
    use tokio::io::AsyncWriteExt;

    for context in [true, false] {
        timeout(Duration::from_secs(6), async {
            let (mut client, peer) = setup(true).await;
            client.config.private_key = None;
            client.config.addresses = None;
            client.config.uri = Some("https://proxy.test:8443/ip/{target}/{ipproto}/?id=2".into());
            client.config.disable_capsule_context_id = (!context).then_some(true);
            client.config.username = Some("user".into());
            client.config.password = Some("pass".into());
            client.config.headers = Some([("x-test".into(), "value".into())].into());
            client.config.keepalive_secs = Some(0);
            client.config.idle_timeout_secs = Some(1);
            let server = async {
                let mut conn = crate::http2::server_builder().enable_connect_protocol().handshake(peer.accept().await.unwrap()).await.unwrap();
                let (req, mut respond) = conn.accept().await.unwrap().unwrap();
                assert_eq!(req.method(),"CONNECT");
                assert_eq!(req.uri(),"https://proxy.test:8443/ip/*/*/?id=2");
                assert_eq!(req.extensions().get::<h2::ext::Protocol>().unwrap().as_str(),"connect-ip");
                assert_eq!(req.headers()["proxy-authorization"],"Basic dXNlcjpwYXNz");
                assert_eq!(req.headers()["capsule-protocol"],"?1");
                assert_eq!(req.headers()["x-test"],"value");
                assert!(!req.headers().contains_key("cf-connect-proto"));
                let send = respond.send_response(http::Response::new(()), false).unwrap();
                let mut stream = H2MultiStream::new(send, req.into_body());
                tokio::select! {
                    _ = conn.accept() => (),
                    _ = async {
                        let assign = Capsule::AddressAssign(vec![Address { request_id:0, ip:"192.0.2.1".parse().unwrap(), prefix_len:32 }]);
                        stream.write_all(&assign.encode(context).unwrap()).await.unwrap();
                        let (kind, data) = capsules::read_frame(&mut stream).await.unwrap();
                        assert_eq!(kind,0);
                        assert_eq!(data[0], if context {0} else {0x45});
                        let mut packet = data[usize::from(context)..].to_vec();
                        assert_eq!(&packet[12..16], &[192,0,2,1]);
                        assert_eq!(&packet[28..],b"ping");
                        packet[12..20].rotate_left(4);
                        packet[20..24].rotate_left(2);
                        stream.write_all(&capsules::datagram(&packet,context).unwrap()).await.unwrap();
                        std::future::pending::<()>().await;
                    } => (),
                }
            };
            tokio::join!(server, async {
                use crate::tcp::socket_connector::SocketConnector;
                let target = crate::address::NetLocation::from_str("192.0.2.2:53", None).unwrap();
                let mut udp = client.connect_udp_bidirectional(&client.outer, target.into()).await.unwrap();
                let stack = client.stack().await.unwrap();
                poll_fn(|cx| Pin::new(&mut udp).poll_write_message(cx,b"ping")).await.unwrap();
                let mut bytes = [0;32];
                let mut buf = ReadBuf::new(&mut bytes);
                poll_fn(|cx| Pin::new(&mut udp).poll_read_message(cx,&mut buf)).await.unwrap();
                assert_eq!(buf.filled(),b"ping");
                while !stack.is_closed() { tokio::time::sleep(Duration::from_millis(10)).await; }
            });
        }).await.unwrap();
    }
}

#[tokio::test]
async fn extended_connect_requires_the_peer_setting() {
    timeout(Duration::from_secs(5), async {
        let (mut client, peer) = setup(true).await;
        client.config.private_key = None;
        let (result, _) = tokio::join!(client.stack(), async {
            let mut conn = crate::http2::server_builder()
                .handshake::<_, bytes::Bytes>(peer.accept().await.unwrap())
                .await
                .unwrap();
            assert!(!matches!(conn.accept().await, Some(Ok(_))));
        });
        assert!(
            result
                .err()
                .unwrap()
                .to_string()
                .contains("extended CONNECT")
        );
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn static_assignment_requires_a_grant_for_each_request_id() {
    use super::capsules::{Address, Capsule};
    use tokio::io::AsyncWriteExt;

    let v4 = "192.0.2.1".parse().unwrap();
    let v6 = "2001:db8::1".parse().unwrap();
    let initial = Address::host(0, v4);
    let requested = vec![Address::host(1, v4), Address::host(2, v6)];
    let denied = Address::host(1, "0.0.0.0".parse().unwrap());
    let other = Address::host(1, "192.0.2.2".parse().unwrap());
    for (reply, accepted) in [
        (vec![denied, initial.clone(), requested[1].clone()], false),
        (vec![other.clone(), requested[1].clone()], false),
        (vec![requested[0].clone()], false),
        (
            vec![requested[0].clone(), requested[1].clone(), other],
            false,
        ),
        (vec![Address::host(2, v4), Address::host(1, v6)], false),
        (vec![requested[1].clone(), requested[0].clone()], true),
    ] {
        timeout(Duration::from_secs(5), async {
            let (mut client, peer) = setup(true).await;
            client.config.private_key = None;
            client.config.addresses = Some(vec![v4, v6]);
            let server = async {
                let mut conn = crate::http2::server_builder()
                    .enable_connect_protocol()
                    .handshake(peer.accept().await.unwrap())
                    .await
                    .unwrap();
                let (req, mut respond) = conn.accept().await.unwrap().unwrap();
                let send = respond.send_response(http::Response::new(()), false).unwrap();
                let mut stream = H2MultiStream::new(send, req.into_body());
                let exchange = async {
                    // Even an unsolicited lease matching our IPv4 address is not a grant.
                    let lease = Capsule::AddressAssign(vec![initial.clone()]);
                    stream.write_all(&lease.encode(true).unwrap()).await.unwrap();
                    assert_eq!(
                        Capsule::read(&mut stream, true).await.unwrap(),
                        Capsule::AddressRequest(requested.clone())
                    );
                    let grant = Capsule::AddressAssign(reply);
                    stream.write_all(&grant.encode(true).unwrap()).await.unwrap();
                    std::future::pending::<()>().await;
                };
                tokio::select! {
                    _ = exchange => (),
                    _ = conn.accept() => (),
                }
            };
            tokio::select! {
                _ = server => panic!("peer closed during address negotiation"),
                result = client.stack() => {
                    if accepted {
                        assert_eq!(result.unwrap().addresses, [v4, v6]);
                    } else {
                        assert_eq!(result.err().unwrap().kind(), std::io::ErrorKind::AddrNotAvailable);
                    }
                }
            }
        })
        .await
        .unwrap();
    }
}

#[tokio::test]
async fn address_assignment_is_bounded_by_setup_timeout() {
    timeout(Duration::from_secs(5), async {
        let (mut client, peer) = setup(true).await;
        client.config.private_key = None;
        client.config.addresses = None;
        client.config.handshake_timeout_secs = 1;
        let (result, _) = tokio::join!(client.stack(), async {
            let mut conn = crate::http2::server_builder()
                .enable_connect_protocol()
                .handshake::<_, bytes::Bytes>(peer.accept().await.unwrap())
                .await
                .unwrap();
            let (_req, mut respond) = conn.accept().await.unwrap().unwrap();
            let _send = respond
                .send_response(http::Response::new(()), false)
                .unwrap();
            assert!(!matches!(conn.accept().await, Some(Ok(_))));
        });
        assert_eq!(result.err().unwrap().kind(), std::io::ErrorKind::TimedOut);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn rotation_preserves_existing_flows_until_they_drop() {
    timeout(Duration::from_secs(6), async {
        let (mut client, peer) = setup(true).await;
        client.config.connection_rotation_secs = Some(60);
        let (ready, wait) = tokio::sync::oneshot::channel();
        let (received, ack) = tokio::sync::oneshot::channel();
        let first = peer.serve(200, async |mut stream| {
            ready.send(()).unwrap();
            let first = packet(&mut stream).await;
            assert_eq!(&first[28..], b"old");
            received.send(()).unwrap();
            std::future::pending::<()>().await;
        });
        let second = async {
            wait.await.unwrap();
            peer.serve(200, async |mut stream| {
                let second = packet(&mut stream).await;
                assert_eq!(&second[28..], b"new");
            })
            .await;
        };
        let use_flows = async {
            let addr = "192.0.2.2:53".parse().unwrap();
            let mut old = client
                .stack()
                .await
                .unwrap()
                .connect_udp(addr)
                .await
                .unwrap();
            client.session.lock().await.created =
                Some(tokio::time::Instant::now() - Duration::from_secs(61));
            let mut new = client
                .stack()
                .await
                .unwrap()
                .connect_udp(addr)
                .await
                .unwrap();
            assert_eq!(old.max_message_size(), new.max_message_size());
            poll_fn(|cx| Pin::new(&mut old).poll_write_message(cx, b"old"))
                .await
                .unwrap();
            ack.await.unwrap();
            drop(old);
            poll_fn(|cx| Pin::new(&mut new).poll_write_message(cx, b"new"))
                .await
                .unwrap();
            while !client
                .session
                .lock()
                .await
                .stack
                .as_ref()
                .unwrap()
                .is_closed()
            {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        };
        tokio::join!(first, second, use_flows);
    })
    .await
    .unwrap();
}
