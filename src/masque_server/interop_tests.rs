//! Real connector, TLS/QUIC listener, proxy selector and loopback destinations.
use super::{
    MasqueH3Server,
    tests::{compile, routing, tcp_echo, udp_echo},
};
use crate::{
    address::{NetLocation, ResolvedLocation},
    async_stream::{
        AsyncFlushMessage, AsyncMessageStream, AsyncReadMessage, AsyncStream, AsyncWriteMessage,
    },
    config::ResolvedClientProxyConfig,
    masque,
    quic_endpoint::QuicEndpoint,
    quic_server::QuicConnectionHandler,
    resolver::Resolver,
    tcp::{socket_connector::SocketConnector, tcp_handler::TcpServerSetupResult},
    tcp_factory::tcp_server_handler_factory::create_tcp_server_handler,
};
use serde_json::{Value, json};
use shoes_test_support::HANG_LIMIT;
use std::{future::poll_fn, io, net::SocketAddr, pin::Pin, sync::Arc};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt, ReadBuf},
    net::{TcpListener, UdpSocket},
    time::timeout,
};
use tokio_util::task::AbortOnDropHandle;

struct Proxy {
    client: Arc<dyn SocketConnector>,
    resolver: Arc<dyn Resolver>,
    _server: AbortOnDropHandle<()>,
}

fn location(addr: SocketAddr) -> NetLocation {
    NetLocation::from_ip_addr(addr.ip(), addr.port())
}

impl Proxy {
    async fn new(network: &str, server: Value, client: Value) -> Self {
        Self::with_client_ca(network, server, client, None).await
    }

    async fn with_client_ca(
        network: &str,
        mut server: Value,
        mut client: Value,
        client_ca_pem: Option<&str>,
    ) -> Self {
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let (selector, resolver) = routing();
        // Each listener accepts exactly one connection. Concurrent flows must reuse it.
        let (address, task) = if network.starts_with("h2") {
            server["type"] = json!("masque");
            let mut target = json!({
                "cert": cert.cert.pem(), "key": cert.signing_key.serialize_pem(),
                "alpn_protocols": ["h2"], "protocol": server,
            });
            if let Some(ca) = client_ca_pem {
                target["client_ca_certs"] = json!([ca]);
            }
            let config = compile(json!({
                "address": "127.0.0.1:443",
                "protocol": {"type":"tls", "default_tls_target": target},
            }))
            .unwrap();
            let handler =
                create_tcp_server_handler(config.protocol, &selector, &resolver, None).unwrap();
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let address = listener.local_addr().unwrap();
            let task = tokio::spawn(async move {
                let (tcp, _) = listener.accept().await.unwrap();
                if let Ok(TcpServerSetupResult::Session(session)) =
                    handler.setup_server_stream(Box::new(tcp)).await
                {
                    session.await;
                }
            });
            (address, task)
        } else {
            let server = MasqueH3Server::new(
                serde_json::from_value(server).unwrap(),
                selector,
                resolver.clone(),
            )
            .unwrap();
            let client_cas = client_ca_pem
                .map(|ca| vec![ca.as_bytes().to_vec()])
                .unwrap_or_default();
            let tls = crate::rustls_config_util::try_create_server_config(
                cert.cert.pem().as_bytes(),
                cert.signing_key.serialize_pem().as_bytes(),
                client_cas,
                &["h3".into()],
                &[],
                &Default::default(),
            )
            .unwrap();
            let crypto = crate::certificates::quic_config(Arc::new(tls), None).unwrap();
            let mut config = quinn::ServerConfig::with_crypto(crypto);
            let memory = crate::resources::configure_quic(&mut config, 100, 16);
            let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
            let endpoint = QuicEndpoint::new(Some(config), socket, memory).unwrap();
            let address = endpoint.local_addr().unwrap();
            let task = tokio::spawn(async move {
                if let Some(incoming) = endpoint.accept().await
                    && let Some(fut) = server.prepare(incoming)
                {
                    fut.await;
                }
            });
            (address, task)
        };
        client["type"] = json!("masque");
        client["network"] = json!(network);
        client["sni"] = json!("localhost");
        client["ca_certs"] = json!([cert.cert.pem()]);
        if network == "h2" {
            let digest = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, cert.cert.der());
            let pin: String = digest.as_ref().iter().map(|b| format!("{b:02x}")).collect();
            client["server_fingerprints"] = json!([pin]);
        }
        let has_addresses = client.get("addresses").is_some();
        let ResolvedClientProxyConfig::Masque(config) =
            crate::config::test_support::from_json(client).unwrap()
        else {
            panic!("expected a MASQUE client")
        };
        assert_eq!(config.addresses.is_some(), has_addresses);
        let client = masque::connector(
            location(address),
            None,
            Default::default(),
            resolver.clone(),
            *config,
        )
        .unwrap();
        Self {
            client,
            resolver,
            _server: AbortOnDropHandle::new(task),
        }
    }

    async fn connect(&self, target: ResolvedLocation) -> io::Result<Box<dyn AsyncStream>> {
        self.client.connect(&self.resolver, &target).await
    }

    async fn tcp(&self, hostname: bool) {
        let target = if hostname {
            let addr = tcp_echo("localhost:0").await;
            NetLocation::from_str("localhost", Some(addr.port())).unwrap()
        } else {
            location(tcp_echo("127.0.0.1:0").await)
        };
        let mut stream = self.connect(target.into()).await.unwrap();
        let payload = b"echo after FIN";
        stream.write_all(payload).await.unwrap();
        stream.shutdown().await.unwrap();
        let mut reply = Vec::new();
        stream.read_to_end(&mut reply).await.unwrap();
        assert_eq!(reply, payload);
    }

    async fn connect_udp(&self, target: SocketAddr) -> io::Result<Box<dyn AsyncMessageStream>> {
        self.client
            .connect_udp_bidirectional(&self.resolver, location(target).into())
            .await
    }

    async fn udp(&self, id: u8) {
        let mut stream = self.connect_udp(udp_echo().await).await.unwrap();
        for sequence in 0..3 {
            let payload = [id, sequence, 0, 0xff];
            poll_fn(|cx| Pin::new(&mut stream).poll_write_message(cx, &payload))
                .await
                .unwrap();
            poll_fn(|cx| Pin::new(&mut stream).poll_flush_message(cx))
                .await
                .unwrap();
            let mut data = [0; 64];
            let mut buf = ReadBuf::new(&mut data);
            poll_fn(|cx| Pin::new(&mut stream).poll_read_message(cx, &mut buf))
                .await
                .unwrap();
            assert_eq!(buf.filled(), &payload);
        }
    }
}

async fn connect_ip(network: &str, pool: &str, credentials: Value) {
    timeout(HANG_LIMIT, async {
        let server = json!({"connect_ip":true, "ip_pool":[pool], "users":[credentials],
            "connect_tcp":false, "connect_udp":false});
        let proxy = Proxy::new(network, server, credentials).await;
        // With no static addresses, both flows need the server's assigned source IP.
        proxy.tcp(false).await;
        proxy.udp(1).await;
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn h3_connect_ip_dynamic_basic() {
    connect_ip(
        "h3",
        "10.200.0.0/24",
        json!({"username":"alice", "password":"pass"}),
    )
    .await;
}

#[tokio::test]
async fn h2_connect_ip_dynamic_bearer_and_pin() {
    connect_ip("h2", "10.201.0.0/24", json!({"bearer_token":"token"})).await;
}

#[tokio::test]
async fn connect_ip_static_address() {
    for network in ["h2", "h3"] {
        timeout(HANG_LIMIT, async {
            let server = json!({"connect_ip":true, "ip_pool":["10.200.0.0/29"]});
            // Ask for a different address than the server's initial lease (.2).
            let proxy =
                Proxy::new(network, server.clone(), json!({"addresses":["10.200.0.5"]})).await;
            proxy.udp(1).await;

            let rejected = Proxy::new(network, server, json!({"addresses":["10.201.0.5"]})).await;
            let error = rejected
                .connect_udp(udp_echo().await)
                .await
                .err()
                .expect("accepted an out-of-pool address");
            assert_eq!(
                error.kind(),
                io::ErrorKind::AddrNotAvailable,
                "{network}: {error}"
            );
        })
        .await
        .expect(network);
    }
}

#[tokio::test]
async fn connect_ip_oversized_reply_preserves_shared_tunnel() {
    for network in ["h2", "h3"] {
        timeout(HANG_LIMIT, async {
            let proxy = Proxy::new(
                network,
                json!({"connect_ip":true, "mtu":1500, "ip_pool":["10.200.0.0/30"]}),
                json!({"mtu":1280}),
            )
            .await;
            let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let mut stream = proxy
                .connect_udp(socket.local_addr().unwrap())
                .await
                .unwrap();
            poll_fn(|cx| Pin::new(&mut stream).poll_write_message(cx, b"ping"))
                .await
                .unwrap();
            poll_fn(|cx| Pin::new(&mut stream).poll_flush_message(cx))
                .await
                .unwrap();
            let (_, peer) = socket.recv_from(&mut [0; 4]).await.unwrap();
            // Only the second reply fits the client's MTU. Wait for it before opening another flow.
            socket.send_to(&[42; 1300], peer).await.unwrap();
            socket.send_to(b"pong", peer).await.unwrap();
            let mut data = [0; 1500];
            let mut buf = ReadBuf::new(&mut data);
            poll_fn(|cx| Pin::new(&mut stream).poll_read_message(cx, &mut buf))
                .await
                .unwrap();
            assert_eq!(buf.filled(), b"pong", "{network}");
            proxy.udp(2).await;
        })
        .await
        .expect(network);
    }
}

#[tokio::test]
async fn concurrent_connect_udp_streams() {
    for network in ["connect-udp", "h2-connect-udp"] {
        timeout(HANG_LIMIT, async {
            let proxy = Proxy::new(network, json!({}), json!({})).await;
            tokio::join!(proxy.udp(1), proxy.udp(2));
        })
        .await
        .expect(network);
    }
}

#[tokio::test]
async fn connect_tcp_half_close() {
    let uri = "https://localhost/.well-known/masque/tcp/{target_host}/{target_port}/";
    for network in ["connect-tcp", "h2-connect-tcp"] {
        timeout(HANG_LIMIT, async {
            Proxy::new(network, json!({}), json!({}))
                .await
                .tcp(false)
                .await;
            Proxy::new(network, json!({}), json!({"uri":uri}))
                .await
                .tcp(true)
                .await;
        })
        .await
        .expect(network);
    }
}

#[tokio::test]
async fn tcp_and_udp_share_one_connection() {
    for network in ["h3-proxy", "h2-proxy"] {
        timeout(HANG_LIMIT, async {
            let proxy = Proxy::new(network, json!({}), json!({})).await;
            tokio::join!(proxy.tcp(false), proxy.udp(1));
        })
        .await
        .expect(network);
    }
}

#[tokio::test]
async fn rejects_invalid_credentials() {
    let target = location(tcp_echo("127.0.0.1:0").await);
    let cases = [
        (
            "connect-tcp",
            json!({"users":[{"username":"alice","password":"secret"}]}),
            json!({"username":"alice","password":"wrong"}),
        ),
        (
            "h2-connect-tcp",
            json!({"users":[{"bearer_token":"expected-token"}]}),
            json!({"bearer_token":"wrong-token"}),
        ),
        (
            "h3",
            json!({"connect_ip":true, "ip_pool":["10.202.0.0/24"], "users":[{"username":"alice","password":"secret"}]}),
            json!({"username":"alice","password":"wrong"}),
        ),
        (
            "h2",
            json!({"connect_ip":true, "ip_pool":["10.203.0.0/24"], "users":[{"bearer_token":"expected-token"}]}),
            json!({"bearer_token":"wrong-token"}),
        ),
    ];
    for (network, server, client) in cases {
        timeout(HANG_LIMIT, async {
            let proxy = Proxy::new(network, server, client).await;
            let err = proxy
                .connect(target.clone().into())
                .await
                .err()
                .expect("expected auth rejection");
            assert!(
                err.to_string().contains("407"),
                "{network} expected 407 auth rejection, got: {err}"
            );
        })
        .await
        .expect(network);
    }
}

#[tokio::test]
async fn mutual_tls_client_auth_enforced() {
    let mut ca_params = rcgen::CertificateParams::new(vec!["masque-ca.test".into()]).unwrap();
    ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    let ca_key = rcgen::KeyPair::generate().unwrap();
    let ca_cert = ca_params.self_signed(&ca_key).unwrap();
    let ca_issuer = rcgen::Issuer::from_params(&ca_params, &ca_key);

    let mut leaf_params = rcgen::CertificateParams::new(vec!["client.test".into()]).unwrap();
    leaf_params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ClientAuth];
    let leaf_key = rcgen::KeyPair::generate().unwrap();
    let leaf_cert = leaf_params.signed_by(&leaf_key, &ca_issuer).unwrap();

    let untrusted = rcgen::generate_simple_self_signed(vec!["untrusted.test".into()]).unwrap();
    let ca_pem = ca_cert.pem();

    for network in ["connect-tcp", "h2-connect-tcp"] {
        timeout(HANG_LIMIT, async {
            // Valid mTLS client cert succeeds.
            let ok_proxy = Proxy::with_client_ca(
                network,
                json!({}),
                json!({"cert": leaf_cert.pem(), "key": leaf_key.serialize_pem()}),
                Some(&ca_pem),
            )
            .await;
            ok_proxy.tcp(false).await;

            // Missing client cert fails handshake.
            let target = location(tcp_echo("127.0.0.1:0").await);
            let missing_proxy =
                Proxy::with_client_ca(network, json!({}), json!({}), Some(&ca_pem)).await;
            assert!(missing_proxy.connect(target.clone().into()).await.is_err());

            // Untrusted client cert fails handshake.
            let bad_proxy = Proxy::with_client_ca(
                network,
                json!({}),
                json!({"cert": untrusted.cert.pem(), "key": untrusted.signing_key.serialize_pem()}),
                Some(&ca_pem),
            )
            .await;
            assert!(bad_proxy.connect(target.into()).await.is_err());
        })
        .await
        .expect(network);
    }
}
