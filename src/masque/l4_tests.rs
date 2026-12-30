use std::{io, time::Duration};

use super::{Connector, http2_tests, transport};
use crate::{address::NetLocation, config::MasqueNetwork, tcp::socket_connector::SocketConnector};
use bytes::{Buf, Bytes};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

async fn requests(
    server: &quinn::Endpoint,
    count: usize,
) -> (
    quinn::Connection,
    h3::server::Connection<h3_quinn::Connection, Bytes>,
) {
    let peer = server.accept().await.unwrap().await.unwrap();
    let hello = peer
        .handshake_data()
        .unwrap()
        .downcast::<quinn::crypto::rustls::HandshakeData>()
        .unwrap();
    assert_eq!(
        hello.server_name.as_deref(),
        Some("consumer-masque-proxy.cloudflareclient.com")
    );
    let mut driver: h3::server::Connection<_, Bytes> =
        h3::server::Connection::new(h3_quinn::Connection::new(peer.clone()))
            .await
            .unwrap();
    // Withhold all responses until the client has opened all streams.
    let mut streams = Vec::new();
    for _ in 0..count {
        let (req, stream) = driver
            .accept()
            .await
            .unwrap()
            .unwrap()
            .resolve_request()
            .await
            .unwrap();
        assert_eq!(req.method(), "CONNECT");
        assert!(req.uri().scheme().is_none());
        assert!(req.uri().path_and_query().is_none());
        assert!(req.extensions().get::<h3::ext::Protocol>().is_none());
        streams.push((req.uri().authority().unwrap().to_string(), stream));
    }
    for (authority, mut stream) in streams {
        let reject = authority == "192.0.2.9:443";
        let status = if reject { 403 } else { 200 };
        stream
            .send_response(http::Response::builder().status(status).body(()).unwrap())
            .await
            .unwrap();
        if !reject {
            let mut data = Vec::new();
            while let Some(mut buf) = stream.recv_data().await.unwrap() {
                data.extend_from_slice(&buf.copy_to_bytes(buf.remaining()));
            }
            assert_eq!(data, authority.as_bytes().repeat(3000));
            // The response must still be readable after the client half-closes.
            stream.send_data(Bytes::from(authority)).await.unwrap();
        }
        stream.finish().await.unwrap();
    }
    (peer, driver)
}

async fn exchange(client: &Connector, authority: &str) {
    let target = NetLocation::from_authority(authority, None).unwrap().into();
    let result = client.connect(&client.outer, &target).await;
    if authority == "192.0.2.9:443" {
        assert!(result.err().unwrap().to_string().contains("403"));
        return;
    }
    let mut stream = result.unwrap();
    stream
        .write_all(&authority.as_bytes().repeat(3000))
        .await
        .unwrap();
    stream.shutdown().await.unwrap();
    let mut response = Vec::new();
    stream.read_to_end(&mut response).await.unwrap();
    assert_eq!(response, authority.as_bytes());
}

async fn setup() -> (Connector, quinn::Endpoint) {
    let (server, key) = transport::tests::server();
    let (mut client, _) = http2_tests::setup(true).await;
    let endpoint = server.local_addr().unwrap();
    client.endpoint = NetLocation::from_ip_addr(endpoint.ip(), endpoint.port());
    client.config.network = MasqueNetwork::H3L4Proxy;
    client.config.sni = None;
    client.config.addresses = None;
    client.config.mtu = None;
    client.config.peer_public_key = key;
    (client, server)
}

#[tokio::test]
async fn session_wait_does_not_spend_l4_connect_timeout() {
    let (client, server) = setup().await;
    let session = client.session.lock().await;
    let dial = exchange(&client, "192.0.2.1:443");
    tokio::pin!(dial);
    // Model a cold session queued behind another handshake without delaying QUIC I/O.
    tokio::time::pause();
    tokio::select! {
        biased;
        () = &mut dial => panic!("connected while session was locked"),
        () = tokio::time::advance(client.setup_timeout() * 2) => {}
    }
    tokio::time::resume();
    drop(session);
    tokio::time::timeout(Duration::from_secs(8), async {
        tokio::join!(dial, requests(&server, 1));
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn shared_connect_rejection_half_close_and_reconnect() {
    tokio::time::timeout(Duration::from_secs(8), async {
        let (client, server) = setup().await;
        let target = NetLocation::from_str("example.test:443", None)
            .unwrap()
            .into();
        assert_eq!(
            client
                .connect_udp_bidirectional(&client.outer, target)
                .await
                .err()
                .unwrap()
                .kind(),
            io::ErrorKind::Unsupported
        );
        let ((peer, mut driver), (), (), ()) = tokio::join!(
            requests(&server, 3),
            exchange(&client, "192.0.2.1:80"),
            exchange(&client, "[2001:db8::1]:443"),
            exchange(&client, "192.0.2.9:443"),
        );
        let session = client.session.lock().await.l4.clone().unwrap();
        // Lose the pooled connection after CONNECT was sent but before its response.
        let interrupt = async {
            let (_req, _stream) = driver
                .accept()
                .await
                .unwrap()
                .unwrap()
                .resolve_request()
                .await
                .unwrap();
            peer.close(0u32.into(), b"reconnect");
        };
        let ((), (_peer, mut again), ()) = tokio::join!(
            interrupt,
            requests(&server, 1),
            exchange(&client, "192.0.2.2:443")
        );
        assert!(session.closed());
        // A hostname must reach the proxy as an address.
        let host = NetLocation::from_str("localhost:443", None).unwrap().into();
        let opened = client.connect(&client.outer, &host);
        let served = async {
            let (req, mut stream) = again
                .accept()
                .await
                .unwrap()
                .unwrap()
                .resolve_request()
                .await
                .unwrap();
            let authority = req.uri().authority().unwrap().to_string();
            stream.send_response(http::Response::new(())).await.unwrap();
            authority
        };
        let (opened, authority) = tokio::join!(opened, served);
        opened.unwrap();
        assert!(
            authority.parse::<std::net::SocketAddr>().is_ok(),
            "{authority}"
        );
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn stalled_l4_destination_leaves_time_for_next_address() {
    use crate::resolver::{ResolveFuture, Resolver};
    use std::sync::Arc;

    #[derive(Debug)]
    struct TwoAddresses;
    impl Resolver for TwoAddresses {
        fn resolve_location(&self, _: &NetLocation) -> ResolveFuture {
            Box::pin(async {
                Ok(vec![
                    ([192, 0, 2, 1], 443).into(),
                    ([192, 0, 2, 2], 443).into(),
                ])
            })
        }
    }

    let (mut client, server) = setup().await;
    client.config.handshake_timeout_secs = 2;
    let resolver: Arc<dyn Resolver> = Arc::new(TwoAddresses);
    let target = NetLocation::from_str("example.test:443", None)
        .unwrap()
        .into();
    tokio::time::timeout(Duration::from_secs(5), async {
        let serve = async {
            let (peer, mut driver) = requests(&server, 0).await;
            let mut streams = Vec::new();
            for expected in ["192.0.2.1:443", "192.0.2.2:443"] {
                let (req, stream) = driver
                    .accept()
                    .await
                    .unwrap()
                    .unwrap()
                    .resolve_request()
                    .await
                    .unwrap();
                assert_eq!(req.uri().authority().unwrap().as_str(), expected);
                streams.push(stream);
            }
            streams[1]
                .send_response(http::Response::new(()))
                .await
                .unwrap();
            (peer, driver, streams)
        };
        let (opened, _server) = tokio::join!(client.connect(&resolver, &target), serve);
        opened.unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn stalled_l4_setup_backs_off() {
    let (mut client, _peer) = http2_tests::setup(true).await;
    let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let endpoint = socket.local_addr().unwrap();
    client.endpoint = NetLocation::from_ip_addr(endpoint.ip(), endpoint.port());
    client.config.network = MasqueNetwork::H3L4Proxy;
    client.config.handshake_timeout_secs = 1;
    let target = NetLocation::from_authority("192.0.2.1:443", None)
        .unwrap()
        .into();
    for expected in [io::ErrorKind::TimedOut, io::ErrorKind::WouldBlock] {
        let err = client.connect(&client.outer, &target).await.err().unwrap();
        assert_eq!(err.kind(), expected);
    }
}
