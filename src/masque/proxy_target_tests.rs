use std::{io, sync::Arc, time::Duration};

use super::{
    ConnectUdpH2Client, Connector, ProxyClient, TcpProxyMode, http2_tests,
    tcp_proxy_tests::{H2Request, h2_ok, h2_pair, target},
    udp_proxy,
};
use crate::{
    address::{NetLocation, ResolvedLocation},
    client_proxy_chain::{ClientProxyChain, InitialHopEntry},
    config::{MasqueNetwork::*, test_support},
    resolver::{ResolveFuture, Resolver},
    tcp::socket_connector::SocketConnector,
    tcp_factory::proxy_connector_impl::create_proxy_connector,
};

#[derive(Debug)]
struct Local;

impl Resolver for Local {
    fn is_private_name(&self, host: &str) -> io::Result<bool> {
        match host {
            "refused.test" => Err(io::ErrorKind::PermissionDenied.into()),
            "private.test" => Ok(true),
            _ => Ok(false),
        }
    }

    fn resolve_location(&self, location: &NetLocation) -> ResolveFuture {
        assert_eq!(location.address().hostname(), Some("private.test"));
        let port = location.port();
        Box::pin(async move { Ok(vec![([192, 0, 2, 1], port).into()]) })
    }
}

async fn cached_proxy() -> (Connector, tokio::sync::mpsc::Receiver<H2Request>) {
    let (mut client, _) = http2_tests::setup(true).await;
    client.config.network = H2Proxy;
    let (io, peer, _goaway) = h2_pair(true);
    let udp = ConnectUdpH2Client::new(io, udp_proxy::default_template("proxy.test"), vec![], false)
        .await
        .unwrap();
    let tcp = udp.tcp_client(TcpProxyMode::ClassicConnect);
    client.session.get_mut().proxy = Some(Arc::new(ProxyClient::H2Udp(udp, Some(tcp))));
    (client, peer)
}

#[tokio::test(start_paused = true)]
async fn private_and_public_tcp_and_udp_targets_on_the_wire() {
    let (client, mut peer) = cached_proxy().await;
    let resolver: Arc<dyn Resolver> = Arc::new(Local);
    let pinned = "192.0.2.2:443".parse().unwrap();
    for (location, expected) in [
        (target("private.test", 443).into(), "192.0.2.1"),
        (target("public.test", 443).into(), "public.test"),
        (
            ResolvedLocation::with_resolved(target("private.test", 443), pinned),
            "192.0.2.2",
        ),
        (
            ResolvedLocation::with_resolved(target("public.test", 443), pinned),
            "public.test",
        ),
    ] {
        let (tcp, _stream) = tokio::join!(client.connect(&resolver, &location), async {
            let req = peer.recv().await.unwrap();
            assert_eq!(
                req.0.uri().authority().unwrap().as_str(),
                format!("{expected}:443")
            );
            h2_ok(req)
        });
        tcp.unwrap();
        let (udp, _stream) = tokio::join!(
            client.connect_udp_bidirectional(&resolver, location),
            async {
                let req = peer.recv().await.unwrap();
                assert_eq!(
                    req.0.uri().path(),
                    format!("/.well-known/masque/udp/{expected}/443/")
                );
                h2_ok(req)
            }
        );
        udp.unwrap();
    }
}

#[tokio::test]
async fn refused_targets_fail_before_session_setup_even_when_pinned() {
    let (mut client, _peer) = http2_tests::setup(true).await;
    let resolver: Arc<dyn Resolver> = Arc::new(Local);
    let location = ResolvedLocation::with_resolved(
        target("refused.test", 443),
        "192.0.2.2:443".parse().unwrap(),
    );
    // A session attempt would return WouldBlock instead of the policy error.
    client.session.get_mut().retry_after =
        Some(tokio::time::Instant::now() + Duration::from_secs(60));
    for network in [
        ConnectTcp,
        ConnectUdp,
        H2ConnectTcp,
        H2ConnectUdp,
        H2Proxy,
        H3Proxy,
    ] {
        client.config.network = network;
        if !matches!(network, ConnectUdp | H2ConnectUdp) {
            let err = client.connect(&resolver, &location).await.err().unwrap();
            assert_eq!(err.kind(), io::ErrorKind::PermissionDenied, "{network:?}");
        }
        if network.supports_udp() {
            let err = client
                .connect_udp_bidirectional(&resolver, location.clone())
                .await
                .err()
                .unwrap();
            assert_eq!(err.kind(), io::ErrorKind::PermissionDenied, "{network:?}");
        }
    }
}

#[tokio::test(start_paused = true)]
async fn first_masque_hop_resolves_private_next_proxy() {
    let (client, mut peer) = cached_proxy().await;
    let resolver: Arc<dyn Resolver> = Arc::new(Local);
    let next = test_support::from_json(serde_json::json!({
        "address": "private.test:8443",
        "protocol": {"type":"socks5"}
    }))
    .unwrap();
    let proxy = create_proxy_connector(next, resolver.clone())
        .unwrap()
        .unwrap();
    let chain = ClientProxyChain::new(
        vec![InitialHopEntry::Masque(Arc::new(client))],
        vec![vec![proxy]],
    );
    tokio::select! {
        req = peer.recv() => {
            let (request, _) = req.unwrap();
            assert_eq!(request.uri().authority().unwrap(), "192.0.2.1:8443");
        }
        _ = chain.connect_tcp(target("public.test", 443).into(), &resolver) => panic!("no CONNECT"),
    }
}

#[tokio::test(start_paused = true)]
async fn waiting_for_a_proxy_session_does_not_spend_connect_timeout() {
    let (client, _peer) = cached_proxy().await;
    let budget = client.setup_timeout();
    let session = client.session.lock().await;
    let (result, ()) = tokio::join!(
        client.proxy_connect(|_| async {
            tokio::time::sleep(budget / 2).await;
            Ok(())
        }),
        async {
            tokio::time::sleep(budget * 2).await;
            drop(session);
        },
    );
    result.unwrap();
    let err = client
        .proxy_connect::<(), _>(|_| std::future::pending())
        .await
        .unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::TimedOut);
}

#[tokio::test(start_paused = true)]
async fn rotation_backoff_never_reuses_an_expired_session_for_new_flows() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let (mut client, mut peer) = cached_proxy().await;
    client.config.connection_rotation_secs = Some(60);
    client.session.get_mut().created = Some(tokio::time::Instant::now());
    let location = target("public.test", 443).into();
    let (stream, mut remote) = tokio::join!(client.connect(&client.outer, &location), async {
        h2_ok(peer.recv().await.unwrap())
    });
    let mut stream = stream.unwrap();

    tokio::time::advance(Duration::from_secs(60)).await;
    // Fail replacement deterministically with an unprepared carrier.
    client.carrier = Some(Default::default());
    for kind in [io::ErrorKind::NotConnected, io::ErrorKind::WouldBlock] {
        let err = client.proxy_client().await.err().unwrap();
        assert_eq!(err.kind(), kind);
    }
    remote.write_all(b"ok").await.unwrap();
    let mut data = [0; 2];
    stream.read_exact(&mut data).await.unwrap();
    assert_eq!(&data, b"ok");
}
