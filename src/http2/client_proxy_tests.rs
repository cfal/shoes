use super::*;
use shoes_test_support::HANG_LIMIT;
use tokio::io::AsyncReadExt;

#[test]
fn version_defaults_and_alpn_are_explicit() {
    for (json, expected) in [
        (r#"{"type":"http"}"#, HttpVersion::H1),
        (r#"{"type":"http","http_version":"h1"}"#, HttpVersion::H1),
        (r#"{"type":"http","http_version":"h2"}"#, HttpVersion::H2),
    ] {
        let crate::config::ClientProxyConfig::Http { http_version, .. } =
            serde_json::from_str(json).unwrap()
        else {
            panic!()
        };
        assert_eq!(http_version, expected);
    }
    assert!(
        serde_json::from_str::<crate::config::ClientProxyConfig>(
            r#"{"type":"http","http_version":"h3"}"#
        )
        .is_err()
    );
    for version in [HttpVersion::H1, HttpVersion::H2] {
        let handler = HttpTcpClientHandler::new(None, None, version);
        for alpn in [
            None,
            Some(&b"http/1.1"[..]),
            Some(&b"h2"[..]),
            Some(&b"h3"[..]),
        ] {
            assert_eq!(
                handler.validate_alpn(alpn).is_ok(),
                match version {
                    HttpVersion::H1 => true,
                    HttpVersion::H2 => alpn == Some(b"h2"),
                }
            );
        }
    }
}

#[tokio::test]
async fn warm_tunnels_share_a_carrier_and_rejection_does_not_replay_or_truncate() {
    tokio::time::timeout(HANG_LIMIT, async {
        let (client, peer) = tokio::io::duplex(8192);
        let server = tokio::spawn(async move {
            let mut connection = h2::server::handshake(peer).await.unwrap();
            let mut tasks = tokio::task::JoinSet::new();
            let mut count = 0;
            loop {
                tokio::select! {
                    incoming = connection.accept() => {
                        let Some(Ok((request, mut respond))) = incoming else { break };
                        count += 1;
                        assert_eq!(request.headers()["proxy-authorization"], "Basic dXNlcjpwYXNz");
                        if request.uri().authority().unwrap() == "reject.test:443" {
                            respond.send_response(http::Response::builder().status(403).body(()).unwrap(), true).unwrap();
                            continue;
                        }
                        assert_eq!(request.uri().authority().unwrap(), "example.com:443");
                        let send = respond.send_response(http::Response::new(()), false).unwrap();
                        tasks.spawn(async move {
                            let mut stream = crate::http2::stream::H2MultiStream::new(send, request.into_body());
                            let mut data = Vec::new();
                            stream.read_to_end(&mut data).await.unwrap();
                            stream.write_all(&data).await.unwrap();
                            stream.shutdown().await.unwrap();
                        });
                    }
                    _ = tasks.join_next(), if !tasks.is_empty() => {}
                }
            }
            count
        });
        let handler = HttpTcpClientHandler::new(Some(("user".into(), "pass".into())), None, HttpVersion::H2);
        let target: ResolvedLocation = NetLocation::from_str("example.com:443", None).unwrap().into();
        assert!(probe(&handler, &target, 1).await.unwrap().is_none());
        let mut first = handler.connect_client_tcp(transport(1,Some(client)), target.clone()).await.unwrap().client_stream;
        let mut second = probe(&handler, &target, 1).await.unwrap().unwrap().client_stream;
        let rejected = NetLocation::from_str("reject.test:443", None).unwrap().into();
        assert!(probe(&handler, &rejected, 1).await.err().unwrap().to_string().contains("403"));
        drop(handler);
        for stream in [&mut first, &mut second] {
            stream.write_all(b"tail").await.unwrap();
            stream.shutdown().await.unwrap();
            let mut response = Vec::new();
            stream.read_to_end(&mut response).await.unwrap();
            assert_eq!(response, b"tail");
        }
        drop((first, second));
        assert_eq!(server.await.unwrap(), 3);
    }).await.unwrap();
}

#[tokio::test]
async fn hostname_resolution_is_shared_by_cold_and_warm_opens() {
    #[derive(Debug)]
    struct Resolver;
    impl crate::resolver::Resolver for Resolver {
        fn resolve_location(
            &self,
            _: &NetLocation,
        ) -> std::pin::Pin<
            Box<
                dyn std::future::Future<Output = std::io::Result<Vec<std::net::SocketAddr>>> + Send,
            >,
        > {
            Box::pin(async { Ok(vec!["127.0.0.1:8443".parse().unwrap()]) })
        }
    }
    let handler = HttpTcpClientHandler::new(None, Some(Arc::new(Resolver)), HttpVersion::H2);
    let location = NetLocation::from_str("example.com:8443", None).unwrap();
    assert_eq!(
        handler
            .connect_location(&location.into())
            .await
            .unwrap()
            .to_string(),
        "127.0.0.1:8443"
    );
}

pub(crate) fn goaware_marker_carrier(
    limit: u32,
    marker: u8,
    goaway: Arc<tokio::sync::Notify>,
) -> (tokio::io::DuplexStream, tokio::task::JoinHandle<()>) {
    marker_carrier_inner(limit, marker, false, Some(goaway))
}

pub(crate) fn marker_carrier(
    limit: u32,
    marker: u8,
    goaway: bool,
) -> (tokio::io::DuplexStream, tokio::task::JoinHandle<()>) {
    marker_carrier_inner(limit, marker, goaway, None)
}

fn marker_carrier_inner(
    limit: u32,
    marker: u8,
    goaway: bool,
    trigger: Option<Arc<tokio::sync::Notify>>,
) -> (tokio::io::DuplexStream, tokio::task::JoinHandle<()>) {
    let (client, peer) = tokio::io::duplex(8192);
    let server = tokio::spawn(async move {
        let mut connection = h2::server::Builder::new()
            .max_concurrent_streams(limit)
            .handshake(peer)
            .await
            .unwrap();
        let mut tasks = tokio::task::JoinSet::new();
        loop {
            tokio::select! {
                incoming = connection.accept() => {
                    let Some(Ok((request, mut respond))) = incoming else { break };
                    if request.uri().authority().unwrap() == "reset.test:443" {
                        respond.send_reset(h2::Reason::REFUSED_STREAM);
                        continue;
                    }
                    let status = match request.uri().host().unwrap() {
                        "created.test" => 201,
                        "no-content.test" => 204,
                        "other-success.test" => 299,
                        _ => 200,
                    };
                    let send = respond.send_response(http::Response::builder().status(status).body(()).unwrap(), false).unwrap();
                    tasks.spawn(async move {
                        let mut stream = crate::http2::stream::H2MultiStream::new(send, request.into_body());
                        stream.write_all(&[marker]).await.unwrap();
                        let _ = stream.read_to_end(&mut Vec::new()).await;
                        let _ = stream.shutdown().await;
                    });
                    if goaway { connection.graceful_shutdown(); }
                }
                _ = async {
                    if let Some(trigger) = &trigger {
                        trigger.notified().await;
                    } else {
                        std::future::pending::<()>().await;
                    }
                } => connection.graceful_shutdown(),
                _ = tasks.join_next(), if !tasks.is_empty() => {}
            }
        }
    });
    (client, server)
}

#[tokio::test]
async fn cold_opens_always_use_the_supplied_route() {
    tokio::time::timeout(HANG_LIMIT, async {
        let handler = HttpTcpClientHandler::new(None, None, HttpVersion::H2);
        let target: ResolvedLocation = NetLocation::from_str("example.com:443", None)
            .unwrap()
            .into();
        let mut streams = Vec::new();
        let mut servers = Vec::new();
        for marker in b"ABAB" {
            let (client, server) = marker_carrier(10, *marker, false);
            let mut stream = handler
                .setup_client_tcp_stream(Box::new(client), target.clone())
                .await
                .unwrap()
                .client_stream;
            assert_eq!(stream.read_u8().await.unwrap(), *marker);
            streams.push(stream);
            servers.push(server);
        }
        for server in servers {
            server.abort();
            let _ = server.await;
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn cold_only_handler_releases_the_carrier_after_its_tunnel() {
    tokio::time::timeout(HANG_LIMIT, async {
        let handler = HttpTcpClientHandler::new(None, None, HttpVersion::H2);
        let target = NetLocation::from_str("example.com:443", None)
            .unwrap()
            .into();
        let (client, server) = marker_carrier(10, b'A', false);
        let mut stream = handler
            .setup_client_tcp_stream(Box::new(client), target)
            .await
            .unwrap()
            .client_stream;
        assert_eq!(stream.read_u8().await.unwrap(), b'A');
        stream.shutdown().await.unwrap();
        assert_eq!(stream.read(&mut [0]).await.unwrap(), 0);
        drop(stream);
        server.await.unwrap();
        drop(handler);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn every_success_status_establishes_cold_and_warm_connect_tunnels() {
    for host in ["created.test", "no-content.test", "other-success.test"] {
        let (client, server) = marker_carrier(10, b'A', false);
        let handler = HttpTcpClientHandler::new(None, None, HttpVersion::H2);
        let target: ResolvedLocation = NetLocation::from_str(&format!("{host}:443"), None)
            .unwrap()
            .into();
        assert!(probe(&handler, &target, 1).await.unwrap().is_none());
        let mut cold = handler
            .connect_client_tcp(transport(1, Some(client)), target.clone())
            .await
            .unwrap()
            .client_stream;
        let mut warm = probe(&handler, &target, 1)
            .await
            .unwrap()
            .unwrap()
            .client_stream;
        for stream in [&mut cold, &mut warm] {
            assert_eq!(stream.read_u8().await.unwrap(), b'A');
            stream.shutdown().await.unwrap();
            assert_eq!(stream.read(&mut [0]).await.unwrap(), 0);
        }
        server.abort();
        let _ = server.await;
    }
}

#[tokio::test]
async fn refused_stream_does_not_retire_or_replay_the_carrier() {
    let (client, server) = marker_carrier(10, b'A', false);
    let handler = HttpTcpClientHandler::new(None, None, HttpVersion::H2);
    let target: ResolvedLocation = NetLocation::from_str("example.com:443", None)
        .unwrap()
        .into();
    assert!(probe(&handler, &target, 1).await.unwrap().is_none());
    let first = handler
        .connect_client_tcp(transport(1, Some(client)), target.clone())
        .await
        .unwrap();
    let generation = handler.sessions.get(0);
    let rejected = NetLocation::from_str("reset.test:443", None)
        .unwrap()
        .into();
    assert!(probe(&handler, &rejected, 1).await.is_err());
    assert!(handler.sessions.get(0).same_generation(&generation));
    let mut second = probe(&handler, &target, 1)
        .await
        .unwrap()
        .unwrap()
        .client_stream;
    assert_eq!(second.read_u8().await.unwrap(), b'A');
    drop((first, second));
    server.abort();
    let _ = server.await;
}

#[derive(Debug)]
struct Route(crate::tcp::carrier_dialer::RouteKey);

#[async_trait]
impl crate::tcp::carrier_dialer::CarrierDialer for Route {
    fn route_key(&self) -> &crate::tcp::carrier_dialer::RouteKey {
        &self.0
    }
    async fn open_stream(&self) -> std::io::Result<Box<dyn AsyncStream>> {
        unreachable!()
    }
}

pub(crate) fn transport(
    id: usize,
    stream: Option<tokio::io::DuplexStream>,
) -> crate::tcp::tcp_handler::ClientTransport<'static> {
    crate::tcp::tcp_handler::ClientTransport {
        route: Arc::new(Route(crate::tcp::carrier_dialer::RouteKey(vec![id]))),
        open: Box::pin(async move {
            stream
                .map(|s| Box::new(s) as Box<dyn AsyncStream>)
                .ok_or_else(|| std::io::Error::other("cold dial"))
        }),
    }
}

pub(crate) async fn probe(
    handler: &dyn TcpClientHandler,
    target: &ResolvedLocation,
    route: usize,
) -> std::io::Result<Option<TcpClientSetupResult>> {
    match handler
        .connect_client_tcp(transport(route, None), target.clone())
        .await
    {
        Err(e) if e.to_string() == "cold dial" => Ok(None),
        result => result.map(Some),
    }
}
