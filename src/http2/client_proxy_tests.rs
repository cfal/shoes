use super::*;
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

/// Starts a proxy whose tunnels send `marker` and then echo. Its task returns the number of
/// requests.
pub(crate) fn marker_carrier(
    limit: u32,
    marker: u8,
) -> (tokio::io::DuplexStream, tokio::task::JoinHandle<usize>) {
    let (client, peer) = tokio::io::duplex(8192);
    let server = tokio::spawn(async move {
        let mut connection = h2::server::Builder::new()
            .max_concurrent_streams(limit)
            .handshake(peer)
            .await
            .unwrap();
        let mut tasks = tokio::task::JoinSet::new();
        let mut requests = 0;
        loop {
            tokio::select! {
                           incoming = connection.accept() => {
                               let Some(Ok((request, mut respond))) = incoming else { break requests };
                               requests += 1;
                               let status = match request.uri().host().unwrap() {
                                   "reset.test" => {
                                       respond.send_reset(h2::Reason::REFUSED_STREAM);
                                       continue;
                                   }
                                   "reject.test" => 403,
                                   "created.test" => 201,
                                   "no-content.test" => 204,
                                   "other-success.test" => 299,
                                   _ => 200,
                               };
                               let Ok(send) = respond.send_response(http::Response::builder().status(status).body(()).unwrap(), false) else {
            // The client gave up a request that waited for room.
            continue;
            };
                               tasks.spawn(async move {
                                   let mut stream = crate::http2::stream::H2MultiStream::new(send, request.into_body());
                                   let mut data = Vec::new();
                                   let _ = stream.write_all(&[marker]).await;
                                   let _ = stream.read_to_end(&mut data).await;
                                   let _ = stream.write_all(&data).await;
                                   let _ = stream.shutdown().await;
                               });
                           }
                           _ = tasks.join_next(), if !tasks.is_empty() => {}
                       }
        }
    });
    (client, server)
}

#[tokio::test]
async fn every_success_status_establishes_cold_and_warm_connect_tunnels() {
    for host in ["created.test", "no-content.test", "other-success.test"] {
        let (client, _server) = marker_carrier(10, b'A');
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
    }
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
