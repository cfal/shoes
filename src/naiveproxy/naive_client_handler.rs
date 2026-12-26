//! NaiveProxy client handler with HTTP/2 multiplexing support.
//!
//! A bounded cache retains H2 sessions by selected prefix. Eviction leaves
//! existing tunnels alive through their session owners.

use std::io;

use async_trait::async_trait;
use base64::engine::{Engine as _, general_purpose::STANDARD as BASE64};

use crate::address::ResolvedLocation;
use crate::async_stream::AsyncStream;
use crate::http2::client::H2ClientSession;
use crate::http2::route_cache::RouteCache;
use crate::tcp::tcp_handler::{ClientTransport, TcpClientHandler, TcpClientSetupResult};

/// NaiveProxy client handler with HTTP/2 multiplexing.
///
/// Establishes HTTP/2 CONNECT tunnels with padding support, reusing H2 sessions
/// across multiple connections for efficient multiplexing.
#[derive(Clone)]
pub struct NaiveProxyTcpClientHandler {
    /// Base64-encoded credentials for Basic Auth
    auth_header: String,
    /// Enable padding
    padding_enabled: bool,
    /// Least recently used routes share their dialing and established sessions.
    sessions: RouteCache,
}

impl std::fmt::Debug for NaiveProxyTcpClientHandler {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NaiveProxyTcpClientHandler")
            .field("padding_enabled", &self.padding_enabled)
            .finish()
    }
}

impl NaiveProxyTcpClientHandler {
    pub fn new(username: &str, password: &str, padding_enabled: bool) -> Self {
        let credentials = format!("{}:{}", username, password);
        let auth_header = format!("Basic {}", BASE64.encode(&credentials));

        Self {
            auth_header,
            padding_enabled,
            sessions: RouteCache::new(None, true),
        }
    }
}

#[async_trait]
impl TcpClientHandler for NaiveProxyTcpClientHandler {
    fn has_session_pool(&self) -> bool {
        true
    }

    async fn connect_client_tcp(
        &self,
        transport: ClientTransport<'_>,
        target: ResolvedLocation,
    ) -> io::Result<TcpClientSetupResult> {
        let request = super::naive_client_session::request(
            target.location(),
            &self.auth_header,
            self.padding_enabled,
        )?;
        let (response, stream) = self.sessions.connect(transport, request).await?;
        let stream = super::naive_client_session::wrap_stream(
            response,
            stream,
            target.location(),
            self.padding_enabled,
        )?;
        Ok(TcpClientSetupResult {
            client_stream: stream,
            early_data: None,
        })
    }

    async fn setup_client_tcp_stream(
        &self,
        client_stream: Box<dyn AsyncStream>,
        remote_location: ResolvedLocation,
    ) -> io::Result<TcpClientSetupResult> {
        // A supplied stream has no route identity and must never enter the cache.
        let session = H2ClientSession::new(client_stream, None).await?;
        let request = super::naive_client_session::request(
            remote_location.location(),
            &self.auth_header,
            self.padding_enabled,
        )?;
        let (response, stream) = session.reserve().open(request).await?;
        let stream = super::naive_client_session::wrap_stream(
            response,
            stream,
            remote_location.location(),
            self.padding_enabled,
        )?;
        Ok(TcpClientSetupResult {
            client_stream: stream,
            early_data: None,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tcp::carrier_dialer::{CarrierDialer, RouteKey};
    use shoes_test_support::HANG_LIMIT;
    use std::sync::Arc;

    #[derive(Debug)]
    struct Route(RouteKey);

    #[async_trait]
    impl CarrierDialer for Route {
        fn route_key(&self) -> &RouteKey {
            &self.0
        }

        async fn open_stream(&self) -> io::Result<Box<dyn AsyncStream>> {
            panic!("test supplies the transport separately")
        }
    }

    fn transport(id: usize, stream: Option<tokio::io::DuplexStream>) -> ClientTransport<'static> {
        ClientTransport {
            route: Arc::new(Route(RouteKey(vec![id]))),
            open: Box::pin(async move {
                Ok(Box::new(stream.expect("warm acquisition must not dial"))
                    as Box<dyn AsyncStream>)
            }),
        }
    }

    fn target() -> ResolvedLocation {
        crate::address::NetLocation::from_str("example.com:443", None)
            .unwrap()
            .into()
    }

    #[tokio::test]
    async fn rejected_connect_does_not_discard_retired_tunnels_tail() {
        use bytes::Bytes;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        tokio::time::timeout(HANG_LIMIT, async {
            let handler = NaiveProxyTcpClientHandler::new("user", "pass", false);
            let (client, peer) = tokio::io::duplex(65536);
            let peer = tokio::spawn(async move {
                let mut connection = h2::server::handshake(peer).await.unwrap();
                let (request, mut respond) = connection.accept().await.unwrap().unwrap();
                let mut send = respond
                    .send_response(http::Response::new(()), false)
                    .unwrap();
                let mut receive = request.into_body();
                let read = async {
                    let warmup = receive.data().await.unwrap().unwrap();
                    assert_eq!(warmup, b"warmup"[..]);
                    receive.flow_control().release_capacity(warmup.len()).unwrap();
                    send.send_data(Bytes::new(), true).unwrap();
                    let mut tail = Vec::new();
                    while let Some(data) = receive.data().await {
                        let data = data.unwrap();
                        receive.flow_control().release_capacity(data.len()).unwrap();
                        tail.extend_from_slice(&data);
                    }
                    tail
                };
                tokio::pin!(read);
                loop {
                    tokio::select! {
                        tail = &mut read => break tail,
                        accepted = connection.accept() => match accepted {
                            Some(Ok((request, mut respond))) => {
                                match request.uri().host().unwrap() {
                                    "status.test" => {
                                        respond.send_response(http::Response::builder().status(502).body(()).unwrap(), true).unwrap();
                                    }
                                    "reset.test" => respond.send_reset(h2::Reason::REFUSED_STREAM),
                                    _ => {
                                        respond.send_response(http::Response::new(()), true).unwrap();
                                    }
                                }
                            }
                            _ => break read.await,
                        }
                    }
                }
            });
            let target = crate::address::NetLocation::from_str("example.com:443", None).unwrap();
            let mut stream = handler
                .connect_client_tcp(transport(1, Some(client)), target.clone().into())
                .await
                .unwrap()
                .client_stream;
            stream.write_all(b"warmup").await.unwrap();
            stream.read_to_end(&mut Vec::new()).await.unwrap();

            let rejected = crate::address::NetLocation::from_str("status.test:443", None)
                .unwrap()
                .into();
            assert!(
                handler
                    .connect_client_tcp(transport(1, None), rejected)
                    .await
                    .is_err()
            );
            handler
                .connect_client_tcp(transport(1, None), target.clone().into())
                .await
                .unwrap();
            let rejected = crate::address::NetLocation::from_str("reset.test:443", None)
                .unwrap()
                .into();
            assert!(
                handler
                    .connect_client_tcp(transport(1, None), rejected)
                    .await
                    .is_err()
            );
            handler
                .connect_client_tcp(transport(1, None), target.into())
                .await
                .unwrap();
            assert_eq!(handler.sessions.len(), 1);

            stream.write_all(b"FINAL-TAIL").await.unwrap();
            stream.flush().await.unwrap();
            stream.shutdown().await.unwrap();
            drop(stream);
            let tail = peer.await.unwrap();
            assert_eq!(tail, b"FINAL-TAIL");
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn context_free_setup_uses_supplied_transport_without_touching_the_cache() {
        for warm in [false, true] {
            let handler = NaiveProxyTcpClientHandler::new("user", "pass", false);
            if warm {
                let (client, server) =
                    crate::http_handler::h2_tests::marker_carrier(10, b'A', false);
                handler
                    .connect_client_tcp(transport(1, Some(client)), target())
                    .await
                    .unwrap();
                server.abort();
                let _ = server.await;
            }
            let (client, peer) = tokio::io::duplex(8192);
            let peer = tokio::spawn(async move {
                let mut connection = h2::server::handshake(peer).await.unwrap();
                let (request, mut respond) = connection.accept().await.unwrap().unwrap();
                assert_eq!(
                    request.uri().authority().unwrap().as_str(),
                    "example.com:443"
                );
                respond
                    .send_response(http::Response::new(()), true)
                    .unwrap();
                while connection.accept().await.is_some() {}
            });
            let result = tokio::time::timeout(
                HANG_LIMIT,
                handler.setup_client_tcp_stream(Box::new(client), target()),
            )
            .await
            .unwrap()
            .unwrap();
            drop(result);
            if warm {
                assert_eq!(handler.sessions.len(), 1);
            } else {
                assert!(handler.sessions.is_empty());
            }
            peer.abort();
            let _ = peer.await;
        }
    }

    #[test]
    fn test_handler_new_encodes_credentials() {
        let handler = NaiveProxyTcpClientHandler::new("user", "pass", true);
        assert_eq!(handler.auth_header, "Basic dXNlcjpwYXNz");
    }

    #[test]
    fn test_handler_new_special_chars_in_credentials() {
        let handler = NaiveProxyTcpClientHandler::new("user@domain", "p@ss:word!", false);
        assert!(handler.auth_header.starts_with("Basic "));
    }
}
