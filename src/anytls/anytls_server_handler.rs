//! AnyTLS Server Handler
//!
//! Implements TcpServerHandler for AnyTLS protocol.
//! This handler:
//! 1. Authenticates clients via SHA256(password)
//! 2. Creates an AnyTlsSession with all routing dependencies
//! 3. Runs the session which handles streams internally

use async_trait::async_trait;
use std::collections::{HashMap, HashSet};
use std::sync::Arc;
#[cfg(test)]
use tokio::io::AsyncWriteExt;

use crate::address::NetLocation;
use crate::anytls::anytls_padding::PaddingFactory;
use crate::anytls::anytls_server_session::AnyTlsSession;
use crate::async_stream::AsyncStream;
use crate::client_proxy_selector::ClientProxySelector;
use crate::resolver::Resolver;
use crate::stream_reader::StreamReader;
use crate::tcp::tcp_handler::{TcpServerHandler, TcpServerSetupResult};
use aws_lc_rs::digest::{SHA256, digest};

/// AnyTLS server handler implementing TcpServerHandler
///
/// This handler receives a post-TLS stream and handles AnyTLS protocol.
/// It authenticates the client, creates a session with routing dependencies,
/// and runs the session which handles all streams internally.
pub struct AnyTlsServerHandler {
    /// Authenticated users (password_hash -> user name)
    users: HashMap<[u8; 32], String>,
    /// 8-byte prefixes of all user password hashes for quick fallback.
    /// If incoming data doesn't match any prefix, we can fallback immediately
    /// without waiting for the full 32-byte hash.
    hash_prefixes: HashSet<[u8; 8]>,
    /// Padding factory for traffic obfuscation
    padding: Arc<PaddingFactory>,
    /// Resolver for destination addresses
    resolver: Arc<dyn Resolver>,
    /// Proxy provider for routing decisions
    proxy_provider: Arc<ClientProxySelector>,
    /// UDP enabled for UoT support
    udp_enabled: bool,
    /// Fallback destination for failed authentication
    fallback: Option<NetLocation>,
}

impl std::fmt::Debug for AnyTlsServerHandler {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AnyTlsServerHandler")
            .field("udp_enabled", &self.udp_enabled)
            .field("fallback", &self.fallback)
            .field("users", &"<redacted>")
            .field("hash_prefixes", &"<redacted>")
            .finish_non_exhaustive()
    }
}

impl AnyTlsServerHandler {
    /// Create a new AnyTLS server handler.
    ///
    /// # Arguments
    /// * `users` - Vec of (name, password) tuples for authentication
    /// * `padding` - Padding factory for traffic obfuscation
    /// * `resolver` - DNS resolver for destination addresses
    /// * `proxy_provider` - Proxy selector for routing decisions
    /// * `udp_enabled` - Whether UDP-over-TCP is enabled
    /// * `fallback` - Optional fallback destination for failed auth
    pub fn new(
        users: Vec<(String, String)>,
        padding: Arc<PaddingFactory>,
        resolver: Arc<dyn Resolver>,
        proxy_provider: Arc<ClientProxySelector>,
        udp_enabled: bool,
        fallback: Option<NetLocation>,
    ) -> Self {
        // Build hash -> name map and collect prefixes
        let mut user_map = HashMap::with_capacity(users.len());
        let mut hash_prefixes = HashSet::with_capacity(users.len());

        for (name, password) in users {
            let hash_result = digest(&SHA256, password.as_bytes());
            let mut password_hash = [0u8; 32];
            password_hash.copy_from_slice(hash_result.as_ref());

            // Extract 8-byte prefix for quick fallback lookup
            let prefix: [u8; 8] = password_hash[..8].try_into().unwrap();
            hash_prefixes.insert(prefix);

            user_map.insert(password_hash, name);
        }

        Self {
            users: user_map,
            hash_prefixes,
            padding,
            resolver,
            proxy_provider,
            udp_enabled,
            fallback,
        }
    }
}

#[async_trait]
impl TcpServerHandler for AnyTlsServerHandler {
    async fn setup_server_stream(
        &self,
        mut server_stream: Box<dyn AsyncStream>,
    ) -> std::io::Result<TcpServerSetupResult> {
        // Use StreamReader to peek at auth header without consuming
        let mut reader = StreamReader::new();

        // First, peek at the 8-byte prefix for quick fallback.
        // This allows us to reject non-AnyTLS traffic (e.g., small HTTP requests)
        // without hanging waiting for the full 32-byte hash.
        //
        // Timing side-channel note: This creates a timing difference between prefix
        // match and mismatch, but is not exploitable since enumerating 2^64 prefixes
        // is infeasible, and discovering a valid prefix doesn't help recover the
        // password or the remaining 24 bytes of the SHA256 hash.
        let prefix_data = reader.peek_slice(&mut server_stream, 8).await?;

        if !self.hash_prefixes.contains(prefix_data) {
            log::debug!("AnyTLS quick fallback: 8-byte prefix doesn't match any user");
            if let Some(ref fallback) = self.fallback {
                return self.fallback_to_dest(server_stream, reader, fallback).await;
            }
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "authentication failed (prefix mismatch)",
            ));
        }

        // Prefix matches - now read the full 32-byte hash
        let auth_data = reader.peek_slice(&mut server_stream, 32).await?;

        let user_name = match self.users.get(auth_data) {
            Some(name) => {
                log::debug!("AnyTLS user authenticated: {}", name);
                // Auth succeeded - consume the header bytes
                reader.consume(32);
                name.clone()
            }
            None => {
                log::debug!("AnyTLS authentication failed: unknown password");
                // If fallback is configured, forward the connection there
                if let Some(ref fallback) = self.fallback {
                    return self.fallback_to_dest(server_stream, reader, fallback).await;
                }
                return Err(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    "authentication failed",
                ));
            }
        };

        let mut padding_len = reader.read_u16_be(&mut server_stream).await? as usize;

        // Skip padding bytes (consume them from the reader)
        while padding_len > 0 {
            let chunk = padding_len.min(8192);
            reader.read_slice(&mut *server_stream, chunk).await?;
            padding_len -= chunk;
        }

        // Get any remaining unparsed data that may have been buffered
        let initial_data = reader.unparsed_data_owned();

        // Create session with all dependencies for internal stream handling
        let session = AnyTlsSession::new_server_with_initial_data(
            server_stream,
            Arc::clone(&self.padding),
            Arc::clone(&self.resolver),
            Arc::clone(&self.proxy_provider),
            self.udp_enabled,
            user_name,
            initial_data,
        );

        // Keep the session outside the handshake timeout, but owned by the caller.
        Ok(TcpServerSetupResult::Session(Box::pin(async move {
            if let Err(e) = session.run().await {
                log::debug!("AnyTLS session ended: {}", e);
            }
        })))
    }
}

impl AnyTlsServerHandler {
    async fn fallback_to_dest(
        &self,
        client_stream: Box<dyn AsyncStream>,
        reader: StreamReader,
        fallback: &NetLocation,
    ) -> std::io::Result<TcpServerSetupResult> {
        crate::fallback::relay(
            client_stream,
            fallback,
            &self.resolver,
            crate::fallback::Route::Direct("AnyTLS"),
            &[reader.unparsed_data()],
        )
        .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::address::Address;
    use crate::resolver::NativeResolver;
    use std::io::ErrorKind;
    use std::time::Duration;
    use tokio::io::AsyncReadExt;

    fn compute_password_hash(password: &str) -> [u8; 32] {
        let hash_result = digest(&SHA256, password.as_bytes());
        let mut hash = [0u8; 32];
        hash.copy_from_slice(hash_result.as_ref());
        hash
    }

    fn handler(fallback: Option<NetLocation>) -> AnyTlsServerHandler {
        AnyTlsServerHandler::new(
            vec![("alice".into(), "secret123".into())],
            PaddingFactory::default_factory(),
            Arc::new(NativeResolver::new()),
            Arc::new(ClientProxySelector::new(Vec::new())),
            false,
            fallback,
        )
    }

    #[tokio::test]
    async fn invalid_credentials_are_rejected_at_both_authentication_stages() {
        for corrupt_index in [0, 8] {
            let mut auth = compute_password_hash("secret123");
            auth[corrupt_index] ^= 1;
            let (io, mut peer) = tokio::io::duplex(1024);
            let offered = if corrupt_index == 0 { 8 } else { 32 };
            peer.write_all(&auth[..offered]).await.unwrap();
            let error = tokio::time::timeout(
                Duration::from_secs(2),
                handler(None).setup_server_stream(Box::new(io)),
            )
            .await
            .expect("authentication waited for more bytes")
            .err()
            .expect("invalid credentials created a session");
            assert_eq!(error.kind(), ErrorKind::PermissionDenied);
        }
    }

    #[tokio::test]
    async fn complete_authentication_and_padding_are_required_for_a_session() {
        let mut auth = compute_password_hash("secret123").to_vec();
        auth.extend_from_slice(&[0, 3, 1, 2, 3]);
        for len in 0..auth.len() {
            let (io, mut peer) = tokio::io::duplex(1024);
            peer.write_all(&auth[..len]).await.unwrap();
            peer.shutdown().await.unwrap();
            let error = handler(None)
                .setup_server_stream(Box::new(io))
                .await
                .err()
                .expect("truncated authentication created a session");
            assert_eq!(error.kind(), ErrorKind::ConnectionAborted, "len={len}");
        }

        let (io, mut peer) = tokio::io::duplex(1024);
        peer.write_all(&auth).await.unwrap();
        let result = tokio::time::timeout(
            Duration::from_secs(2),
            handler(None).setup_server_stream(Box::new(io)),
        )
        .await
        .expect("complete authentication stalled")
        .unwrap();
        let TcpServerSetupResult::Session(session) = result else {
            panic!("valid credentials did not create a session");
        };
        drop(session);
        let read = tokio::time::timeout(Duration::from_secs(2), peer.read(&mut [0; 1]))
            .await
            .expect("unpolled session retained the stream");
        assert_eq!(read.unwrap(), 0);
    }

    #[tokio::test]
    async fn fallback_preserves_bytes_and_session_owns_both_connections() {
        for corrupt_index in [0, 8] {
            for start_session in [false, true] {
                tokio::time::timeout(Duration::from_secs(2), async {
                    let listener = tokio::net::TcpListener::bind("0.0.0.0:0").await.unwrap();
                    let fallback = NetLocation::new(
                        Address::Ipv4(std::net::Ipv4Addr::LOCALHOST),
                        listener.local_addr().unwrap().port(),
                    );
                    let mut flight = compute_password_hash("secret123").to_vec();
                    flight[corrupt_index] ^= 1;
                    flight.extend_from_slice(b"buffered");
                    let (io, mut peer) = tokio::io::duplex(1024);
                    peer.write_all(&flight).await.unwrap();
                    let result = handler(Some(fallback))
                        .setup_server_stream(Box::new(io))
                        .await
                        .unwrap();
                    let TcpServerSetupResult::Session(mut session) = result else {
                        panic!("expected fallback session");
                    };
                    let (mut remote, _) = listener.accept().await.unwrap();
                    let mut received = vec![0; flight.len()];
                    remote.read_exact(&mut received).await.unwrap();
                    assert_eq!(received, flight);

                    if start_session {
                        let exchange = async {
                            peer.write_all(b"live").await.unwrap();
                            let mut received = [0; 4];
                            remote.read_exact(&mut received).await.unwrap();
                            assert_eq!(&received, b"live");
                            remote.write_all(b"back").await.unwrap();
                            peer.read_exact(&mut received).await.unwrap();
                            assert_eq!(&received, b"back");
                        };
                        tokio::select! {
                            () = &mut session => panic!("fallback ended before the exchange"),
                            () = exchange => {},
                        }
                    }
                    drop(session);
                    assert_eq!(peer.read(&mut [0; 1]).await.unwrap(), 0);
                    assert_eq!(remote.read(&mut [0; 1]).await.unwrap(), 0);
                })
                .await
                .unwrap_or_else(|_| {
                    panic!("corrupt_index={corrupt_index}, running={start_session}")
                });
            }
        }
    }

    #[tokio::test]
    async fn authentication_accepts_full_u16_padding_with_fragmented_input() {
        tokio::time::timeout(Duration::from_secs(5), async {
            let (io, mut peer) = tokio::io::duplex(127);
            let sending = tokio::spawn(async move {
                peer.write_all(&compute_password_hash("secret123"))
                    .await
                    .unwrap();
                peer.write_all(&u16::MAX.to_be_bytes()).await.unwrap();
                peer.write_all(&vec![0; u16::MAX as usize]).await.unwrap();
                peer
            });
            let result = handler(None)
                .setup_server_stream(Box::new(io))
                .await
                .unwrap();
            assert!(matches!(result, TcpServerSetupResult::Session(_)));
            drop(result);
            let mut peer = sending.await.unwrap();
            assert_eq!(peer.read(&mut [0; 1]).await.unwrap(), 0);
        })
        .await
        .unwrap();
    }
}

#[cfg(test)]
mod decoy_tests {
    use super::*;
    use crate::address::Address;
    use crate::vless::vless_server_handler::VlessTcpServerHandler;
    use std::net::SocketAddr;
    use tokio::io::AsyncReadExt;
    use tokio::net::TcpSocket;
    use tokio::time::{Duration, timeout};

    #[derive(Debug)]
    struct Candidates(Vec<SocketAddr>);
    impl Resolver for Candidates {
        fn resolve_location(&self, _: &NetLocation) -> crate::resolver::ResolveFuture {
            Box::pin(std::future::ready(Ok(self.0.clone())))
        }
    }

    const FLIGHT: &[u8] = b"invalid authentication";

    fn decoy_handler(
        vless: bool,
        resolver: &Arc<dyn Resolver>,
    ) -> std::io::Result<Arc<dyn TcpServerHandler>> {
        let fallback = Some(NetLocation::new(
            Address::Hostname("decoy.test".into()),
            443,
        ));
        let selector = Arc::new(ClientProxySelector::new(Vec::new()));
        let handler: Arc<dyn TcpServerHandler> = if vless {
            Arc::new(VlessTcpServerHandler::new(
                "12345678-1234-4234-8234-123456789abc",
                false,
                selector,
                resolver.clone(),
                fallback,
                None,
                false,
            )?)
        } else {
            Arc::new(AnyTlsServerHandler::new(
                vec![("alice".into(), "secret".into())],
                PaddingFactory::default_factory(),
                resolver.clone(),
                selector,
                false,
                fallback,
            ))
        };
        Ok(handler)
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn fallback_splices_after_prefix_and_keeps_reverse_half_open() {
        timeout(Duration::from_secs(5), async {
            for vless in [true, false] {
                let inbound = bound().listen(1).unwrap();
                let outbound = bound().listen(1).unwrap();
                let resolver: Arc<dyn Resolver> =
                    Arc::new(Candidates(vec![outbound.local_addr().unwrap()]));
                let handler = decoy_handler(vless, &resolver).unwrap();
                let mut peer = tokio::net::TcpStream::connect(inbound.local_addr().unwrap())
                    .await
                    .unwrap();
                let server = inbound.accept().await.unwrap().0;
                peer.write_all(FLIGHT).await.unwrap();
                let TcpServerSetupResult::Session(session) =
                    handler.setup_server_stream(Box::new(server)).await.unwrap()
                else {
                    panic!("expected fallback session");
                };
                let mut target = outbound.accept().await.unwrap().0;
                let mut prefix = [0; FLIGHT.len()];
                target.read_exact(&mut prefix[..1]).await.unwrap();
                let task = tokio::spawn(session);
                target.read_exact(&mut prefix[1..]).await.unwrap();
                assert_eq!(&prefix[..], FLIGHT);

                // Exceeds the buffered read that precedes splice.
                let payload = vec![42; 128 * 1024];
                crate::splice::TEST_SPLICED_BYTES.set(0);
                let mut received = Vec::new();
                tokio::try_join!(
                    async {
                        peer.write_all(&payload).await?;
                        peer.shutdown().await
                    },
                    target.read_to_end(&mut received)
                )
                .unwrap();
                assert!(received == payload);
                assert!(crate::splice::TEST_SPLICED_BYTES.get() > 0, "vless={vless}");
                target.write_all(b"reply").await.unwrap();
                target.shutdown().await.unwrap();
                received.clear();
                peer.read_to_end(&mut received).await.unwrap();
                assert_eq!(received, b"reply");
                task.await.unwrap();
            }
        })
        .await
        .unwrap();
    }

    async fn setup(
        vless: bool,
        addresses: Vec<SocketAddr>,
        limit: Duration,
    ) -> std::io::Result<()> {
        let resolver: Arc<dyn Resolver> = Arc::new(Candidates(addresses));
        let handler = decoy_handler(vless, &resolver)?;
        let (io, mut peer) = tokio::io::duplex(128);
        peer.write_all(FLIGHT).await?;
        peer.shutdown().await?;
        crate::tcp::tcp_server::process_stream_with_permit(
            io,
            handler,
            resolver,
            crate::resources::try_stream().unwrap(),
            limit,
        )
        .await
    }

    fn bound() -> TcpSocket {
        let socket = TcpSocket::new_v4().unwrap();
        socket.bind("127.0.0.1:0".parse().unwrap()).unwrap();
        socket
    }

    async fn winner(other: SocketAddr, first: bool) {
        for vless in [true, false] {
            let listener = bound().listen(1).unwrap();
            let winner = listener.local_addr().unwrap();
            let addresses = if first {
                vec![winner, other]
            } else {
                vec![other, winner]
            };
            let receive = async {
                let (mut stream, _) = listener.accept().await?;
                stream.shutdown().await?;
                let mut bytes = Vec::new();
                stream.read_to_end(&mut bytes).await?;
                assert_eq!(bytes, FLIGHT);
                Ok::<_, std::io::Error>(())
            };
            timeout(Duration::from_secs(4), async {
                tokio::try_join!(setup(vless, addresses, Duration::from_secs(2)), receive)
            })
            .await
            .unwrap()
            .unwrap();
        }
    }

    #[tokio::test]
    async fn refused_then_connected() {
        let refused = bound();
        winner(refused.local_addr().unwrap(), false).await;
    }

    #[tokio::test]
    async fn only_first_reachable_candidate_receives_bytes() {
        let second = bound().listen(2).unwrap();
        winner(second.local_addr().unwrap(), true).await;
        while let Ok(connection) = timeout(Duration::from_millis(100), second.accept()).await {
            let (mut stream, _) = connection.unwrap();
            let mut byte = [0];
            let count = timeout(Duration::from_secs(2), stream.read(&mut byte))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(count, 0);
        }
    }

    #[tokio::test]
    async fn all_refused() {
        let sockets = [bound(), bound()];
        for vless in [true, false] {
            let addresses = sockets.iter().map(|s| s.local_addr().unwrap()).collect();
            let error = setup(vless, addresses, Duration::from_secs(3))
                .await
                .unwrap_err();
            assert_eq!(error.kind(), std::io::ErrorKind::ConnectionRefused);
        }
    }

    #[cfg(target_os = "linux")]
    async fn stalled() -> (tokio::net::TcpListener, tokio::net::TcpStream) {
        // Fills Linux's single accept slot at backlog zero so further SYNs wait.
        let listener = bound().listen(0).unwrap();
        let filler = tokio::net::TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        (listener, filler)
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn stalled_then_connected() {
        let first = stalled().await;
        winner(first.0.local_addr().unwrap(), false).await;
    }

    #[tokio::test(start_paused = true)]
    async fn stalled_candidates_share_setup_deadline() {
        #[derive(Debug, Default)]
        struct PendingCandidates(std::sync::atomic::AtomicUsize);
        use std::sync::atomic::Ordering;

        #[async_trait]
        impl TcpServerHandler for PendingCandidates {
            async fn setup_server_stream(
                &self,
                _: Box<dyn AsyncStream>,
            ) -> std::io::Result<TcpServerSetupResult> {
                let addresses = vec![
                    SocketAddr::from(([127, 0, 0, 1], 1)),
                    SocketAddr::from(([127, 0, 0, 1], 2)),
                ];
                crate::tcp_factory::socket_connector_impl::connect_tcp_candidates(addresses, |_| {
                    self.0.fetch_add(1, Ordering::SeqCst);
                    Ok(std::future::pending())
                })
                .await
            }
        }

        let handler = Arc::new(PendingCandidates::default());
        let (io, _peer) = tokio::io::duplex(128);
        let start = tokio::time::Instant::now();
        let limit = Duration::from_secs(2);
        let error = crate::tcp::tcp_server::process_stream_with_permit(
            io,
            handler.clone(),
            Arc::new(Candidates(vec![])),
            crate::resources::try_stream().unwrap(),
            limit,
        )
        .await
        .unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::TimedOut);
        assert_eq!(handler.0.load(Ordering::SeqCst), 2);
        assert_eq!(start.elapsed(), limit);
    }
}
