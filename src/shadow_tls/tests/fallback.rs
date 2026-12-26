use super::*;
use crate::address::Address;
use crate::client_proxy_chain::InitialHopEntry;
use crate::client_proxy_selector::ClientProxySelector;
use crate::port_forward_handler::PortForwardServerHandler;
use crate::resolver::NativeResolver;
use crate::shadow_tls::test_support::{http_client_chain, send_http_reply_with_early_data};
use crate::tcp_factory::socket_connector_impl::SocketConnectorImpl;
use crate::tls::wire::read_client_hello;
use shoes_test_support::HANG_LIMIT;
use tokio::io::AsyncReadExt;

enum Remote {
    Direct(tokio::net::TcpListener),
    Proxy(tokio::io::DuplexStream),
}

#[tokio::test]
async fn authentication_fallback_preserves_preread_live_and_proxy_early_bytes() {
    tokio::time::timeout(HANG_LIMIT, async {
        for use_proxy in [false, true] {
            let hello = crate::sniff::tests::hello(&rustls::version::TLS13, true);
            let resolver: Arc<dyn Resolver> = Arc::new(NativeResolver::new());
            let (location, client_chain, remote) = if use_proxy {
                let (proxy_stream, proxy_peer) = tokio::io::duplex(65536);
                (
                    NetLocation::from_str("handshake.test:443", None).unwrap(),
                    http_client_chain(proxy_stream, &resolver),
                    Remote::Proxy(proxy_peer),
                )
            } else {
                let listener = tokio::net::TcpListener::bind("0.0.0.0:0").await.unwrap();
                let location = NetLocation::new(
                    Address::Ipv4(std::net::Ipv4Addr::LOCALHOST),
                    listener.local_addr().unwrap().port(),
                );
                let chain = ClientProxyChain::new(
                    vec![InitialHopEntry::Direct(Arc::new(
                        SocketConnectorImpl::from_config(
                            &crate::config::ResolvedClientConfig::default(),
                            None,
                        )
                        .unwrap(),
                    ))],
                    Vec::new(),
                );
                (location, chain, Remote::Direct(listener))
            };
            let target = ShadowTlsServerTarget::new(
                "secret".into(),
                ShadowTlsServerTargetHandshake::new_remote(location.clone(), client_chain),
                Box::new(PortForwardServerHandler::new(
                    vec![location],
                    Arc::new(ClientProxySelector::new(Vec::new())),
                )),
            );
            let (io, mut peer) = tokio::io::duplex(65536);
            let mut flight = hello.clone();
            flight.extend_from_slice(b"early");
            peer.write_all(&flight).await.unwrap();
            let mut io: Box<dyn AsyncStream> = Box::new(io);
            let parsed = read_client_hello(&mut io).await.unwrap();
            assert_eq!(parsed.client_reader.unparsed_data(), b"early");
            assert_eq!(
                validate_shadowtls_client_hello(&parsed, &target.initial_hmac)
                    .unwrap_err()
                    .kind(),
                std::io::ErrorKind::PermissionDenied
            );
            let expected_upload = {
                let mut expected = flight.clone();
                expected.extend_from_slice(b"-live");
                expected
            };
            let remote = tokio::spawn(async move {
                let mut stream: Box<dyn AsyncStream> = match remote {
                    Remote::Direct(listener) => Box::new(listener.accept().await.unwrap().0),
                    Remote::Proxy(mut peer) => {
                        send_http_reply_with_early_data(&mut peer, b"proxy-early-").await;
                        Box::new(peer)
                    }
                };
                let mut received = Vec::new();
                stream.read_to_end(&mut received).await.unwrap();
                assert_eq!(received, expected_upload);
                stream.write_all(b"reply").await.unwrap();
                stream.shutdown().await.unwrap();
            });
            let result = setup_shadowtls_server_stream(io, &target, parsed, &resolver)
                .await
                .unwrap();
            let TcpServerSetupResult::Session(session) = result else {
                panic!("expected fallback session");
            };
            let client = async {
                peer.write_all(b"-live").await.unwrap();
                peer.shutdown().await.unwrap();
                let mut reply = Vec::new();
                peer.read_to_end(&mut reply).await.unwrap();
                let expected: &[u8] = if use_proxy {
                    b"proxy-early-reply"
                } else {
                    b"reply"
                };
                assert_eq!(reply, expected);
            };
            tokio::join!(session, client);
            remote.await.unwrap();
        }
    })
    .await
    .expect("fallback stalled");
}
