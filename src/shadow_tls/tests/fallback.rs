use super::*;
use crate::client_proxy_selector::ClientProxySelector;
use crate::port_forward_handler::PortForwardServerHandler;
use crate::resolver::NativeResolver;
use crate::shadow_tls::test_support::{http_client_chain, send_http_reply_with_early_data};
use crate::tls::wire::read_client_hello;
use shoes_test_support::HANG_LIMIT;
use tokio::io::AsyncReadExt;

#[tokio::test]
async fn authentication_fallback_preserves_preread_live_and_proxy_early_bytes() {
    tokio::time::timeout(HANG_LIMIT, async {
        let hello = crate::sniff::tests::hello(&rustls::version::TLS13, true);
        let location = NetLocation::from_str("handshake.test:443", None).unwrap();
        let (proxy_stream, mut proxy_peer) = tokio::io::duplex(65536);
        let resolver: Arc<dyn Resolver> = Arc::new(NativeResolver::new());
        let target = ShadowTlsServerTarget::new(
            "secret".into(),
            ShadowTlsServerTargetHandshake::new_remote(
                location.clone(),
                http_client_chain(proxy_stream, &resolver),
            ),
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
            send_http_reply_with_early_data(&mut proxy_peer, b"proxy-early-").await;
            let mut received = Vec::new();
            proxy_peer.read_to_end(&mut received).await.unwrap();
            assert_eq!(received, expected_upload);
            proxy_peer.write_all(b"reply").await.unwrap();
            proxy_peer.shutdown().await.unwrap();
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
            assert_eq!(reply, b"proxy-early-reply");
        };
        tokio::join!(session, client);
        remote.await.unwrap();
    })
    .await
    .expect("fallback stalled");
}
