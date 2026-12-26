use std::sync::Arc;

use shoes_test_support::HANG_LIMIT;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use super::{ShadowTlsServerTarget, ShadowTlsServerTargetHandshake, setup_shadowtls_server_stream};
use crate::address::NetLocation;
use crate::async_stream::AsyncStream;
use crate::client_proxy_selector::ClientProxySelector;
use crate::port_forward_handler::PortForwardServerHandler;
use crate::resolver::{NativeResolver, Resolver};
use crate::shadow_tls::test_support::{http_client_chain, serve_http_reply_with_early_data};
use crate::tls::wire::{TLS_HEADER_LEN, read_client_hello};

fn tls13_server_hello() -> Vec<u8> {
    let mut body = vec![3, 3];
    body.extend_from_slice(&[42; 32]);
    body.push(32);
    body.extend_from_slice(&[7; 32]);
    body.extend_from_slice(&[0x13, 0x01, 0]);
    body.extend_from_slice(&[0, 6, 0, 43, 0, 2, 3, 4]);
    let mut frame = vec![0x16, 3, 3];
    frame.extend_from_slice(&u16::try_from(4 + body.len()).unwrap().to_be_bytes());
    frame.push(2);
    frame.extend_from_slice(&u32::try_from(body.len()).unwrap().to_be_bytes()[1..]);
    frame.extend_from_slice(&body);
    frame
}

#[tokio::test]
async fn remote_handshake_replays_http_reply_early_data() {
    tokio::time::timeout(HANG_LIMIT, async {
        let server_hello = tls13_server_hello();
        let resolver: Arc<dyn Resolver> = Arc::new(NativeResolver::new());
        let remote_addr = NetLocation::from_str("handshake.test:443", None).unwrap();
        let (proxy_stream, proxy_peer) = tokio::io::duplex(65536);
        let client_chain = http_client_chain(proxy_stream, &resolver);
        let target = ShadowTlsServerTarget::new(
            "secret".into(),
            ShadowTlsServerTargetHandshake::new_remote(remote_addr.clone(), client_chain),
            Box::new(PortForwardServerHandler::new(
                vec![remote_addr],
                Arc::new(ClientProxySelector::new(Vec::new())),
            )),
        );

        let client_config = rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(rustls::RootCertStore::empty())
        .with_no_client_auth();
        let mut client = rustls::ClientConnection::new(
            Arc::new(client_config),
            "handshake.test".try_into().unwrap(),
        )
        .unwrap();
        let mut client_hello = Vec::new();
        client.write_tls(&mut client_hello).unwrap();
        assert_eq!(client_hello[43], 32);
        let mut hmac = target.initial_hmac.clone();
        hmac.update(&client_hello[TLS_HEADER_LEN..72]);
        hmac.update(&[0; 4]);
        hmac.update(&client_hello[76..]);
        client_hello[72..76].copy_from_slice(&hmac.finalized_digest());

        let (io, mut client_peer) = tokio::io::duplex(65536);
        client_peer.write_all(&client_hello).await.unwrap();
        let mut io: Box<dyn AsyncStream> = Box::new(io);
        let parsed = read_client_hello(&mut io).await.unwrap();
        let proxy = serve_http_reply_with_early_data(proxy_peer, &server_hello, &client_hello);
        let (result, ()) = tokio::join!(
            setup_shadowtls_server_stream(io, &target, parsed, &resolver),
            proxy
        );
        assert!(result.is_err(), "the injected target EOF must end setup");
        let mut forwarded = Vec::new();
        client_peer.read_to_end(&mut forwarded).await.unwrap();
        assert_eq!(forwarded, server_hello);
    })
    .await
    .expect("remote handshake stalled");
}
