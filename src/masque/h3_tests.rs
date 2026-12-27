use super::*;
use tokio::time::{Duration, timeout};

pub(crate) async fn quic_pair(
    window: Option<u32>,
) -> ((quinn::Endpoint, quinn::Endpoint), Connection, Connection) {
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let mut roots = rustls::RootCertStore::empty();
    roots.add(cert.cert.der().clone()).unwrap();
    let config = quinn::ServerConfig::with_single_cert(
        vec![cert.cert.der().clone()],
        rustls::pki_types::PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der()).into(),
    )
    .unwrap();
    let bind = "127.0.0.1:0".parse().unwrap();
    let server = quinn::Endpoint::server(config, bind).unwrap();
    let mut client = quinn::Endpoint::client(bind).unwrap();
    let mut client_config = quinn::ClientConfig::with_root_certificates(Arc::new(roots)).unwrap();
    if let Some(size) = window {
        let mut transport = quinn::TransportConfig::default();
        transport.stream_receive_window(size.into());
        client_config.transport_config(Arc::new(transport));
    }
    client.set_default_client_config(client_config);
    let dial = client
        .connect(server.local_addr().unwrap(), "localhost")
        .unwrap();
    let (client_conn, peer) = tokio::join!(dial, async { server.accept().await.unwrap().await });
    let conn = peer.unwrap();
    ((client, server), client_conn.unwrap(), conn)
}

async fn assert_close(peer: &Connection, expected: Code) {
    let quinn::ConnectionError::ApplicationClosed(close) = peer.closed().await else {
        panic!("missing HTTP/3 application close");
    };
    assert_eq!(close.error_code.into_inner(), expected.value());
}

async fn send_settings(peer: &Connection) -> SendStream {
    let mut stream = peer.open_uni().await.unwrap();
    stream.write_all(&[0, 4, 4, 8, 1, 0x33, 1]).await.unwrap();
    stream
}

#[tokio::test]
async fn incomplete_and_reset_uni_streams_do_not_block_settings_or_active_streams() {
    for client in [false, true] {
        timeout(Duration::from_secs(5), async {
            let (_endpoints, a, b) = quic_pair(None).await;
            let (local, peer) = if client { (a, b) } else { (b, a) };
            let mut delayed = peer.open_uni().await.unwrap();
            delayed.write_all(&[0x40]).await.unwrap();
            let mut truncated = peer.open_uni().await.unwrap();
            truncated.write_all(&[0x80]).await.unwrap();
            truncated.finish().unwrap();
            let mut reset = peer.open_uni().await.unwrap();
            reset.reset(0u32.into()).unwrap();
            let mut control = send_settings(&peer).await;
            let state = Control::open(&local, false).await.unwrap();
            assert!(state.extended && state.datagrams);
            let (mut send, _) = peer.open_bi().await.unwrap();
            send.write_all(b"before").await.unwrap();
            let (_, mut recv) = local.accept_bi().await.unwrap();
            let mut data = [0; 6];
            recv.read_exact(&mut data).await.unwrap();
            assert_eq!(&data, b"before");
            delayed.reset(0u32.into()).unwrap();
            let mut unknown = peer.open_uni().await.unwrap();
            unknown.write_all(&[0x21, 1, 2]).await.unwrap();
            unknown.reset(0u32.into()).unwrap();
            let mut reserved = peer.open_uni().await.unwrap();
            reserved.write_all(&[0x21]).await.unwrap();
            assert!(reserved.stopped().await.unwrap().is_some());
            assert!(!state.closed());
            send.write_all(b"after").await.unwrap();
            send.finish().unwrap();
            assert_eq!(recv.read_to_end(16).await.unwrap(), b"after");
            control.finish().unwrap();
            assert_close(&peer, Code::H3_CLOSED_CRITICAL_STREAM).await;
        })
        .await
        .unwrap();
    }
}

#[tokio::test]
async fn client_goaway_keeps_control_open_and_checks_later_frames() {
    timeout(Duration::from_secs(5), async {
        let (_endpoints, peer, server) = quic_pair(None).await;
        let mut control = send_settings(&peer).await;
        let state = Control::open(&server, false).await.unwrap();
        let mut remote = peer.accept_uni().await.unwrap();
        let mut settings = [0; 7];
        remote.read_exact(&mut settings).await.unwrap();
        assert_eq!(settings, [0, 4, 4, 8, 1, 0x33, 1]);
        control.write_all(&[7, 1, 3, 7, 1, 1]).await.unwrap();
        assert!(
            timeout(Duration::from_millis(100), control.stopped())
                .await
                .is_err()
        );
        assert!(futures::poll!(std::pin::pin!(remote.read_chunk(1, true))).is_pending());
        assert!(!state.closed());
        // A larger push ID proves the same control stream is still being parsed.
        control.write_all(&[7, 1, 2]).await.unwrap();
        assert_close(&peer, Code::H3_ID_ERROR).await;
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn duplicate_critical_streams_and_closed_qpack_are_connection_errors() {
    timeout(Duration::from_secs(5), async {
        for (kind, duplicate) in [(0, true), (2, true), (3, true), (2, false), (3, false)] {
            let (_endpoints, client, peer) = quic_pair(None).await;
            let _control = send_settings(&peer).await;
            let _state = Control::open(&client, false).await.unwrap();
            let mut first = peer.open_uni().await.unwrap();
            first.write_all(&[kind]).await.unwrap();
            if duplicate {
                let mut second = peer.open_uni().await.unwrap();
                second.write_all(&[kind]).await.unwrap();
                assert_close(&peer, Code::H3_STREAM_CREATION_ERROR).await;
            } else {
                first.finish().unwrap();
                assert_close(&peer, Code::H3_CLOSED_CRITICAL_STREAM).await;
            }
        }
    })
    .await
    .unwrap();
}
