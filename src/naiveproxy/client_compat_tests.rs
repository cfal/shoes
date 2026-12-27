use std::{collections::BTreeMap, time::Duration};

use bytes::Bytes;
use shoes_test_support::HANG_LIMIT;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use super::naive_client_session::{request, wrap_stream};
use crate::address::NetLocation;
use crate::async_stream::AsyncStream;
use crate::http2::client::H2ClientSession;
use crate::naiveproxy::NaiveProxyTcpClientHandler;
use crate::tcp::tcp_handler::TcpClientHandler;

async fn open(
    session: &H2ClientSession,
    target: &NetLocation,
) -> std::io::Result<Box<dyn AsyncStream>> {
    let (response, stream) = session
        .reserve()
        .open(request(target, "Basic dTpw", false)?)
        .await?;
    wrap_stream(response, stream, target, false)
}

#[tokio::test(start_paused = true)]
async fn naive_settings_include_large_windows_without_a_header_limit() {
    let (client, mut peer) = tokio::io::duplex(8192);
    let handler = NaiveProxyTcpClientHandler::new("user", "pass", false);
    let target = NetLocation::from_str("example.com:443", None).unwrap();
    let opening = tokio::spawn(async move {
        handler
            .connect_client_tcp(
                crate::http_handler::h2_tests::transport(1, Some(client)),
                target.into(),
            )
            .await
    });
    let mut settings = BTreeMap::new();
    let mut connection_window = 65_535;
    let mut acknowledged = false;
    tokio::time::timeout(HANG_LIMIT, async {
        let mut preface = [0; 24];
        peer.read_exact(&mut preface).await.unwrap();
        assert_eq!(&preface, b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n");
        peer.write_all(&[0, 0, 0, 4, 0, 0, 0, 0, 0]).await.unwrap();
        while !acknowledged || connection_window == 65_535 {
            let mut header = [0; 9];
            peer.read_exact(&mut header).await.unwrap();
            let length = u32::from_be_bytes([0, header[0], header[1], header[2]]) as usize;
            let mut payload = vec![0; length];
            peer.read_exact(&mut payload).await.unwrap();
            match header[3] {
                4 if header[4] == 1 => acknowledged = true,
                4 => {
                    for setting in payload.as_chunks::<6>().0 {
                        settings.insert(
                            u16::from_be_bytes(setting[..2].try_into().unwrap()),
                            u32::from_be_bytes(setting[2..].try_into().unwrap()),
                        );
                    }
                }
                8 => {
                    assert_eq!(&header[5..], &[0; 4]);
                    connection_window += u32::from_be_bytes(payload.try_into().unwrap());
                }
                1 => {}
                frame_type => panic!("unexpected frame type {frame_type}"),
            }
        }
    })
    .await
    .unwrap();
    assert_eq!(connection_window, 1 << 30);
    assert_eq!(settings.get(&4), Some(&(1024 * 1024)));
    assert_eq!(settings.get(&5), Some(&(16 * 1024)));
    assert_eq!(settings.get(&3), Some(&1024));
    assert_eq!(settings.get(&2), Some(&0));
    assert!(!settings.contains_key(&6), "header limit changed");
    opening.abort();
    let _ = opening.await;
}

#[tokio::test(start_paused = true)]
async fn unresponsive_idle_peer_retires_naive_session() {
    let (client, peer) = tokio::io::duplex(8192);
    let session = H2ClientSession::new(Box::new(client), None, 100)
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_secs(46)).await;
    assert!(!session.is_ready());
    drop(peer);
}

#[tokio::test]
async fn response_headers_larger_than_16_kib_remain_accepted() {
    let (client, peer) = tokio::io::duplex(8192);
    let server = tokio::spawn(async move {
        let mut connection = h2::server::handshake(peer).await.unwrap();
        let (request, mut respond) = connection.accept().await.unwrap().unwrap();
        assert_eq!(
            request.headers()["proxy-authorization"],
            "Basic dXNlcjpwYXNz"
        );
        let response = http::Response::builder()
            .header("x-front-end-metadata", "x".repeat(32 * 1024))
            .body(())
            .unwrap();
        let mut send = respond.send_response(response, false).unwrap();
        send.send_data(Bytes::from_static(b"ok"), true).unwrap();
        while connection.accept().await.is_some() {}
    });
    let handler = NaiveProxyTcpClientHandler::new("user", "pass", false);
    let target = NetLocation::from_str("example.com:443", None).unwrap();
    let result = tokio::time::timeout(HANG_LIMIT, async {
        let mut stream = handler
            .setup_client_tcp_stream(Box::new(client), target.into())
            .await?
            .client_stream;
        let mut data = Vec::new();
        stream.read_to_end(&mut data).await?;
        assert_eq!(data, b"ok");
        Ok::<_, std::io::Error>(())
    })
    .await;
    server.abort();
    let _ = server.await;
    result.unwrap().unwrap();
}

#[tokio::test]
async fn peer_stream_limit_queues_without_dropping_existing_tunnel() {
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };

    use crate::http2::stream::H2MultiStream;

    let (client, peer) = tokio::io::duplex(8192);
    let count = Arc::new(AtomicUsize::new(0));
    let accepted = count.clone();
    let server = tokio::spawn(async move {
        let mut connection = h2::server::Builder::new()
            .max_concurrent_streams(1)
            .handshake(peer)
            .await
            .unwrap();
        let mut streams = tokio::task::JoinSet::new();
        while let Some(incoming) = connection.accept().await {
            let (request, mut respond) = incoming.unwrap();
            accepted.fetch_add(1, Ordering::SeqCst);
            let send = respond
                .send_response(http::Response::new(()), false)
                .unwrap();
            streams.spawn(async move {
                let mut stream = H2MultiStream::new(send, request.into_body());
                let mut data = Vec::new();
                stream.read_to_end(&mut data).await.unwrap();
                stream.write_all(&data).await.unwrap();
                stream.shutdown().await.unwrap();
            });
        }
    });
    let session = H2ClientSession::new(Box::new(client), None, 100)
        .await
        .unwrap();
    let target = NetLocation::from_str("example.com:443", None).unwrap();
    let mut first = tokio::time::timeout(HANG_LIMIT, open(&session, &target))
        .await
        .unwrap()
        .unwrap();
    let second = open(&session, &target);
    tokio::pin!(second);
    assert!(futures::poll!(&mut second).is_pending());
    assert_eq!(count.load(Ordering::SeqCst), 1);
    let mut response = Vec::new();
    tokio::time::timeout(HANG_LIMIT, async {
        first.write_all(b"first").await.unwrap();
        first.shutdown().await.unwrap();
        first.read_to_end(&mut response).await.unwrap();
    })
    .await
    .unwrap();
    assert_eq!(response, b"first");
    drop(first);
    let mut second = tokio::time::timeout(HANG_LIMIT, second)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(count.load(Ordering::SeqCst), 2);
    response.clear();
    tokio::time::timeout(HANG_LIMIT, async {
        second.write_all(b"second").await.unwrap();
        second.shutdown().await.unwrap();
        second.read_to_end(&mut response).await.unwrap();
    })
    .await
    .unwrap();
    assert_eq!(response, b"second");
    server.abort();
    let _ = server.await;
}
