use std::collections::BTreeMap;

use bytes::Bytes;
use shoes_test_support::HANG_LIMIT;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::address::NetLocation;
use crate::naiveproxy::NaiveProxyTcpClientHandler;
use crate::tcp::tcp_handler::TcpClientHandler;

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
