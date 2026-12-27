use std::{future::poll_fn, io, pin::Pin, time::Duration};

use bytes::Bytes;
use quinn::VarInt;
use quinn_proto::coding::Codec;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt, ReadBuf},
    time::timeout,
};

use super::{
    tcp_proxy::{frame, number},
    tcp_proxy_tests::{DecodedFields, h2_ok, h2_pair, h3_pair, headers, respond, target},
    udp_proxy::*,
};
use crate::async_stream::AsyncMessageStream;

const WAIT: Duration = Duration::from_secs(8);

fn template() -> String {
    default_template("proxy.test:443")
}

async fn write(stream: &mut dyn AsyncMessageStream, data: &[u8]) {
    poll_fn(|cx| Pin::new(&mut *stream).poll_write_message(cx, data))
        .await
        .unwrap();
    poll_fn(|cx| Pin::new(&mut *stream).poll_flush_message(cx))
        .await
        .unwrap();
}

async fn read(stream: &mut dyn AsyncMessageStream) -> Vec<u8> {
    let mut data = vec![0; 65535];
    let mut buf = ReadBuf::new(&mut data);
    poll_fn(|cx| Pin::new(&mut *stream).poll_read_message(cx, &mut buf))
        .await
        .unwrap();
    let len = buf.filled().len();
    data.truncate(len);
    data
}

fn check(fields: &DecodedFields, host: &str, port: u16) {
    assert_eq!(fields[":authority"], "proxy.test:443");
    assert_eq!(fields[":scheme"], "https");
    assert_eq!(fields[":protocol"], "connect-udp");
    assert_eq!(
        fields[":path"],
        format!("/.well-known/masque/udp/{host}/{port}/")
    );
    assert_eq!(fields["capsule-protocol"], "?1");
}

#[tokio::test]
async fn h3_concurrent_quarter_ids_and_route_cleanup() {
    timeout(WAIT, async {
        let (conn, peer) = h3_pair(&[8, 1, 0x33, 1]).await;
        let client = ConnectUdpH3Client::new(conn, template(), headers())
            .await
            .unwrap();
        assert!(!client.closed());
        let client = &client;
        let open = |port| async move {
            client
                .connect_udp(&target("example.com", port))
                .await
                .unwrap()
        };
        let server = async {
            let mut streams = Vec::new();
            for id in 0..3 {
                let (fields, send, recv) = peer.accept().await;
                assert_eq!(send.id().index(), id);
                let port: u16 = fields[":path"]
                    .trim_end_matches('/')
                    .rsplit('/')
                    .next()
                    .unwrap()
                    .parse()
                    .unwrap();
                check(&fields, "example.com", port);
                streams.push((send, recv, port));
            }
            for (send, _, _) in &mut streams {
                respond(send, "200").await;
            }
            streams
        };
        let (mut a, mut b, mut c, mut streams) =
            tokio::join!(open(100), open(101), open(102), server);
        assert_eq!(client.route_count(), 3);
        write(&mut *a, b"d").await;
        write(&mut *b, b"e").await;
        write(&mut *c, b"f").await;
        let mut echoes = Vec::new();
        for _ in 0..3 {
            let packet = peer.conn.read_datagram().await.unwrap();
            let id = packet[0] as usize;
            assert_eq!(packet.as_ref(), &[id as u8, 0, streams[id].2 as u8]);
            echoes.push(packet);
        }
        for data in echoes.into_iter().rev() {
            peer.conn
                .send_datagram(Bytes::from(vec![data[0], 1, 42]))
                .unwrap();
            peer.conn.send_datagram(data).unwrap();
        }
        assert_eq!(read(&mut *a).await, b"d");
        assert_eq!(read(&mut *b).await, b"e");
        assert_eq!(read(&mut *c).await, b"f");
        drop((a, b, c));
        assert_eq!(client.route_count(), 0);
        for (_, recv, _) in &mut streams {
            assert!(recv.read_to_end(1).await.unwrap().is_empty());
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn h3_capsules_when_datagrams_disabled_or_packet_exceeds_mtu() {
    for enabled in [false, true] {
        timeout(WAIT, async {
            let settings: &[u8] = if enabled { &[8, 1, 0x33, 1] } else { &[8, 1] };
            let (conn, peer) = h3_pair(settings).await;
            let client = ConnectUdpH3Client::new(conn, template(), headers())
                .await
                .unwrap();
            let data = vec![9; if enabled { 4096 } else { 12 }];
            let server = async {
                let (fields, mut send, mut recv) = peer.accept().await;
                check(&fields, "2001%3Adb8%3A%3A1", 53);
                respond(&mut send, "103").await;
                respond(&mut send, "204").await;
                assert_eq!(number(&mut recv).await.unwrap(), 0);
                let mut body = vec![0; number(&mut recv).await.unwrap() as usize];
                recv.read_exact(&mut body).await.unwrap();
                let mut payload = body.as_slice();
                assert_eq!(number(&mut payload).await.unwrap(), 0);
                assert_eq!(number(&mut payload).await.unwrap(), data.len() as u64 + 1);
                assert_eq!(payload[0], 0);
                assert_eq!(payload[1..], data);
                // An unknown capsule, then a nonzero context, then a split DATAGRAM.
                send.write_all(&frame(0, &[0x21, 2, 1, 2, 0, 2, 3, 9, 0]))
                    .await
                    .unwrap();
                send.write_all(&frame(0, &body[1..])).await.unwrap();
                send.write_all(&frame(0, &[0, 2, 0x40, 0])).await.unwrap();
                // Incoming QUIC datagrams are accepted even in capsule send mode.
                peer.conn
                    .send_datagram(Bytes::from_static(&[0, 0, 17]))
                    .unwrap();
                (send, recv)
            };
            let run = async {
                let mut stream = client
                    .connect_udp(&target("2001:db8::1", 53))
                    .await
                    .unwrap();
                write(&mut *stream, &data).await;
                let mut received = Vec::new();
                for _ in 0..3 {
                    received.push(read(&mut *stream).await);
                    assert!(!stream.read_message_eof_on_empty());
                }
                received.sort_by_key(Vec::len);
                assert_eq!(received, [Vec::new(), vec![17], data.clone()]);
            };
            tokio::join!(run, server);
        })
        .await
        .unwrap();
    }
}

#[tokio::test]
async fn h3_rejected_and_cancelled_requests_unregister() {
    timeout(WAIT, async {
        let (conn, peer) = h3_pair(&[8, 1]).await;
        let client = ConnectUdpH3Client::new(conn, template(), headers())
            .await
            .unwrap();
        let dest = target("example.com", 53);
        let server = async {
            let (_, mut send, recv) = peer.accept().await;
            respond(&mut send, "407").await;
            (send, recv)
        };
        let (result, _) = tokio::join!(client.connect_udp(&dest), server);
        let err = result.err().unwrap();
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
        assert!(err.to_string().contains("407"));
        assert_eq!(client.route_count(), 0);
        let mut pending = Box::pin(client.connect_udp(&dest));
        let _request = tokio::select! {
            _ = &mut pending => panic!("unexpected response"),
            request = peer.accept() => request,
        };
        assert_eq!(client.route_count(), 1);
        drop(pending);
        assert_eq!(client.route_count(), 0);
        assert!(!client.closed());
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn h2_extended_capsules_with_and_without_context() {
    for disable in [false, true] {
        timeout(WAIT, async {
            let (io, mut peer, goaway) = h2_pair(true);
            let client = ConnectUdpH2Client::new(io, template(), headers(), disable)
                .await
                .unwrap();
            assert!(!client.closed());
            let data = vec![3; 65527];
            let server = async {
                let req = peer.recv().await.unwrap();
                assert_eq!(req.0.method(), "CONNECT");
                assert_eq!(
                    req.0.uri().to_string(),
                    "https://proxy.test:443/.well-known/masque/udp/example.com/53/"
                );
                assert_eq!(
                    req.0
                        .extensions()
                        .get::<h2::ext::Protocol>()
                        .unwrap()
                        .as_str(),
                    "connect-udp"
                );
                assert_eq!(req.0.headers()["capsule-protocol"], "?1");
                assert_eq!(req.0.headers()["proxy-authorization"], "Bearer test");
                assert_eq!(req.0.headers()["x-tunnel"], "custom");
                let mut stream = h2_ok(req);
                let mut input = Vec::new();
                stream.read_to_end(&mut input).await.unwrap();
                let mut expected = vec![0];
                VarInt::from_u32(65527 + u32::from(!disable)).encode(&mut expected);
                if !disable {
                    expected.push(0);
                }
                expected.extend_from_slice(&data);
                assert_eq!(input, expected);
                stream.write_all(&[42, 3, 1, 2, 3]).await.unwrap();
                if !disable {
                    stream.write_all(&[0, 2, 1, 3]).await.unwrap();
                }
                stream.write_all(&input).await.unwrap();
                stream.shutdown().await.unwrap();
            };
            let run = async {
                let mut stream = client
                    .connect_udp(&target("example.com", 53))
                    .await
                    .unwrap();
                write(&mut *stream, &data).await;
                poll_fn(|cx| Pin::new(&mut *stream).poll_shutdown_message(cx))
                    .await
                    .unwrap();
                assert_eq!(read(&mut *stream).await, data);
                assert!(read(&mut *stream).await.is_empty());
                assert!(stream.read_message_eof_on_empty());
            };
            tokio::join!(run, server);
            goaway.send(()).unwrap();
            while !client.closed() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
    }
}

#[tokio::test]
async fn h2_rejects_missing_extended_connect_setting() {
    let (io, _peer, _retire) = h2_pair(false);
    let error = timeout(
        WAIT,
        ConnectUdpH2Client::new(io, template(), headers(), false),
    )
    .await
    .unwrap()
    .err()
    .unwrap();
    assert_eq!(error.kind(), io::ErrorKind::Unsupported);
}

#[tokio::test]
async fn h2_rejects_truncated_context_without_consuming_next_capsule() {
    timeout(WAIT, async {
        let (io, mut peer, _retire) = h2_pair(true);
        let client = ConnectUdpH2Client::new(io, template(), headers(), false)
            .await
            .unwrap();
        let server = async {
            let mut stream = h2_ok(peer.recv().await.unwrap());
            // The first context claims two bytes, but its capsule only contains one.
            stream.write_all(&[0, 1, 0x40, 0, 2, 0, 42]).await.unwrap();
            stream
        };
        let run = async {
            let mut stream = client
                .connect_udp(&target("example.com", 53))
                .await
                .unwrap();
            let mut data = [0; 128];
            let mut buf = ReadBuf::new(&mut data);
            let error = poll_fn(|cx| Pin::new(&mut *stream).poll_read_message(cx, &mut buf))
                .await
                .unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::UnexpectedEof);
            assert!(buf.filled().is_empty());
        };
        tokio::join!(run, server);
    })
    .await
    .unwrap();
}
