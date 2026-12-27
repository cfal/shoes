use super::*;
use crate::masque::h3::tests::quic_pair;
use tokio::{
    io::AsyncWriteExt,
    time::{Duration, timeout},
};

#[tokio::test]
async fn request_headers_skip_extensions_but_reject_data_and_forbidden_frames() {
    let mut frames = vec![0x21, 0, 0x20];
    put(&mut frames, 65536);
    frames.resize(frames.len() + 65536, 0);
    frames.extend([1, 2, 42, 43, 0, 1, 44]);
    let mut input = frames.as_slice();
    assert_eq!(read_headers(&mut input).await.unwrap(), [42, 43]);
    assert_eq!(input, [0, 1, 44]);

    for kind in [0, 2, 3, 4, 5, 6, 7, 8, 9, 13] {
        let frames = [0x21, 0, kind, 0, 1, 0];
        assert!(read_headers(&mut &frames[..]).await.is_err());
    }
    assert!(read_headers(&mut &[0x21, 3, 1, 0][..]).await.is_err());
}

#[test]
fn malformed_datagram_context_is_dropped_before_dispatch() {
    let sessions = Sessions::default();
    let (tx, mut rx) = mpsc::channel(8);
    sessions.lock().insert(1, tx);
    for malformed in [&[1][..], &[1, 0x40], &[1, 0x80, 0], &[1, 0xc0, 0, 0, 0]] {
        dispatch(&sessions, Bytes::copy_from_slice(malformed));
    }
    assert!(rx.try_recv().is_err());
    for valid in [&[1, 0][..], &[1, 0x40, 0], &[1, 0, 42]] {
        dispatch(&sessions, Bytes::copy_from_slice(valid));
        assert_eq!(&rx.try_recv().unwrap()[..], &valid[1..]);
    }
}

#[tokio::test]
async fn data_shutdown_drains_only_accepted_frames_and_preserves_upload() {
    timeout(Duration::from_secs(5), async {
        let (_endpoints, client, server) = quic_pair(Some(1024)).await;
        let (mut upload, mut download) = client.open_bi().await.unwrap();
        upload.write_all(&[0, 1, 42]).await.unwrap();
        let (send, recv) = server.accept_bi().await.unwrap();
        let mut stream = DataStream::new(send, recv);
        let payload = vec![7; 65536];
        let accepted = stream.write(&payload).await.unwrap();
        assert_eq!(accepted, 16384);
        // The peer's window can't fit this frame until the peer starts reading.
        assert!(futures::poll!(std::pin::pin!(stream.write(b"cancelled"))).is_pending());
        assert!(futures::poll!(std::pin::pin!(stream.flush())).is_pending());
        let writer = async {
            stream.flush().await.unwrap();
            stream.write_all(&payload[..accepted]).await.unwrap();
            assert!(futures::poll!(std::pin::pin!(stream.shutdown())).is_pending());
            stream.shutdown().await.unwrap();
            stream.shutdown().await.unwrap();
            assert!(stream.write_all(b"late").await.is_err());
            let mut body = vec![];
            stream.read_to_end(&mut body).await.unwrap();
            assert_eq!(body, [42, 43]);
        };
        let reader = async {
            for _ in 0..2 {
                assert_eq!(number(&mut download).await.unwrap(), Some(0));
                assert_eq!(number(&mut download).await.unwrap(), Some(accepted as u64));
                let mut body = vec![0; accepted];
                download.read_exact(&mut body).await.unwrap();
                assert_eq!(body, payload[..accepted]);
            }
            assert!(download.read_to_end(1).await.unwrap().is_empty());
            upload.write_all(&[0, 1, 43]).await.unwrap();
            upload.finish().unwrap();
        };
        tokio::join!(writer, reader);
    })
    .await
    .unwrap();
}
