use std::io;
use tokio::io::{AsyncWrite, AsyncWriteExt};

use crate::async_stream::AsyncStream;
use crate::copy_bidirectional::copy_buffered;
use crate::util::{timeout_stream_setup, write_all};

pub(crate) async fn send_initial(
    client: &mut (impl AsyncWrite + Unpin),
    response: Option<&[u8]>,
    early: Option<Vec<u8>>,
    flush: bool,
) -> io::Result<()> {
    if let Some(bytes) = response {
        write_all(client, bytes).await?;
    }
    let flush = flush || early.is_some();
    if let Some(bytes) = early {
        write_all(client, &bytes).await?;
    }
    if flush {
        client.flush().await?;
    }
    Ok(())
}

pub(crate) async fn send_prefix(
    upstream: &mut (impl AsyncWrite + Unpin),
    prefix: &[u8],
) -> io::Result<()> {
    if !prefix.is_empty() {
        write_all(upstream, prefix).await?;
        upstream.flush().await?;
    }
    Ok(())
}

pub(crate) async fn exchange_initial(
    client: &mut (impl AsyncWrite + Unpin),
    upstream: &mut (impl AsyncWrite + Unpin),
    early: Option<Vec<u8>>,
    prefix: &[u8],
) -> io::Result<()> {
    send_initial(client, None, early, false).await?;
    send_prefix(upstream, prefix).await
}

pub(crate) async fn exchange_separately(
    client: &mut (impl AsyncWrite + Unpin),
    upstream: &mut Box<dyn AsyncStream>,
    early: Option<Vec<u8>>,
    prefix: &[u8],
) -> io::Result<()> {
    if early.is_some() {
        crate::control::tracked_stream::during_flow(
            upstream.flow().map(AsRef::as_ref),
            timeout_stream_setup(send_initial(client, None, early, false)),
        )
        .await?;
    }
    if !prefix.is_empty() {
        timeout_stream_setup(send_prefix(upstream, prefix)).await?;
    }
    Ok(())
}

/// Copies in both directions until both have ended, then shuts both streams down.
/// The 32 KiB batches reduce the writes on QUIC and upgraded HTTP streams.
pub(crate) async fn relay_buffered(
    client: &mut impl AsyncStream,
    upstream: &mut Box<dyn AsyncStream>,
) -> io::Result<()> {
    let result = copy_buffered(client, upstream, 32 * 1024).await;
    crate::util::shutdown_stream_pair(client, upstream).await;
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn response_precedes_early_bytes() {
        let mut client = Vec::new();
        send_initial(&mut client, Some(b"ok"), Some(vec![1]), false)
            .await
            .unwrap();
        assert_eq!(client, b"ok\x01");
    }

    #[tokio::test]
    async fn failed_client_write_skips_prefix() {
        let (mut client, peer) = tokio::io::duplex(1);
        drop(peer);
        let mut upstream = Vec::new();
        let error = exchange_initial(&mut client, &mut upstream, Some(vec![1]), b"prefix")
            .await
            .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::BrokenPipe);
        assert!(upstream.is_empty());
    }

    use std::pin::Pin;
    use std::task::{Context, Poll};

    #[derive(Default)]
    struct InterruptedWriter(u8);

    impl AsyncWrite for InterruptedWriter {
        fn poll_write(
            mut self: Pin<&mut Self>,
            _: &mut Context<'_>,
            bytes: &[u8],
        ) -> Poll<io::Result<usize>> {
            self.0 += 1;
            match self.0 {
                1 => {
                    assert_eq!(bytes, b"ab");
                    Poll::Ready(Ok(1))
                }
                2 => {
                    assert_eq!(bytes, b"b");
                    Poll::Ready(Err(io::ErrorKind::Interrupted.into()))
                }
                _ => panic!("retried interrupted setup write"),
            }
        }

        fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            panic!("flushed after interruption")
        }

        fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            unreachable!()
        }
    }

    #[tokio::test]
    async fn interrupted_setup_writes_return_after_partial_progress() {
        let mut writer = InterruptedWriter::default();
        let error = send_initial(&mut writer, Some(b"ab"), None, false)
            .await
            .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::Interrupted);
        let mut writer = InterruptedWriter::default();
        let error = send_initial(&mut writer, None, Some(b"ab".to_vec()), false)
            .await
            .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::Interrupted);
        let mut writer = InterruptedWriter::default();
        let error = send_prefix(&mut writer, b"ab").await.unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::Interrupted);
    }
}
