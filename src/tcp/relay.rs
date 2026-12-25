use std::io;
use std::time::Duration;
use tokio::io::{AsyncWrite, AsyncWriteExt};

use crate::async_stream::AsyncStream;
use crate::copy_bidirectional::{
    copy_bidirectional_with_shutdown_timeout, copy_bidirectional_with_sizes,
};
use crate::util::timeout_stream_setup;

pub(crate) fn copy_spliceable<A: AsyncStream + ?Sized, B: AsyncStream + ?Sized>(
    a: &mut A,
    b: &mut B,
    shutdown_timeout: Option<Duration>,
) -> impl Future<Output = io::Result<()>> {
    copy_bidirectional_with_shutdown_timeout(a, b, false, false, shutdown_timeout)
}

pub(crate) fn copy_buffered<A: AsyncStream + ?Sized, B: AsyncStream + ?Sized>(
    a: &mut A,
    b: &mut B,
    size: usize,
) -> impl Future<Output = io::Result<()>> {
    copy_bidirectional_with_sizes(a, b, false, false, size, size)
}

#[derive(Clone, Copy)]
pub(crate) enum Interrupted {
    Propagate,
    Retry,
}

impl Interrupted {
    async fn write_all(
        self,
        stream: &mut (impl AsyncWrite + Unpin),
        bytes: &[u8],
    ) -> io::Result<()> {
        match self {
            // A wrapper can retain the error, so retrying in one poll can starve cancellation.
            Self::Propagate => crate::util::write_all(stream, bytes).await,
            Self::Retry => stream.write_all(bytes).await,
        }
    }
}

pub(crate) async fn send_initial(
    interrupted: Interrupted,
    client: &mut (impl AsyncWrite + Unpin),
    response: Option<&[u8]>,
    early: Option<Vec<u8>>,
    flush: bool,
) -> io::Result<()> {
    if let Some(bytes) = response {
        interrupted.write_all(client, bytes).await?;
    }
    let flush = flush || early.is_some();
    if let Some(bytes) = early {
        interrupted.write_all(client, &bytes).await?;
    }
    if flush {
        client.flush().await?;
    }
    Ok(())
}

pub(crate) async fn send_prefix(
    interrupted: Interrupted,
    upstream: &mut (impl AsyncWrite + Unpin),
    prefix: &[u8],
) -> io::Result<()> {
    if !prefix.is_empty() {
        interrupted.write_all(upstream, prefix).await?;
        upstream.flush().await?;
    }
    Ok(())
}

pub(crate) async fn exchange_initial(
    interrupted: Interrupted,
    client: &mut (impl AsyncWrite + Unpin),
    upstream: &mut (impl AsyncWrite + Unpin),
    early: Option<Vec<u8>>,
    prefix: &[u8],
) -> io::Result<()> {
    send_initial(interrupted, client, None, early, false).await?;
    send_prefix(interrupted, upstream, prefix).await
}

pub(crate) async fn exchange_separately(
    client: &mut (impl AsyncWrite + Unpin),
    upstream: &mut Box<dyn AsyncStream>,
    early: Option<Vec<u8>>,
    prefix: &[u8],
) -> io::Result<()> {
    let flow = upstream.flow().cloned();
    if early.is_some() {
        crate::control::tracked_stream::during_flow(
            flow.as_deref(),
            timeout_stream_setup(send_initial(Interrupted::Retry, client, None, early, false)),
        )
        .await?;
    }
    if !prefix.is_empty() {
        timeout_stream_setup(send_prefix(Interrupted::Retry, upstream, prefix)).await?;
    }
    Ok(())
}

pub(crate) async fn exchange_tcp(
    mut client: Box<dyn AsyncStream>,
    upstream: &mut Box<dyn AsyncStream>,
    response: Option<Box<[u8]>>,
    early: Option<Vec<u8>>,
    flush: bool,
    prefix: Vec<u8>,
    local_dns: bool,
) -> io::Result<Box<dyn AsyncStream>> {
    send_initial(
        Interrupted::Propagate,
        &mut client,
        response.as_deref(),
        early,
        flush,
    )
    .await?;
    drop(response);
    if local_dns {
        // Local DNS can produce replies before it consumes a pipelined prefix.
        Ok(Box::new(crate::prepend_stream::PrependStream::new(
            client,
            Some(prefix.into_boxed_slice()),
        )))
    } else {
        send_prefix(Interrupted::Propagate, upstream, &prefix).await?;
        Ok(client)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn response_precedes_early_bytes() {
        let mut client = Vec::new();
        send_initial(
            Interrupted::Propagate,
            &mut client,
            Some(b"ok"),
            Some(vec![1]),
            false,
        )
        .await
        .unwrap();
        assert_eq!(client, b"ok\x01");
    }

    #[tokio::test]
    async fn failed_client_write_skips_prefix() {
        let (mut client, peer) = tokio::io::duplex(1);
        drop(peer);
        let mut upstream = Vec::new();
        let error = exchange_initial(
            Interrupted::Propagate,
            &mut client,
            &mut upstream,
            Some(vec![1]),
            b"prefix",
        )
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
        let error = send_initial(
            Interrupted::Propagate,
            &mut writer,
            Some(b"ab"),
            None,
            false,
        )
        .await
        .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::Interrupted);
        let mut writer = InterruptedWriter::default();
        let error = send_initial(
            Interrupted::Propagate,
            &mut writer,
            None,
            Some(b"ab".to_vec()),
            false,
        )
        .await
        .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::Interrupted);
        let mut writer = InterruptedWriter::default();
        let error = send_prefix(Interrupted::Propagate, &mut writer, b"ab")
            .await
            .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::Interrupted);
    }
}
