//! H2MuxStream - Async stream wrapper for h2 send/recv streams
//!
//! Provides an AsyncRead/AsyncWrite interface over HTTP/2 streams.
//! Used by the server side where both send and recv streams are available immediately.
//! The client side uses H2MuxClientStream directly which handles lazy response resolution.

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use bytes::Bytes;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use crate::async_stream::{AsyncPing, AsyncStream};
use crate::http2::stream::credit;

/// H2 stream for multiplexed connections (server side).
///
/// Wraps h2's SendStream and RecvStream to provide AsyncRead/AsyncWrite.
/// Used on the server side where both streams are available immediately.
pub struct H2MuxStream {
    send: h2::SendStream<Bytes>,
    recv: h2::RecvStream,
    /// Buffered received data
    recv_buf: Bytes,
    /// Whether we've sent END_STREAM
    shutdown_sent: bool,
}

impl H2MuxStream {
    pub fn new(send: h2::SendStream<Bytes>, recv: h2::RecvStream) -> Self {
        Self {
            send,
            recv,
            recv_buf: Bytes::new(),
            shutdown_sent: false,
        }
    }
}

impl AsyncRead for H2MuxStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        credit::poll_read(&mut this.recv, &mut this.recv_buf, cx, buf)
            .map_err(|e| io::Error::other(format!("H2 recv error: {e}")))
    }
}

impl AsyncWrite for H2MuxStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if self.shutdown_sent {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        credit::poll_write(&mut self.send, cx, buf, |label, e| {
            io::Error::other(format!("{label}: {e}"))
        })
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        // h2 doesn't have a per-stream flush
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        // Send END_STREAM if we haven't already
        if !self.shutdown_sent {
            match self.send.send_data(Bytes::new(), true) {
                Ok(()) => self.shutdown_sent = true,
                Err(e) => {
                    return Poll::Ready(Err(io::Error::other(format!(
                        "H2 send END_STREAM failed: {e}"
                    ))));
                }
            }
        }

        // Check for immediate reset
        match self.send.poll_reset(cx) {
            Poll::Ready(Ok(_)) | Poll::Ready(Err(_)) => Poll::Ready(Ok(())),
            Poll::Pending => Poll::Ready(Ok(())),
        }
    }
}

impl AsyncPing for H2MuxStream {
    fn supports_ping(&self) -> bool {
        false
    }

    fn poll_write_ping(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<bool>> {
        Poll::Ready(Ok(false))
    }
}

impl Unpin for H2MuxStream {}

impl AsyncStream for H2MuxStream {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_h2mux_stream_is_async_stream() {
        fn assert_async_stream<T: AsyncStream>() {}
        assert_async_stream::<H2MuxStream>();
    }

    #[test]
    fn test_h2mux_stream_is_unpin() {
        fn assert_unpin<T: Unpin>() {}
        assert_unpin::<H2MuxStream>();
    }

    #[test]
    fn test_h2mux_stream_is_send_sync() {
        fn assert_send<T: Send>() {}
        fn assert_sync<T: Sync>() {}
        assert_send::<H2MuxStream>();
        assert_sync::<H2MuxStream>();
    }
}

#[cfg(test)]
mod credit_tests {
    use super::*;

    #[tokio::test]
    async fn cancelled_writes_do_not_strand_credit_on_multiplexed_streams() {
        crate::http2::stream::credit::tests::cancelled(
            H2MuxStream::new,
            |s| s.send.capacity(),
            |s| crate::http2::stream::credit::tests::consume_grant(&mut s.send),
        )
        .await;
    }

    #[tokio::test]
    async fn split_window_credit() {
        for window in [4, 6, 8] {
            crate::http2::stream::credit::tests::transfer(H2MuxStream::new, window, None, |s| {
                s.recv.flow_control().used_capacity()
            })
            .await;
        }
    }

    #[tokio::test]
    #[ignore = "manual throughput measurement"]
    async fn credit_throughput() {
        for size in [16384, 256] {
            crate::http2::stream::credit::tests::transfer(
                H2MuxStream::new,
                65535,
                Some(size),
                |s| s.recv.flow_control().used_capacity(),
            )
            .await;
        }
    }
}

#[cfg(test)]
crate::stream_contract::contract!(
    stream_contract,
    crate::stream_contract::h2_pair(H2MuxStream::new)
);
