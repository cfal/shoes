//! H2MultiStream - H2 stream for multiplexed connections

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use bytes::Bytes;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use crate::async_stream::{AsyncPing, AsyncStream};
use crate::http2::stream::credit;

/// H2 stream for multiplexed connections.
/// The connection driver is managed by NaiveServerSession and stays alive
/// as long as any stream is active.
pub struct H2MultiStream {
    send: h2::SendStream<Bytes>,
    recv: h2::RecvStream,
    /// Buffered received data
    recv_buf: Bytes,
    /// Whether we've sent END_STREAM
    shutdown_sent: bool,
    session_owner: Option<super::naive_client_session::NaiveClientSession>,
}

impl H2MultiStream {
    fn map_error(
        owner: Option<&super::naive_client_session::NaiveClientSession>,
        label: &'static str,
        error: h2::Error,
    ) -> io::Error {
        match owner {
            Some(session) => session.errors.map_with(label, error),
            None => io::Error::other(format!("{label}: {error}")),
        }
    }

    pub fn new(send: h2::SendStream<Bytes>, recv: h2::RecvStream) -> Self {
        Self {
            send,
            recv,
            recv_buf: Bytes::new(),
            shutdown_sent: false,
            session_owner: None,
        }
    }

    pub fn set_session_owner(&mut self, session: super::naive_client_session::NaiveClientSession) {
        self.session_owner = Some(session);
    }
}

impl AsyncRead for H2MultiStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        credit::poll_read(&mut this.recv, &mut this.recv_buf, cx, buf)
            .map_err(|e| Self::map_error(this.session_owner.as_ref(), "H2 recv error", e))
    }
}

impl AsyncWrite for H2MultiStream {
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

        let this = self.as_mut().get_mut();
        credit::poll_write(&mut this.send, cx, buf, |label, e| {
            Self::map_error(this.session_owner.as_ref(), label, e)
        })
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        // h2 has no per-stream flush; the connection driver handles transmission
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if !self.shutdown_sent {
            match self.send.send_data(Bytes::new(), true) {
                Ok(()) => self.shutdown_sent = true,
                Err(e) => {
                    return Poll::Ready(Err(Self::map_error(
                        self.session_owner.as_ref(),
                        "H2 send END_STREAM failed",
                        e,
                    )));
                }
            }
        }

        // Don't wait for peer ACK; the connection driver transmits END_STREAM reliably
        match self.send.poll_reset(cx) {
            Poll::Ready(_) | Poll::Pending => Poll::Ready(Ok(())),
        }
    }
}

impl AsyncPing for H2MultiStream {
    fn supports_ping(&self) -> bool {
        false
    }

    fn poll_write_ping(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<bool>> {
        Poll::Ready(Ok(false))
    }
}

impl Unpin for H2MultiStream {}

impl AsyncStream for H2MultiStream {}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn cancelled_writes_do_not_strand_credit_on_multiplexed_streams() {
        crate::http2::stream::credit::tests::cancelled(
            H2MultiStream::new,
            |s| s.send.capacity(),
            |s| crate::http2::stream::credit::tests::consume_grant(&mut s.send),
        )
        .await;
    }

    #[tokio::test]
    async fn split_window_credit() {
        for window in [4, 6, 8] {
            crate::http2::stream::credit::tests::transfer(H2MultiStream::new, window, None, |s| {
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
                H2MultiStream::new,
                65535,
                Some(size),
                |s| s.recv.flow_control().used_capacity(),
            )
            .await;
        }
    }

    #[test]
    fn test_h2_multi_stream_is_async_stream() {
        fn assert_async_stream<T: AsyncStream>() {}
        assert_async_stream::<H2MultiStream>();
    }

    #[test]
    fn test_h2_multi_stream_is_unpin() {
        fn assert_unpin<T: Unpin>() {}
        assert_unpin::<H2MultiStream>();
    }

    #[test]
    fn test_h2_multi_stream_is_send_sync() {
        fn assert_send<T: Send>() {}
        fn assert_sync<T: Sync>() {}
        assert_send::<H2MultiStream>();
        assert_sync::<H2MultiStream>();
    }
}

#[cfg(test)]
crate::stream_contract::contract!(
    stream_contract,
    crate::stream_contract::h2_pair(H2MultiStream::new)
);
