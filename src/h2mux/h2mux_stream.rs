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
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        // Return buffered data first
        if !self.recv_buf.is_empty() {
            let to_copy = self.recv_buf.len().min(buf.remaining());
            buf.put_slice(&self.recv_buf[..to_copy]);
            self.recv_buf = self.recv_buf.slice(to_copy..);
            log::trace!("H2MuxStream: returning {} buffered bytes", to_copy);
            return Poll::Ready(Ok(()));
        }

        // Poll for more data
        match Pin::new(&mut self.recv).poll_data(cx) {
            Poll::Ready(Some(Ok(data))) => {
                // Release capacity so the sender can send more
                let len = data.len();
                let _ = self.recv.flow_control().release_capacity(len);

                let to_copy = data.len().min(buf.remaining());
                buf.put_slice(&data[..to_copy]);

                if to_copy < data.len() {
                    self.recv_buf = data.slice(to_copy..);
                }

                log::trace!("H2MuxStream: poll_data returned {} bytes", len);
                Poll::Ready(Ok(()))
            }
            Poll::Ready(Some(Err(e))) => {
                log::trace!("H2MuxStream: poll_data error: {}", e);
                Poll::Ready(Err(io::Error::other(format!("H2 recv error: {e}"))))
            }
            Poll::Ready(None) => {
                log::trace!("H2MuxStream: poll_data returned EOF");
                Poll::Ready(Ok(()))
            }
            Poll::Pending => {
                log::trace!("H2MuxStream: poll_data pending");
                Poll::Pending
            }
        }
    }
}

pub(super) fn poll_credit(
    send: &mut h2::SendStream<Bytes>,
    cx: &mut Context<'_>,
    map_error: impl FnOnce(h2::Error) -> io::Error,
) -> Poll<io::Result<usize>> {
    loop {
        // h2 only notifies on increases, including after a cancelled reservation.
        let capacity = send.capacity();
        if capacity > 0 {
            return Poll::Ready(Ok(capacity));
        }
        match std::task::ready!(send.poll_capacity(cx)) {
            Some(Ok(_)) => continue,
            Some(Err(e)) => return Poll::Ready(Err(map_error(e))),
            None => {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "H2 stream closed",
                )));
            }
        }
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
        self.send.reserve_capacity(buf.len());
        let capacity = std::task::ready!(poll_credit(&mut self.send, cx, |e| io::Error::other(
            format!("H2 poll_capacity error: {e}")
        )))?;
        let n = capacity.min(buf.len());
        self.send
            .send_data(Bytes::copy_from_slice(&buf[..n]), false)
            .map_err(|e| io::Error::other(format!("H2 send_data failed: {e}")))?;
        Poll::Ready(Ok(n))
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
        use tokio::io::AsyncWriteExt;
        use tokio::sync::{mpsc, oneshot};
        use tokio::task::JoinSet;
        use tokio::time::{Duration, timeout};

        timeout(Duration::from_secs(5), async {
            let (client, server) = tokio::io::duplex(8192);
            let (accepted_tx, mut accepted_rx) = mpsc::channel(3);
            let (release_tx, release_rx) = oneshot::channel();
            let (updated_tx, updated_rx) = oneshot::channel();
            let mut drivers = JoinSet::new();
            drivers.spawn(async move {
                let mut connection = h2::server::Builder::new()
                    .initial_window_size(0)
                    .handshake::<_, Bytes>(server)
                    .await
                    .unwrap();
                for _ in 0..3 {
                    let (request, mut response) = connection.accept().await.unwrap().unwrap();
                    let send = response
                        .send_response(http::Response::new(()), false)
                        .unwrap();
                    accepted_tx.send((send, request.into_body())).await.unwrap();
                }
                tokio::select! {
                    result = release_rx => result.unwrap(),
                    _ = connection.accept() => panic!("unexpected stream"),
                }
                connection.set_initial_window_size(64).unwrap();
                updated_tx.send(()).unwrap();
                while connection.accept().await.is_some() {}
            });
            let (mut request, mut connection) = h2::client::handshake(client).await.unwrap();
            let mut ping = connection.ping_pong().unwrap();
            drivers.spawn(async move { connection.await.unwrap() });
            let mut streams = Vec::new();
            let mut peers = Vec::new();
            for _ in 0..3 {
                request = request.ready().await.unwrap();
                let (response, send) = request
                    .send_request(
                        http::Request::builder()
                            .method("CONNECT")
                            .uri("example.com:443")
                            .body(())
                            .unwrap(),
                        false,
                    )
                    .unwrap();
                let recv = response.await.unwrap().into_body();
                peers.push(accepted_rx.recv().await.unwrap());
                let mut stream = H2MuxStream::new(send, recv);
                std::future::poll_fn(|cx| {
                    assert!(Pin::new(&mut stream).poll_write(cx, &[42; 64]).is_pending());
                    Poll::Ready(())
                })
                .await;
                streams.push(stream);
            }

            release_tx.send(()).unwrap();
            updated_rx.await.unwrap();
            // The PING reply fences the server's window update before smaller retries.
            ping.ping(h2::Ping::opaque()).await.unwrap();
            for stream in &mut streams {
                assert_eq!(stream.send.capacity(), 64);
                stream.write_all(b"a").await.unwrap();
                assert_eq!(stream.send.capacity(), 0, "surplus credit was not returned");
                timeout(Duration::from_secs(1), stream.write_all(b"b"))
                    .await
                    .expect("write stalled despite unused capacity")
                    .unwrap();
                assert_eq!(stream.write(&[]).await.unwrap(), 0);
                stream.shutdown().await.unwrap();
                assert_eq!(
                    stream.write(b"after shutdown").await.unwrap_err().kind(),
                    io::ErrorKind::BrokenPipe
                );
            }
            for (_send, mut recv) in peers {
                let mut received = Vec::new();
                while let Some(data) = recv.data().await {
                    let data = data.unwrap();
                    received.extend_from_slice(&data);
                    recv.flow_control().release_capacity(data.len()).unwrap();
                }
                assert_eq!(received, b"ab");
            }
            drivers.shutdown().await;
        })
        .await
        .unwrap();
    }
}

#[cfg(test)]
crate::stream_contract::contract!(
    stream_contract,
    crate::stream_contract::h2_pair(H2MuxStream::new)
);
