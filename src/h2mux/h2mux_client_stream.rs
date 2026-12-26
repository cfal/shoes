//! H2MUX Client Stream
//!
//! Unified client stream that handles:
//! - Lazy response resolution (matches sing-mux's lateHTTPConn pattern)
//! - StreamRequest sent with the first write or on a TCP read or shutdown
//! - Status response read on first read

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use bytes::{BufMut, Bytes, BytesMut};
use h2::client::ResponseFuture;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use crate::address::NetLocation;
use crate::async_stream::{AsyncPing, AsyncStream};
use crate::http2::stream::credit;

use super::h2mux_client_pool::Lease;
use super::h2mux_client_session::H2MuxClientSession;
use super::h2mux_protocol::{
    MAX_ERROR_RESPONSE_LEN, STATUS_ERROR, STATUS_SUCCESS, decode_error_length,
};

/// Client stream that wraps h2 streams with sing-mux protocol handling.
///
/// Combines lazy response resolution with protocol framing:
/// - Stream returns immediately after CONNECT request (lazy pattern)
/// - StreamRequest can also open a TCP stream for a server greeting
/// - Status response is read on first read
pub struct H2MuxClientStream {
    send: h2::SendStream<Bytes>,
    /// Resolved RecvStream (set after first read resolves recv_pending)
    recv: Option<h2::RecvStream>,
    /// Pending receiver for lazy response resolution. It has no deadline: sing-mux servers can send
    /// the response with the target's first data, so a slow target looks like a missing response.
    recv_pending: Option<ResponseFuture>,
    /// Buffered received data
    recv_buf: Bytes,
    /// Whether we've sent END_STREAM
    shutdown_sent: bool,
    /// Encoded stream request bytes to prepend on first write (None after written)
    request_bytes: Option<Bytes>,
    is_tcp: bool,
    /// Destination for logging
    destination: NetLocation,
    /// Whether we've read the status response
    response_read: bool,
    session: H2MuxClientSession,
    /// Set for streams of pooled connections
    _lease: Option<Lease>,
}

impl H2MuxClientStream {
    /// Create a new client stream with lazy response resolution.
    ///
    /// The caller can write immediately; RecvStream is resolved on first read.
    pub fn new(
        send: h2::SendStream<Bytes>,
        response_future: ResponseFuture,
        request_bytes: Bytes,
        destination: NetLocation,
        is_tcp: bool,
        session: H2MuxClientSession,
    ) -> Self {
        Self {
            send,
            recv: None,
            recv_pending: Some(response_future),
            recv_buf: Bytes::new(),
            shutdown_sent: false,
            request_bytes: Some(request_bytes),
            is_tcp,
            destination,
            response_read: false,
            session,
            _lease: None,
        }
    }

    pub(super) fn with_lease(mut self, lease: Lease) -> Self {
        self._lease = Some(lease);
        self
    }

    /// Resolve the pending receiver into a RecvStream.
    fn poll_resolve_recv(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.recv.is_some() {
            return Poll::Ready(Ok(()));
        }

        if let Some(rx) = self.recv_pending.as_mut() {
            match Pin::new(rx).poll(cx) {
                Poll::Ready(Ok(response)) => {
                    self.recv_pending = None;
                    if response.status() != http::StatusCode::OK {
                        return Poll::Ready(Err(io::Error::other(format!(
                            "CONNECT failed with status: {}",
                            response.status()
                        ))));
                    }
                    self.recv = Some(response.into_body());
                    Poll::Ready(Ok(()))
                }
                Poll::Ready(Err(e)) => {
                    self.recv_pending = None;
                    Poll::Ready(Err(self
                        .session
                        .errors
                        .map_with("CONNECT response error", e)))
                }
                Poll::Pending => Poll::Pending,
            }
        } else {
            Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "No receiver available",
            )))
        }
    }

    /// Read and validate the status response from buffered data.
    fn read_status_response(&mut self) -> io::Result<()> {
        if self.recv_buf.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::WouldBlock,
                "need more data for status",
            ));
        }

        let status = self.recv_buf[0];

        match status {
            STATUS_SUCCESS => {
                self.recv_buf = self.recv_buf.slice(1..);
                self.response_read = true;
                log::debug!(
                    "H2MuxClientStream: stream to {} opened successfully",
                    self.destination
                );
                Ok(())
            }
            STATUS_ERROR => {
                // Parse varint-length-prefixed error message
                let error_msg = self.read_error_message()?;
                Err(io::Error::other(format!(
                    "Stream to {} rejected: {}",
                    self.destination, error_msg
                )))
            }
            _ => {
                self.recv_buf = self.recv_buf.slice(1..);
                Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("Invalid status byte: {}", status),
                ))
            }
        }
    }

    /// Read error message with varint length prefix from recv_buf.
    /// Returns WouldBlock if more data is needed.
    fn read_error_message(&mut self) -> io::Result<String> {
        // Need at least status byte + 1 byte for varint
        if self.recv_buf.len() < 2 {
            return Err(io::Error::new(
                io::ErrorKind::WouldBlock,
                "need more data for error message",
            ));
        }

        let (len, prefix_len) = decode_error_length(&self.recv_buf[1..])?.ok_or_else(|| {
            io::Error::new(io::ErrorKind::WouldBlock, "need more data for error length")
        })?;
        let pos = 1 + prefix_len;

        // Check if we have the full message
        let total_len = pos.checked_add(len).ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidData, "h2mux error length overflow")
        })?;
        if self.recv_buf.len() < total_len {
            return Err(io::Error::new(
                io::ErrorKind::WouldBlock,
                "need more data for error message body",
            ));
        }

        // Extract message
        let msg_bytes = &self.recv_buf[pos..total_len];
        let message = String::from_utf8_lossy(msg_bytes).to_string();

        // Consume the bytes
        self.recv_buf = self.recv_buf.slice(total_len..);

        Ok(message)
    }

    fn poll_status_data(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<Option<Bytes>>> {
        let recv = self.recv.as_mut().expect("resolved response");
        let Some(data) = std::task::ready!(credit::poll_data(recv, cx))
            .map_err(|e| self.session.errors.map_with("H2 recv error", e))?
        else {
            return Poll::Ready(Ok(None));
        };
        // Successful responses may share a frame with payload. Releases fragmented
        // rejection bodies immediately so even a one-byte window can progress.
        let consumed = if self.recv_buf.is_empty() && data[0] == STATUS_SUCCESS {
            1
        } else {
            data.len()
        };
        recv.flow_control()
            .release_capacity(consumed)
            .map_err(|e| self.session.errors.map_with("H2 recv error", e))?;
        Poll::Ready(Ok(Some(data)))
    }
}

impl AsyncRead for H2MuxClientStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        // Queues only the bounded request so reads never replace a writer's credit waker.
        if self.is_tcp
            && let Some(header) = self.request_bytes.take()
        {
            // The response path preserves rejections and the underlying transport error.
            let _ = self.send.send_data(header, false);
        }

        // First, resolve the recv stream if not yet done
        if self.recv.is_none() {
            match self.poll_resolve_recv(cx) {
                Poll::Ready(Ok(())) => {}
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }

        // Read and validate status response on first read
        if !self.response_read {
            // Try from buffered data first
            if !self.recv_buf.is_empty() {
                match self.read_status_response() {
                    Ok(()) => {}
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                    Err(e) => return Poll::Ready(Err(e)),
                }
            }

            while !self.response_read {
                match self.poll_status_data(cx) {
                    Poll::Ready(Ok(Some(data))) => {
                        let total_len =
                            self.recv_buf.len().checked_add(data.len()).ok_or_else(|| {
                                io::Error::new(
                                    io::ErrorKind::InvalidData,
                                    "h2mux response length overflow",
                                )
                            })?;
                        let status = self.recv_buf.first().or_else(|| data.first());
                        if status == Some(&STATUS_ERROR) && total_len > MAX_ERROR_RESPONSE_LEN {
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                "h2mux error response exceeds limit",
                            )));
                        }
                        if self.recv_buf.is_empty() {
                            self.recv_buf = data;
                        } else {
                            let mut new_buf = BytesMut::with_capacity(total_len);
                            new_buf.put_slice(&self.recv_buf);
                            new_buf.put_slice(&data);
                            self.recv_buf = new_buf.freeze();
                        }

                        match self.read_status_response() {
                            Ok(()) => break,
                            Err(e) if e.kind() == io::ErrorKind::WouldBlock => continue,
                            Err(e) => return Poll::Ready(Err(e)),
                        }
                    }
                    Poll::Ready(Ok(None)) => {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "EOF while reading stream response",
                        )));
                    }
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                    Poll::Pending => return Poll::Pending,
                }
            }
        }

        let this = self.get_mut();
        credit::poll_read(
            this.recv.as_mut().expect("resolved response"),
            &mut this.recv_buf,
            cx,
            buf,
        )
        .map_err(|e| this.session.errors.map_with("H2 recv error", e))
    }
}

impl AsyncWrite for H2MuxClientStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if buf.is_empty() && self.request_bytes.is_none() {
            return Poll::Ready(Ok(0));
        }
        let this = self.as_mut().get_mut();
        if this.shutdown_sent {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        // Queues the bounded header without competing with a split reader for credit.
        if buf.is_empty()
            && this.is_tcp
            && let Some(header) = &this.request_bytes
        {
            this.send
                .send_data(header.clone(), false)
                .map_err(|e| this.session.errors.map_with("H2 send_data failed", e))?;
            this.request_bytes = None;
            return Poll::Ready(Ok(0));
        }
        let header_len = this.request_bytes.as_ref().map_or(0, Bytes::len);
        this.send.reserve_capacity(header_len + buf.len());
        loop {
            let capacity = std::task::ready!(credit::poll_credit(&mut this.send, cx, |e| {
                this.session.errors.map_with("H2 poll_capacity error", e)
            }))?;
            let header_len = this.request_bytes.as_ref().map_or(0, Bytes::len);
            let n = capacity.saturating_sub(header_len).min(buf.len());
            let data = match &this.request_bytes {
                Some(header) if n == 0 => header.slice(..capacity.min(header_len)),
                Some(header) => {
                    let mut combined = BytesMut::with_capacity(header_len + n);
                    combined.put_slice(header);
                    combined.put_slice(&buf[..n]);
                    combined.freeze()
                }
                None => Bytes::copy_from_slice(&buf[..n]),
            };
            this.send
                .send_data(data, false)
                .map_err(|e| this.session.errors.map_with("H2 send_data failed", e))?;
            if capacity >= header_len {
                this.request_bytes = None;
            } else if let Some(header) = &mut this.request_bytes {
                bytes::Buf::advance(header, capacity);
            }
            if n > 0 || (buf.is_empty() && this.request_bytes.is_none()) {
                return Poll::Ready(Ok(n));
            }
        }
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        if !self.shutdown_sent {
            let last = if self.is_tcp {
                self.request_bytes.clone().unwrap_or_default()
            } else {
                Bytes::new()
            };
            match self.send.send_data(last, true) {
                Ok(()) => {
                    self.request_bytes = None;
                    self.shutdown_sent = true;
                }
                Err(e) => {
                    return Poll::Ready(Err(self
                        .session
                        .errors
                        .map_with("H2 send END_STREAM failed", e)));
                }
            }
        }

        Poll::Ready(Ok(()))
    }
}

impl AsyncPing for H2MuxClientStream {}

impl Unpin for H2MuxClientStream {}

impl AsyncStream for H2MuxClientStream {}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::h2mux::H2MuxOptions;
    use crate::h2mux::h2mux_protocol::{SessionRequest, encode_error_response};
    use shoes_test_support::HANG_LIMIT;
    use tokio::io::AsyncReadExt;

    async fn read_response(frames: Vec<Bytes>) -> io::Result<Vec<u8>> {
        let (client, mut peer) = tokio::io::duplex(65536);
        let peer = tokio::spawn(async move {
            SessionRequest::decode(&mut peer).await.unwrap();
            let mut connection = h2::server::handshake(peer).await.unwrap();
            let (_request, mut response) = connection.accept().await.unwrap().unwrap();
            let mut send = response
                .send_response(http::Response::new(()), false)
                .unwrap();
            for frame in frames {
                send.send_data(frame, false).unwrap();
            }
            send.send_data(Bytes::new(), true).unwrap();
            while connection.accept().await.is_some() {}
        });
        let result = tokio::time::timeout(HANG_LIMIT, async {
            let mut session = H2MuxClientSession::new(client, &H2MuxOptions::default())
                .await
                .unwrap();
            let destination = NetLocation::from_str("example.com:443", None).unwrap();
            let mut stream = session.open_tcp(&destination).await.unwrap();
            let mut result = Vec::new();
            stream.read_to_end(&mut result).await?;
            Ok(result)
        })
        .await;
        peer.abort();
        let _ = peer.await;
        result.expect("response parsing stalled")
    }

    #[tokio::test(start_paused = true)]
    async fn a_response_that_waits_for_the_target_is_not_a_timeout() {
        let (client, mut peer) = tokio::io::duplex(65536);
        tokio::spawn(async move {
            SessionRequest::decode(&mut peer).await.unwrap();
            let mut connection = h2::server::handshake(peer).await.unwrap();
            let (_request, mut respond) = connection.accept().await.unwrap().unwrap();
            tokio::select! {
                _ = connection.accept() => panic!("the client gave up"),
                () = tokio::time::sleep(std::time::Duration::from_secs(600)) => {}
            }
            let mut send = respond
                .send_response(http::Response::new(()), false)
                .unwrap();
            send.send_data(Bytes::from_static(&[STATUS_SUCCESS, b'k']), true)
                .unwrap();
            while connection.accept().await.is_some() {}
        });
        let mut session = H2MuxClientSession::new(client, &H2MuxOptions::default())
            .await
            .unwrap();
        let destination = NetLocation::from_str("example.com:443", None).unwrap();
        let mut stream = session.open_stream(&destination, true).unwrap();
        assert_eq!(stream.read_u8().await.unwrap(), b'k');
    }

    #[tokio::test]
    async fn peer_error_lengths_do_not_panic_or_wait_for_oversized_bodies() {
        for payload in [
            vec![STATUS_ERROR, 0x81, 0x20],
            vec![STATUS_ERROR, 0x80, 0x80, 0],
            vec![STATUS_ERROR, 0xff, 0xff, 0xff, 0xff, 0x0f],
            vec![
                STATUS_ERROR,
                0xff,
                0xff,
                0xff,
                0xff,
                0xff,
                0xff,
                0xff,
                0xff,
                0xff,
                1,
            ],
        ] {
            for frames in [
                vec![Bytes::from(payload.clone())],
                payload
                    .iter()
                    .map(|b| Bytes::copy_from_slice(&[*b]))
                    .collect(),
            ] {
                assert_eq!(
                    read_response(frames).await.unwrap_err().kind(),
                    io::ErrorKind::InvalidData
                );
            }
        }
        let mut oversized = vec![STATUS_ERROR, 0x80, 0x20];
        oversized.extend(vec![b'x'; MAX_ERROR_RESPONSE_LEN]);
        assert_eq!(
            read_response(vec![oversized.into()])
                .await
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidData
        );
    }

    async fn check_response_credit(window: u32) {
        // Keeps session accounting intact while substituting a connection with a tiny receive window.
        let (owner, _peer) = tokio::io::duplex(65536);
        let mut session = H2MuxClientSession::new(owner, &H2MuxOptions::default())
            .await
            .unwrap();
        let dest = NetLocation::from_str("example.com:443", None).unwrap();
        let mut stream = session.open_stream(&dest, true).unwrap();
        let (client, peer) = tokio::io::duplex(65536);
        let (client, driver) = h2::client::Builder::new()
            .initial_window_size(window)
            .handshake::<_, Bytes>(client)
            .await
            .unwrap();
        let client_task = tokio::spawn(driver);
        let mut server = h2::server::handshake(peer).await.unwrap();
        let mut client = client.ready().await.unwrap();
        let (response, send) = client.send_request(http::Request::new(()), false).unwrap();
        stream.send = send;
        stream.recv_pending = Some(response);
        let (_req, mut respond) = server.accept().await.unwrap().unwrap();
        let mut reply = respond
            .send_response(http::Response::new(()), false)
            .unwrap();
        let server_task = tokio::spawn(async move { while server.accept().await.is_some() {} });
        if window == 1 {
            let error = encode_error_response("denied").freeze();
            for byte in error.chunks(1) {
                reply
                    .send_data(Bytes::copy_from_slice(byte), false)
                    .unwrap();
            }
            let err = stream.read_u8().await.unwrap_err();
            assert!(err.to_string().ends_with("rejected: denied"), "{err}");
        } else {
            reply
                .send_data(
                    Bytes::from_static(&[STATUS_SUCCESS, b'a', b'b', b'c']),
                    false,
                )
                .unwrap();
            assert_eq!(stream.read_u8().await.unwrap(), b'a');
            assert_eq!(
                stream.recv.as_mut().unwrap().flow_control().used_capacity(),
                2
            );
            reply
                .send_data(Bytes::from_static(b"defghijklmnop"), true)
                .unwrap();
            let mut rest = Vec::new();
            stream.read_to_end(&mut rest).await.unwrap();
            assert_eq!(rest, b"bcdefghijklmnop");
        }
        assert_eq!(
            stream.recv.as_mut().unwrap().flow_control().used_capacity(),
            0
        );
        client_task.abort();
        server_task.abort();
    }

    #[tokio::test]
    async fn split_window_credit_coalesced_success() {
        for window in [4, 6, 8] {
            tokio::time::timeout(HANG_LIMIT, check_response_credit(window))
                .await
                .unwrap();
        }
    }

    #[tokio::test]
    async fn split_window_credit_fragmented_rejection() {
        tokio::time::timeout(HANG_LIMIT, check_response_credit(1))
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn split_window_credit_skips_empty_payload_frames() {
        let frames = vec![
            Bytes::from_static(&[STATUS_SUCCESS, b'a']),
            Bytes::new(),
            Bytes::from_static(b"bc"),
        ];
        assert_eq!(read_response(frames).await.unwrap(), b"abc");
    }

    #[tokio::test]
    async fn valid_and_truncated_responses_work_across_frames() {
        for len in [0, 127, 128, 4096] {
            let message = "x".repeat(len);
            let encoded = encode_error_response(&message);
            // More small frames would make h2 close the connection for excessive load.
            let frames = encoded
                .chunks(1 + len / 256)
                .map(Bytes::copy_from_slice)
                .collect();
            let error = read_response(frames).await.unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::Other);
            assert_eq!(
                error.to_string(),
                format!("Stream to example.com:443 rejected: {message}")
            );
        }
        for payload in [
            vec![STATUS_ERROR],
            vec![STATUS_ERROR, 0x80],
            vec![STATUS_ERROR, 3, b'x'],
        ] {
            assert_eq!(
                read_response(vec![payload.into()])
                    .await
                    .unwrap_err()
                    .kind(),
                io::ErrorKind::UnexpectedEof
            );
        }
        let mut success = vec![STATUS_SUCCESS];
        success.extend(vec![b'x'; 8192]);
        assert_eq!(
            read_response(vec![success.into()]).await.unwrap(),
            vec![b'x'; 8192]
        );
    }
}

#[cfg(test)]
mod write_tests {
    use super::*;
    use crate::h2mux::{
        H2MuxOptions,
        h2mux_protocol::{SessionRequest, StreamRequest},
    };
    use crate::http2::transport::tests::Fault;
    use shoes_test_support::HANG_LIMIT;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::sync::oneshot;
    use tokio::time::{Duration, timeout};

    enum Scenario {
        Tcp,
        Udp,
        Empty,
        ReplaceSuffix,
        CancelHeader,
        ReadAfterCancel,
        ShutdownAfterCancel,
        CancelReservation,
    }

    async fn exercise(scenario: Scenario, split: isize) {
        let tcp = !matches!(scenario, Scenario::Udp);
        let credit = matches!(scenario, Scenario::CancelReservation);
        timeout(HANG_LIMIT, async {
            let dest = NetLocation::from_str("example.com:443", None).unwrap();
            let mut expected = if tcp {
                StreamRequest::tcp(dest.clone())
            } else {
                StreamRequest::udp(dest.clone(), false)
            }
            .encode()
            .unwrap();
            let window = expected.len().checked_add_signed(split).unwrap();
            let (client, mut peer) = tokio::io::duplex(65536);
            let (tx, rx) = tokio::sync::oneshot::channel();
            let driver = tokio::spawn(async move {
                SessionRequest::decode(&mut peer).await.unwrap();
                let mut conn = h2::server::Builder::new()
                    .initial_window_size(window as u32)
                    .handshake::<_, Bytes>(peer)
                    .await
                    .unwrap();
                let (req, mut response) = conn.accept().await.unwrap().unwrap();
                let mut send = response
                    .send_response(http::Response::new(()), false)
                    .unwrap();
                send.send_data(Bytes::from_static(&[STATUS_SUCCESS, 1]), false)
                    .unwrap();
                assert!(
                    tx.send((req.into_body(), conn.ping_pong().unwrap()))
                        .is_ok()
                );
                while conn.accept().await.is_some() {}
            });
            let mut session = H2MuxClientSession::new(client, &H2MuxOptions::default())
                .await
                .unwrap();
            let mut stream = session.open_stream(&dest, tcp).unwrap();
            let (mut recv, mut ping) = rx.await.unwrap();
            ping.ping(h2::Ping::opaque()).await.unwrap();
            if !tcp {
                assert_eq!(stream.read_u8().await.unwrap(), 1);
                assert!(stream.request_bytes.is_some());
            }
            let mut got = Vec::new();
            if credit {
                stream.write_all(b"x").await.unwrap();
                expected.put_u8(b'x');
            }
            if matches!(
                scenario,
                Scenario::CancelHeader | Scenario::ReadAfterCancel | Scenario::ShutdownAfterCancel
            ) || credit
            {
                assert!(futures::poll!(std::pin::pin!(stream.write(&[42; 64]))).is_pending());
                let data = recv.data().await.unwrap().unwrap();
                got.extend_from_slice(&data);
                assert_eq!(got.len(), window);
                recv.flow_control().release_capacity(data.len()).unwrap();
                if credit {
                    // The second PING fences a WINDOW_UPDATE queued alongside the first.
                    ping.ping(h2::Ping::opaque()).await.unwrap();
                    ping.ping(h2::Ping::opaque()).await.unwrap();
                }
            }
            if matches!(scenario, Scenario::ReplaceSuffix) {
                assert_eq!(stream.write(b"abandoned").await.unwrap(), 2);
                expected.extend_from_slice(b"ab");
            }
            let payload: &[u8] = if matches!(
                scenario,
                Scenario::Empty | Scenario::ReadAfterCancel | Scenario::ShutdownAfterCancel
            ) {
                b""
            } else if credit {
                b"ab"
            } else if tcp {
                b"payload"
            } else {
                b"\x00\x07payload"
            };
            expected.extend_from_slice(payload);
            let write = async {
                if matches!(scenario, Scenario::ReadAfterCancel) {
                    assert_eq!(stream.read_u8().await.unwrap(), 1);
                    assert!(stream.request_bytes.is_none());
                } else if matches!(scenario, Scenario::Empty) {
                    assert_eq!(stream.write(&[]).await.unwrap(), 0);
                    assert!(stream.request_bytes.is_none());
                    assert_eq!(stream.write(&[]).await.unwrap(), 0);
                } else if credit {
                    assert_eq!(stream.send.capacity(), window);
                    crate::http2::stream::credit::tests::consume_grant(&mut stream.send);
                    stream.write_all(b"a").await.unwrap();
                    assert_eq!(stream.send.capacity(), 0);
                    stream.write_all(b"b").await.unwrap();
                } else {
                    stream.write_all(payload).await.unwrap();
                }
                stream.shutdown().await.unwrap();
                assert_eq!(
                    stream.write(b"closed").await.unwrap_err().kind(),
                    io::ErrorKind::BrokenPipe
                );
            };
            let read = tokio::spawn(async move {
                while let Some(data) = recv.data().await {
                    let data = data.unwrap();
                    got.extend_from_slice(&data);
                    if !credit {
                        recv.flow_control().release_capacity(data.len()).unwrap();
                    }
                }
                got
            });
            write.await;
            let got = read.await.unwrap();
            driver.abort();
            assert_eq!(got, expected);
        })
        .await
        .expect("write stalled");
    }

    #[tokio::test]
    async fn split_payload() {
        exercise(Scenario::Tcp, 2).await;
    }

    #[tokio::test]
    async fn split_tcp() {
        for split in [-2, 0] {
            exercise(Scenario::Tcp, split).await;
        }
    }

    #[tokio::test]
    async fn split_udp() {
        for split in [-2, 0, 2] {
            exercise(Scenario::Udp, split).await;
        }
    }

    #[tokio::test]
    async fn cancelled_header() {
        exercise(Scenario::CancelHeader, -2).await;
        exercise(Scenario::ReadAfterCancel, -2).await;
        exercise(Scenario::ShutdownAfterCancel, -2).await;
    }

    #[tokio::test]
    async fn cancelled_reservation() {
        exercise(Scenario::CancelReservation, 1).await;
    }

    #[tokio::test]
    async fn empty_write_sends_only_request() {
        for split in [-2, 0, 32] {
            exercise(Scenario::Empty, split).await;
        }
    }

    #[tokio::test]
    async fn first_write_reports_payload_before_window_update() {
        exercise(Scenario::ReplaceSuffix, 2).await;
    }

    #[tokio::test]
    async fn relay_receives_server_banner_before_client_payload() {
        banner(false).await;
    }

    #[tokio::test]
    async fn relay_receives_server_banner_after_immediate_half_close() {
        banner(true).await;
    }

    async fn banner(half_close: bool) {
        use std::sync::Arc;
        use tokio::task::JoinSet;
        // SHUTDOWN_TIMEOUT would end this relay's copy on its own.
        let limit = crate::util::SHUTDOWN_TIMEOUT - Duration::from_secs(1);
        timeout(limit, async {
            let target = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let dest =
                NetLocation::from_str(&target.local_addr().unwrap().to_string(), None).unwrap();
            let mut tasks = JoinSet::new();
            let (confirmed, received) = tokio::sync::oneshot::channel();
            tasks.spawn(async move {
                let (mut socket, _) = target.accept().await.unwrap();
                socket.write_all(b"220 ready\r\n").await.unwrap();
                let mut byte = [0];
                let n = socket.read(&mut byte).await.unwrap();
                confirmed.send(byte[..n].to_vec()).unwrap();
            });
            let resolver = Arc::new(crate::resolver::NativeResolver::new());
            let selector = crate::tcp_factory::tcp_client_handler_factory::create_test_selector(
                vec![Default::default()],
                resolver.clone(),
            )
            .unwrap();
            let (client, server) = tokio::io::duplex(65536);
            tasks.spawn(async move {
                crate::h2mux::handle_h2mux_session(
                    server,
                    None,
                    false,
                    Arc::new(selector),
                    resolver,
                )
                .await
                .unwrap();
            });
            let mut session = H2MuxClientSession::new(client, &H2MuxOptions::default())
                .await
                .unwrap();
            let mut stream = session.open_tcp(&dest).await.unwrap();
            let (mut app, mut relay) = tokio::io::duplex(1024);
            if half_close {
                app.shutdown().await.unwrap();
            }
            tasks.spawn(async move {
                crate::copy_bidirectional::copy_spliceable(
                    &mut relay,
                    &mut *stream,
                    false,
                    Some(crate::util::SHUTDOWN_TIMEOUT),
                )
                .await
                .unwrap();
            });
            let mut banner = [0; 11];
            app.read_exact(&mut banner).await.unwrap();
            assert_eq!(&banner, b"220 ready\r\n");
            if half_close {
                assert!(received.await.unwrap().is_empty());
            } else {
                app.write_u8(42).await.unwrap();
                assert_eq!(received.await.unwrap(), [42]);
            }
        })
        .await
        .expect("server banner stalled");
    }

    async fn zero_window() -> (
        H2MuxClientStream,
        h2::server::SendResponse<Bytes>,
        h2::RecvStream,
        oneshot::Sender<()>,
        Fault,
    ) {
        let (client, mut peer) = tokio::io::duplex(65536);
        let (accepted, rx) = oneshot::channel();
        let (grant, release) = oneshot::channel();
        tokio::spawn(async move {
            SessionRequest::decode(&mut peer).await.unwrap();
            let mut conn = h2::server::Builder::new()
                .initial_window_size(0)
                .handshake::<_, Bytes>(peer)
                .await
                .unwrap();
            let (req, response) = conn.accept().await.unwrap().unwrap();
            assert!(
                accepted
                    .send((response, req.into_body(), conn.ping_pong().unwrap()))
                    .is_ok()
            );
            tokio::select! {
                result = release => {
                    if result.is_ok() {
                        conn.set_initial_window_size(64).unwrap();
                    }
                }
                _ = conn.accept() => return,
            }
            while conn.accept().await.is_some() {}
        });
        let fault = Fault::new(crate::resources::exhausted);
        let mut session = H2MuxClientSession::new(fault.wrap(client), &H2MuxOptions::default())
            .await
            .unwrap();
        let dest = NetLocation::from_str("example.com:443", None).unwrap();
        let stream = session.open_stream(&dest, true).unwrap();
        let (response, recv, mut ping) = rx.await.unwrap();
        ping.ping(h2::Ping::opaque()).await.unwrap();
        (stream, response, recv, grant, fault)
    }

    #[tokio::test]
    async fn rejection_does_not_wait_for_send_credit() {
        timeout(HANG_LIMIT, async {
            for forbidden in [true, false] {
                let (mut stream, mut response, _recv, _grant, _fault) = zero_window().await;
                let mut send = response
                    .send_response(
                        http::Response::builder()
                            .status(if forbidden { 403 } else { 200 })
                            .body(())
                            .unwrap(),
                        false,
                    )
                    .unwrap();
                if !forbidden {
                    send.send_data(
                        crate::h2mux::h2mux_protocol::encode_error_response("denied").freeze(),
                        false,
                    )
                    .unwrap();
                }
                let err = stream.read_u8().await.unwrap_err();
                assert!(
                    err.to_string()
                        .contains(if forbidden { "403" } else { "denied" }),
                    "{err}"
                );
            }
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn failed_connection_preserves_transport_error_before_first_write() {
        timeout(HANG_LIMIT, async {
            let (mut stream, _response, _recv, _grant, fault) = zero_window().await;
            fault.inject();
            while stream.session.is_ready() {
                tokio::task::yield_now().await;
            }
            let err = stream.read_u8().await.unwrap_err();
            assert!(crate::clash_api::probes::local_failure(&err), "{err}");
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn split_reader_preserves_writer_wakeup() {
        split_write(false).await;
        split_write(true).await;
    }

    async fn split_write(empty_first: bool) {
        timeout(HANG_LIMIT, async {
            let (stream, mut response, mut recv, grant, _fault) = zero_window().await;
            let mut expected = stream.request_bytes.clone().unwrap().to_vec();
            expected.extend_from_slice(b"hello");
            let (mut reader, mut writer) = tokio::io::split(stream);
            let (waiting, blocked) = oneshot::channel();
            let task = tokio::spawn(async move {
                let mut write = std::pin::pin!(async {
                    if empty_first {
                        assert_eq!(writer.write(&[]).await.unwrap(), 0);
                    }
                    writer.write_all(b"hello").await
                });
                assert!(futures::poll!(&mut write).is_pending());
                waiting.send(()).unwrap();
                write.await.unwrap();
            });
            blocked.await.unwrap();
            assert!(futures::poll!(std::pin::pin!(reader.read_u8())).is_pending());
            grant.send(()).unwrap();
            let _send = response
                .send_response(http::Response::new(()), false)
                .unwrap();
            task.await.unwrap();
            let mut got = Vec::new();
            while got.len() < expected.len() {
                got.extend_from_slice(&recv.data().await.unwrap().unwrap());
            }
            assert_eq!(got, expected);
        })
        .await
        .expect("writer lost its wakeup");
    }
}

#[cfg(test)]
include!("h2mux_client_stream_contract.rs");
