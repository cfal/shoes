//! H2MUX Padding Layer
//!
//! Wraps a connection to pad the first 16 read/write operations.
//! This is applied BEFORE the HTTP/2 layer, directly on the raw stream.
//!
//! Frame format (for first 16 operations):
//! ```text
//! +------------------+-----------------+-------------+-------------+
//! | Original Length  | Padding Length  | Data        | Padding     |
//! | (2 bytes BE)     | (2 bytes BE)    | (variable)  | (256-767 B) |
//! +------------------+-----------------+-------------+-------------+
//! ```

use std::io;
use std::mem;
use std::pin::Pin;
use std::task::{Context, Poll};

use bytes::{BufMut, BytesMut};
use rand::RngExt;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use crate::async_stream::{AsyncPing, AsyncStream};
use crate::drain::{poll_drain, poll_progress};

use super::h2mux_protocol::{MAX_PADDING, MIN_PADDING};

const FIRST_PADDINGS: usize = 16;
const HEADER_SIZE: usize = 4;
const MAX_PAYLOAD_SIZE: usize = 65535;
const SKIP_BUF_SIZE: usize = 1024;

/// Read state machine for padding layer.
#[derive(Debug, Clone, Copy)]
enum ReadState {
    /// Reading 4-byte frame header
    Header { pos: usize },
    /// Delivering frame data to caller
    Data {
        remaining: usize,
        padding_after: usize,
    },
    /// Skipping padding bytes after data
    SkipPadding { remaining: usize },
    /// Direct passthrough (padding phase complete)
    Passthrough,
}

/// Write state machine for padding layer.
#[derive(Debug, Clone, Copy)]
enum WriteState {
    /// Ready to accept new write
    Ready,
    /// Frame partially written, already reported Ok, need to flush before next write
    Partial { pos: usize },
    /// Direct passthrough (padding phase complete)
    Passthrough,
}

/// Stream wrapper that pads the first 16 read/write operations.
pub struct H2MuxPaddingStream<S> {
    inner: S,
    // Read state
    read_state: ReadState,
    read_count: usize,
    read_header: [u8; HEADER_SIZE],
    skip_buf: [u8; SKIP_BUF_SIZE],
    // Write state
    write_state: WriteState,
    write_count: usize,
    write_buffer: BytesMut,
}

impl<S> H2MuxPaddingStream<S> {
    pub fn new(inner: S) -> Self {
        Self {
            inner,
            read_state: ReadState::Header { pos: 0 },
            read_count: 0,
            read_header: [0u8; HEADER_SIZE],
            skip_buf: [0u8; SKIP_BUF_SIZE],
            write_state: WriteState::Ready,
            write_count: 0,
            write_buffer: BytesMut::with_capacity(
                HEADER_SIZE + MAX_PAYLOAD_SIZE + MAX_PADDING as usize,
            ),
        }
    }

    /// Transitions write state after buffer is fully flushed.
    fn finish_write_flush(&mut self) {
        self.write_buffer.clear();
        self.write_count += 1;
        if self.write_count >= FIRST_PADDINGS {
            let _ = mem::take(&mut self.write_buffer);
            self.write_state = WriteState::Passthrough;
        } else {
            self.write_state = WriteState::Ready;
        }
    }
}

impl<S: Unpin> Unpin for H2MuxPaddingStream<S> {}

impl<S: AsyncRead + Unpin> AsyncRead for H2MuxPaddingStream<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();

        loop {
            match this.read_state {
                ReadState::Passthrough => {
                    return Pin::new(&mut this.inner).poll_read(cx, buf);
                }

                ReadState::Header { mut pos } => {
                    while pos < HEADER_SIZE {
                        let mut temp_buf = ReadBuf::new(&mut this.read_header[pos..]);
                        match Pin::new(&mut this.inner).poll_read(cx, &mut temp_buf) {
                            Poll::Ready(Ok(())) => {
                                let n = temp_buf.filled().len();
                                if n == 0 {
                                    if pos == 0 {
                                        return Poll::Ready(Ok(()));
                                    }
                                    return Poll::Ready(Err(io::Error::new(
                                        io::ErrorKind::UnexpectedEof,
                                        "EOF while reading padding frame header",
                                    )));
                                }
                                pos += n;
                            }
                            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                            Poll::Pending => {
                                this.read_state = ReadState::Header { pos };
                                return Poll::Pending;
                            }
                        }
                    }

                    // Header complete, parse it
                    let data_len =
                        u16::from_be_bytes([this.read_header[0], this.read_header[1]]) as usize;
                    let padding_len =
                        u16::from_be_bytes([this.read_header[2], this.read_header[3]]) as usize;
                    this.read_count += 1;

                    if data_len == 0 {
                        this.read_state = ReadState::SkipPadding {
                            remaining: padding_len,
                        };
                    } else {
                        this.read_state = ReadState::Data {
                            remaining: data_len,
                            padding_after: padding_len,
                        };
                    }
                }

                ReadState::Data {
                    remaining,
                    padding_after,
                } => {
                    let to_read = remaining.min(buf.remaining());
                    let mut temp_buf = ReadBuf::new(buf.initialize_unfilled_to(to_read));
                    match Pin::new(&mut this.inner).poll_read(cx, &mut temp_buf) {
                        Poll::Ready(Ok(())) => {
                            let n = temp_buf.filled().len();
                            if n == 0 {
                                return Poll::Ready(Err(io::Error::new(
                                    io::ErrorKind::UnexpectedEof,
                                    "EOF while reading padding frame data",
                                )));
                            }
                            buf.advance(n);
                            let new_remaining = remaining - n;
                            if new_remaining == 0 {
                                this.read_state = ReadState::SkipPadding {
                                    remaining: padding_after,
                                };
                            } else {
                                this.read_state = ReadState::Data {
                                    remaining: new_remaining,
                                    padding_after,
                                };
                            }
                            return Poll::Ready(Ok(()));
                        }
                        Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                        Poll::Pending => return Poll::Pending,
                    }
                }

                ReadState::SkipPadding { mut remaining } => {
                    while remaining > 0 {
                        let skip_len = remaining.min(SKIP_BUF_SIZE);
                        let mut temp_buf = ReadBuf::new(&mut this.skip_buf[..skip_len]);
                        match Pin::new(&mut this.inner).poll_read(cx, &mut temp_buf) {
                            Poll::Ready(Ok(())) => {
                                let n = temp_buf.filled().len();
                                if n == 0 {
                                    this.read_state = ReadState::SkipPadding { remaining };
                                    return Poll::Ready(Ok(()));
                                }
                                remaining -= n;
                            }
                            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                            Poll::Pending => {
                                this.read_state = ReadState::SkipPadding { remaining };
                                return Poll::Pending;
                            }
                        }
                    }

                    // Padding complete, transition to next state
                    if this.read_count >= FIRST_PADDINGS {
                        this.read_state = ReadState::Passthrough;
                    } else {
                        this.read_state = ReadState::Header { pos: 0 };
                    }
                }
            }
        }
    }
}

impl<S: AsyncWrite + Unpin> H2MuxPaddingStream<S> {
    fn poll_frame(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if let WriteState::Partial { pos } = &mut self.write_state {
            std::task::ready!(poll_drain(&mut self.inner, cx, &self.write_buffer, pos))?;
            self.finish_write_flush();
        }
        Poll::Ready(Ok(()))
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for H2MuxPaddingStream<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        std::task::ready!(this.poll_frame(cx))?;
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if matches!(this.write_state, WriteState::Passthrough) {
            return poll_progress(&mut this.inner, cx, buf);
        }
        // Build padded frame
        let payload_len = buf.len().min(MAX_PAYLOAD_SIZE);
        let payload = &buf[..payload_len];
        let padding_len = rand::rng().random_range(MIN_PADDING..=MAX_PADDING) as usize;

        this.write_buffer.clear();
        this.write_buffer.put_u16(payload_len as u16);
        this.write_buffer.put_u16(padding_len as u16);
        this.write_buffer.put_slice(payload);
        this.write_buffer
            .resize(HEADER_SIZE + payload_len + padding_len, 0);

        let pos = match poll_progress(&mut this.inner, cx, &this.write_buffer) {
            Poll::Ready(Ok(n)) => n,
            result => {
                // No prefix reached the wire, so the caller still owns the payload.
                this.write_buffer.clear();
                return result;
            }
        };
        if pos == this.write_buffer.len() {
            this.finish_write_flush();
        } else {
            this.write_state = WriteState::Partial { pos };
        }
        Poll::Ready(Ok(payload_len))
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        std::task::ready!(this.poll_frame(cx))?;
        Pin::new(&mut this.inner).poll_flush(cx)
    }
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        std::task::ready!(this.poll_frame(cx))?;
        Pin::new(&mut this.inner).poll_shutdown(cx)
    }
}

impl<S: AsyncStream> AsyncPing for H2MuxPaddingStream<S> {
    fn supports_ping(&self) -> bool {
        self.inner.supports_ping()
    }

    fn poll_write_ping(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<bool>> {
        Pin::new(&mut self.inner).poll_write_ping(cx)
    }
}

impl<S: AsyncStream> AsyncStream for H2MuxPaddingStream<S> {
    fn peer_addr(&self) -> Option<std::net::SocketAddr> {
        self.inner.peer_addr()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use shoes_test_support::HANG_LIMIT;
    use tokio::io::{AsyncReadExt, AsyncWriteExt, duplex};
    use tokio::time::timeout;

    #[derive(Clone, Copy, Debug)]
    enum ResumeWrite {
        Pending,
        Partial,
        Flush,
        Shutdown,
    }

    async fn read_transition_preserves_outbound_frame(resume: ResumeWrite) {
        timeout(HANG_LIMIT, async {
            let (mut inbound, reader) = duplex(16 * 1024);
            let (mut writer, mut outbound) = duplex(8);
            let initially_pending = matches!(resume, ResumeWrite::Pending);
            if initially_pending {
                writer.write_all(&[0xff; 8]).await.unwrap();
            }
            let mut stream = H2MuxPaddingStream::new(tokio::io::join(reader, writer));
            let payload = b"outbound data held behind backpressure";

            if initially_pending {
                assert!(futures::poll!(std::pin::pin!(stream.write(payload))).is_pending());
                assert!(matches!(stream.write_state, WriteState::Ready));
            } else {
                assert_eq!(stream.write(payload).await.unwrap(), payload.len());
                assert!(matches!(stream.write_state, WriteState::Partial { .. }));
            }
            let mut expected_wire = stream.write_buffer.to_vec();
            if initially_pending {
                assert!(expected_wire.is_empty());
                stream.flush().await.unwrap();
            } else {
                assert!(futures::poll!(std::pin::pin!(stream.flush())).is_pending());
            }

            for i in 0..FIRST_PADDINGS {
                inbound.write_all(&[0, 1, 1, 0]).await.unwrap();
                inbound.write_all(&[i as u8]).await.unwrap();
                inbound.write_all(&[0; 256]).await.unwrap();
            }
            inbound.write_all(b"raw inbound tail").await.unwrap();
            inbound.shutdown().await.unwrap();
            let mut received = Vec::new();
            stream.read_to_end(&mut received).await.unwrap();
            let mut expected = (0..FIRST_PADDINGS as u8).collect::<Vec<_>>();
            expected.extend_from_slice(b"raw inbound tail");
            assert_eq!(received, expected);
            assert!(matches!(stream.read_state, ReadState::Passthrough));
            assert_eq!(stream.write_count, 0);

            let finish_write = async {
                match resume {
                    ResumeWrite::Pending => {
                        assert_eq!(stream.write(payload).await.unwrap(), payload.len());
                        expected_wire = stream.write_buffer.to_vec();
                        assert_eq!(&expected_wire[4..4 + payload.len()], payload);
                    }
                    ResumeWrite::Partial => {
                        assert_eq!(stream.write(&[]).await.unwrap(), 0);
                    }
                    ResumeWrite::Flush => stream.flush().await.unwrap(),
                    ResumeWrite::Shutdown => {}
                }
                stream.shutdown().await.unwrap();
            };
            let receive_wire = async {
                if initially_pending {
                    let mut prefix = [0; 8];
                    outbound.read_exact(&mut prefix).await.unwrap();
                    assert_eq!(prefix, [0xff; 8]);
                }
                let mut wire = Vec::new();
                outbound.read_to_end(&mut wire).await.unwrap();
                wire
            };
            let ((), wire) = tokio::join!(finish_write, receive_wire);
            assert_eq!(wire, expected_wire, "resume via {resume:?}");
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn read_padding_transition_preserves_pending_write() {
        read_transition_preserves_outbound_frame(ResumeWrite::Pending).await;
    }

    #[tokio::test]
    async fn read_padding_transition_preserves_partial_write() {
        for resume in [
            ResumeWrite::Partial,
            ResumeWrite::Flush,
            ResumeWrite::Shutdown,
        ] {
            read_transition_preserves_outbound_frame(resume).await;
        }
    }

    #[tokio::test]
    async fn test_padding_write_read_roundtrip() {
        let (client, server) = duplex(65536);

        let mut client_stream = H2MuxPaddingStream::new(client);
        let mut server_stream = H2MuxPaddingStream::new(server);

        // Write data from client
        let data = b"Hello, World!";
        client_stream.write_all(data).await.unwrap();
        client_stream.flush().await.unwrap();

        // Read data on server
        let mut buf = vec![0u8; 100];
        let n = server_stream.read(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], data);
    }

    #[tokio::test]
    async fn test_padding_multiple_frames() {
        let (client, server) = duplex(65536);

        let mut client_stream = H2MuxPaddingStream::new(client);
        let mut server_stream = H2MuxPaddingStream::new(server);

        // Write multiple frames
        for i in 0..5 {
            let data = format!("Message {}", i);
            client_stream.write_all(data.as_bytes()).await.unwrap();
        }
        client_stream.flush().await.unwrap();

        // Read all messages
        let mut buf = vec![0u8; 1024];
        let mut total = String::new();
        for _ in 0..5 {
            let n = server_stream.read(&mut buf).await.unwrap();
            total.push_str(std::str::from_utf8(&buf[..n]).unwrap());
        }
        assert!(total.contains("Message 0"));
        assert!(total.contains("Message 4"));
    }

    #[tokio::test]
    async fn test_padding_transition_after_16_operations() {
        let (client, server) = duplex(65536);

        let mut client_stream = H2MuxPaddingStream::new(client);
        let mut server_stream = H2MuxPaddingStream::new(server);

        // Write 16 padded frames
        for i in 0..16 {
            let data = format!("Padded {}", i);
            client_stream.write_all(data.as_bytes()).await.unwrap();
        }

        // Write 17th frame (should be raw)
        let raw_data = b"Raw data after padding";
        client_stream.write_all(raw_data).await.unwrap();
        client_stream.flush().await.unwrap();

        // Read all 17 messages
        let mut buf = vec![0u8; 100];
        for i in 0..16 {
            let n = server_stream.read(&mut buf).await.unwrap();
            let expected = format!("Padded {}", i);
            assert_eq!(&buf[..n], expected.as_bytes());
        }

        // Read raw message
        let n = server_stream.read(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], raw_data);
    }

    #[tokio::test]
    async fn test_padding_large_write_fragmentation() {
        let (client, server) = duplex(256 * 1024);

        let mut client_stream = H2MuxPaddingStream::new(client);
        let mut server_stream = H2MuxPaddingStream::new(server);

        // Write data larger than MAX_PAYLOAD_SIZE (65535)
        let large_data = vec![0xABu8; 70000];
        let written = client_stream.write(&large_data).await.unwrap();

        // Should only write up to MAX_PAYLOAD_SIZE in one call
        assert!(written <= MAX_PAYLOAD_SIZE);

        client_stream.flush().await.unwrap();

        // Read should get the fragmented data
        let mut buf = vec![0u8; 70000];
        let n = server_stream.read(&mut buf).await.unwrap();
        assert_eq!(n, written);
        assert_eq!(&buf[..n], &large_data[..written]);
    }

    #[tokio::test]
    async fn test_padding_bidirectional() {
        let (client, server) = duplex(65536);

        let mut client_stream = H2MuxPaddingStream::new(client);
        let mut server_stream = H2MuxPaddingStream::new(server);

        // Client sends
        client_stream.write_all(b"Request").await.unwrap();
        client_stream.flush().await.unwrap();

        // Server receives and responds
        let mut buf = vec![0u8; 100];
        let n = server_stream.read(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"Request");

        server_stream.write_all(b"Response").await.unwrap();
        server_stream.flush().await.unwrap();

        // Client receives response
        let n = client_stream.read(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"Response");
    }

    #[tokio::test]
    async fn test_padding_empty_write() {
        let (client, _server) = duplex(65536);
        let mut client_stream = H2MuxPaddingStream::new(client);

        // Empty write should return 0
        let n = client_stream.write(&[]).await.unwrap();
        assert_eq!(n, 0);
    }

    #[test]
    fn test_padding_constants() {
        // Verify padding range
        assert_eq!(MIN_PADDING, 256);
        assert_eq!(MAX_PADDING, 767);
        assert_eq!(FIRST_PADDINGS, 16);
    }
}

#[cfg(test)]
mod write_tests {
    use super::*;
    use crate::drain::ShortWriter;
    use tokio::io::AsyncWriteExt;

    #[tokio::test]
    async fn zero_write() {
        let mut stream = H2MuxPaddingStream::new(ShortWriter::default());
        stream.inner.zero = true;
        assert_eq!(stream.write(&[]).await.unwrap(), 0);
        assert_eq!(
            stream.write(b"x").await.unwrap_err().kind(),
            io::ErrorKind::WriteZero
        );
    }

    #[tokio::test]
    async fn partial_drain() {
        for op in 0..3 {
            for zero in [true, false] {
                let mut stream = H2MuxPaddingStream::new(ShortWriter::default());
                stream.write_all(b"abc").await.unwrap();
                let frame = stream.write_buffer.clone();
                stream.inner.zero = zero;
                stream.inner.pending_at = Some(2);
                let result = match op {
                    0 => stream.write(&[]).await.map(|_| ()),
                    1 => stream.flush().await,
                    _ => stream.shutdown().await,
                };
                if zero {
                    assert_eq!(result.unwrap_err().kind(), io::ErrorKind::WriteZero)
                } else {
                    result.unwrap();
                    assert_eq!(*stream.inner.bytes.lock().unwrap(), frame);
                }
            }
        }
    }
    async fn cancelled() -> H2MuxPaddingStream<ShortWriter> {
        let mut stream = H2MuxPaddingStream::new(ShortWriter::default());
        stream.inner.pending_at = Some(0);
        assert!(futures::poll!(std::pin::pin!(stream.write(b"abandoned"))).is_pending());
        stream
    }

    #[tokio::test]
    async fn shorter_retry() {
        let mut stream = cancelled().await;
        assert_eq!(stream.write(b"x").await.unwrap(), 1);
        stream.flush().await.unwrap();
        assert_eq!(&stream.inner.bytes.lock().unwrap()[..2], &[0, 1]);
        assert_eq!(stream.inner.bytes.lock().unwrap()[4], b'x');
    }

    #[tokio::test]
    async fn cancelled_flush() {
        let mut stream = cancelled().await;
        stream.flush().await.unwrap();
        assert!(stream.inner.bytes.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn cancelled_shutdown() {
        let mut stream = cancelled().await;
        stream.shutdown().await.unwrap();
        assert!(stream.inner.bytes.lock().unwrap().is_empty());
    }
}

#[cfg(test)]
crate::stream_contract::contract!(
    stream_contract,
    crate::stream_contract::byte_cases(
        |a, b| (H2MuxPaddingStream::new(a), H2MuxPaddingStream::new(b)),
        crate::stream_contract::Close::TruncatedHeader
    )
);
