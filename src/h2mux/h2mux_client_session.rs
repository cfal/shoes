//! H2MUX Client Session
//!
//! Manages a single HTTP/2 connection for multiplexing multiple streams.
//! Matches sing-mux behavior: PINGs a silent connection to detect whether it is dead,
//! Streams keep their driver alive; the last owner starts a bounded drain.

use std::io;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::{Context, Poll, Waker};

use bytes::Bytes;
use h2::{Ping, PingPong};
use http::{Method, Request, Version};
use log::debug;
use parking_lot::Mutex;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::oneshot;
use tokio::time::Instant;

use crate::address::NetLocation;
use crate::async_stream::AsyncStream;
use crate::http2::transport::TransportErrors;

use super::activity_tracker::{
    PING_INTERVAL, PING_TIMEOUT, SHUTDOWN_DRAIN_TIMEOUT, STREAM_OPEN_TIMEOUT,
};
use super::h2mux_client_stream::H2MuxClientStream;
use super::h2mux_padding::H2MuxPaddingStream;
use super::h2mux_protocol::SessionRequest;
use super::{H2MuxOptions, MuxProtocol};

/// HTTP/2 window and frame size configuration.
const STREAM_WINDOW_SIZE: u32 = 256 * 1024; // 256 KB per stream
// Matches Go's http2 client. Streams are bounded by their own window, and a smaller shared one
// would let a few paused streams stall the others.
const CONNECTION_WINDOW_SIZE: u32 = 1 << 30;
const MAX_FRAME_SIZE: u32 = 16 * 1024;
/// Streams allowed before the server announces its own limit (matches Go's http2 client).
pub(super) const INITIAL_MAX_STREAMS: usize = 100;

/// Client session managing multiplexed streams over a single H2 connection.
///
/// Matches sing-mux behavior:
/// - PING after 30s without received data - detects dead connections
/// - Stream open timeout (5s) - prevents hanging on unresponsive servers
/// - Driver ownership shared by sessions and active streams
#[derive(Clone)]
pub struct H2MuxClientSession {
    pub(super) errors: TransportErrors,
    send_request: h2::client::SendRequest<Bytes>,
    _driver_handle: Arc<DriverHandle>,
    /// Closed flag - set by ping failure or connection error
    is_closed: Arc<AtomicBool>,
}

impl std::fmt::Debug for H2MuxClientSession {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("H2MuxClientSession")
            .field("is_closed", &self.is_closed.load(Ordering::Relaxed))
            .finish()
    }
}

struct DriverHandle {
    _drain: oneshot::Sender<()>,
    ping: Option<tokio::task::AbortHandle>,
}

impl Drop for DriverHandle {
    fn drop(&mut self) {
        if let Some(ping) = &self.ping {
            ping.abort();
        }
    }
}

impl H2MuxClientSession {
    /// Create a new client session from a raw connection.
    ///
    /// This performs:
    /// 1. Send session request header on RAW stream (unpadded)
    /// 2. Apply padding layer if enabled
    /// 3. Perform HTTP/2 handshake over (potentially padded) stream
    /// 4. Spawn connection driver and PING keepalive tasks
    pub async fn new<IO>(mut conn: IO, options: &H2MuxOptions) -> io::Result<Self>
    where
        IO: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        // Send session request header on RAW stream (before padding)
        let session_req = SessionRequest::new(MuxProtocol::H2Mux, options.padding);
        session_req.write(&mut conn).await?;

        // Apply padding and perform handshake
        if options.padding {
            let padded = H2MuxPaddingStream::new(conn);
            Self::handshake_and_spawn(padded).await
        } else {
            Self::handshake_and_spawn(conn).await
        }
    }

    /// Perform HTTP/2 handshake and spawn driver + timeout tasks.
    async fn handshake_and_spawn<IO>(conn: IO) -> io::Result<Self>
    where
        IO: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let errors = TransportErrors::default();
        let received = Arc::new(Mutex::new(Instant::now()));
        let (send_request, mut connection) = crate::http2::client_builder()
            .initial_window_size(STREAM_WINDOW_SIZE)
            .initial_connection_window_size(CONNECTION_WINDOW_SIZE)
            .max_frame_size(MAX_FRAME_SIZE)
            .max_concurrent_streams(1024)
            .initial_max_send_streams(INITIAL_MAX_STREAMS)
            .handshake(errors.wrap(conn).observe_receive(received.clone()))
            .await
            .map_err(|e| errors.map_with("H2 client handshake failed", e))?;
        errors.start_driver();

        // Take ping_pong handle before spawning - can only be called once
        let ping_pong = connection.ping_pong();

        let is_closed = Arc::new(AtomicBool::new(false));
        let driver_closed = Arc::clone(&is_closed);
        let (drain_tx, drain_rx) = oneshot::channel();

        // Spawn connection driver
        let abort_handle = crate::network_tasks::spawn(async move {
            // Dropping the last owner must still flush queued DATA and END_STREAM.
            let result = tokio::select! {
                result = &mut connection => Some(result),
                _ = drain_rx => tokio::time::timeout(SHUTDOWN_DRAIN_TIMEOUT, connection).await.ok(),
            };
            if let Some(Err(e)) = result {
                debug!("H2MUX client connection ended: {}", e);
            }
            driver_closed.store(true, Ordering::Relaxed);
        })
        .abort_handle();

        // Spawn PING keepalive task to detect dead connections
        // (matches Go's http2.Transport.ReadIdleTimeout behavior)
        let ping = ping_pong.map(|pp| {
            Self::spawn_ping_task(pp, received, Arc::clone(&is_closed), abort_handle.clone())
        });

        debug!("H2MuxClientSession: ready for multiplexing");

        Ok(Self {
            errors,
            send_request,
            _driver_handle: Arc::new(DriverHandle {
                _drain: drain_tx,
                ping,
            }),
            is_closed,
        })
    }

    /// Spawn PING keepalive task to detect dead connections.
    ///
    /// Sends a PING once nothing was received for a while. A busy connection is not probed, since
    /// its PONG could wait behind other streams' data for longer than the timeout.
    /// Matches Go's http2.Transport.ReadIdleTimeout behavior.
    fn spawn_ping_task(
        mut ping_pong: PingPong,
        received: Arc<Mutex<Instant>>,
        is_closed: Arc<AtomicBool>,
        driver: tokio::task::AbortHandle,
    ) -> tokio::task::AbortHandle {
        crate::network_tasks::spawn(async move {
            loop {
                let deadline = *received.lock() + PING_INTERVAL;
                tokio::time::sleep_until(deadline).await;
                if Instant::now() < *received.lock() + PING_INTERVAL {
                    continue;
                }

                if is_closed.load(Ordering::Relaxed) {
                    break;
                }

                // Send PING and wait for PONG
                match tokio::time::timeout(PING_TIMEOUT, ping_pong.ping(Ping::opaque())).await {
                    Ok(Ok(_pong)) => {
                        debug!("H2MUX client: PING/PONG successful");
                    }
                    Ok(Err(e)) => {
                        debug!("H2MUX client: PING failed: {}", e);
                        is_closed.store(true, Ordering::Relaxed);
                        break;
                    }
                    Err(_) => {
                        debug!("H2MUX client: PING timeout");
                        is_closed.store(true, Ordering::Relaxed);
                        break;
                    }
                }
            }
            driver.abort();
        })
        .abort_handle()
    }

    /// Check if the session is still usable.
    pub fn is_ready(&self) -> bool {
        // h2 also fails here after a GOAWAY and when the driver was aborted by a network reset.
        !self.is_closed.load(Ordering::Relaxed)
            && matches!(
                self.send_request
                    .clone()
                    .poll_ready(&mut Context::from_waker(Waker::noop())),
                Poll::Ready(Ok(()))
            )
    }

    /// Returns how many concurrent streams the server allows.
    pub(super) fn max_streams(&self) -> usize {
        self.send_request.current_max_send_streams()
    }

    /// Open a new TCP stream to the specified destination.
    pub async fn open_tcp(
        &mut self,
        destination: &NetLocation,
    ) -> io::Result<Box<dyn AsyncStream>> {
        self.open_stream_with_timeout(destination, true).await
    }

    /// Open a new UDP stream to the specified destination.
    pub async fn open_udp(
        &mut self,
        destination: &NetLocation,
        _packet_addr: bool,
    ) -> io::Result<Box<dyn AsyncStream>> {
        self.open_stream_with_timeout(destination, false).await
    }

    /// Open stream with timeout wrapper.
    async fn open_stream_with_timeout(
        &mut self,
        destination: &NetLocation,
        is_tcp: bool,
    ) -> io::Result<Box<dyn AsyncStream>> {
        if !self.is_ready() {
            return Err(io::Error::new(
                io::ErrorKind::NotConnected,
                "H2MUX session is closed",
            ));
        }

        tokio::time::timeout(STREAM_OPEN_TIMEOUT, self.open_stream(destination, is_tcp))
            .await
            .map_err(|_| {
                io::Error::new(
                    io::ErrorKind::TimedOut,
                    format!("H2MUX stream open timeout to {}", destination),
                )
            })?
            .map(|stream| Box::new(stream) as Box<dyn AsyncStream>)
    }

    /// Open a new stream with the given destination.
    ///
    /// Uses lazy stream pattern matching sing-mux's behavior:
    /// - Returns immediately after sending CONNECT request
    /// - Response is resolved asynchronously on first read
    /// - The first write carries the request. A TCP read or shutdown can send it first.
    /// - Status response is read on first read
    pub(super) async fn open_stream(
        &mut self,
        destination: &NetLocation,
        is_tcp: bool,
    ) -> io::Result<H2MuxClientStream> {
        // Create CONNECT request - h2 crate handles proper pseudo-header encoding
        let http_request = Request::builder()
            .method(Method::CONNECT)
            .uri("https://localhost")
            .version(Version::HTTP_2)
            .body(())
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;

        // Send CONNECT request
        let (response_future, send_stream) = self
            .send_request
            .send_request(http_request, false)
            .map_err(|e| self.errors.map_with("Failed to send CONNECT", e))?;

        // Create unified client stream with lazy response resolution
        let client_stream = H2MuxClientStream::new(
            send_stream,
            response_future,
            destination.clone(),
            is_tcp,
            self.clone(),
        )?;

        debug!("H2MuxClientSession: opened stream to {}", destination);

        Ok(client_stream)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[tokio::test]
    async fn stream_errors_preserve_transport_causes_with_and_without_padding() {
        use crate::http2::transport::tests::{Fault, cases};
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            for padding in [false, true] {
                for lazy in [false, true] {
                    for (make_error, local) in cases() {
                        let fault = Fault::new(make_error);
                        let (client, peer) = tokio::io::duplex(8192);
                        let (accepted_tx, accepted_rx) = oneshot::channel();
                        let server = tokio::spawn(async move {
                            let mut session =
                                super::super::H2MuxServerSession::new(peer).await.unwrap();
                            let inbound = session.accept().await.unwrap();
                            accepted_tx.send(inbound).ok().unwrap();
                            while session.accept().await.is_some() {}
                        });
                        let options = H2MuxOptions { padding };
                        let mut session = H2MuxClientSession::new(fault.wrap(client), &options)
                            .await
                            .unwrap();
                        let mut stream = session
                            .open_tcp(&NetLocation::from_str("example.com:80", None).unwrap())
                            .await
                            .unwrap();
                        let inbound = if lazy {
                            None
                        } else {
                            stream.write_all(b"x").await.unwrap();
                            let mut inbound = accepted_rx.await.unwrap();
                            inbound.stream.write_all(b"y").await.unwrap();
                            assert_eq!(stream.read_u8().await.unwrap(), b'y');
                            Some(inbound)
                        };
                        fault.inject();
                        let error = stream.read_u8().await.unwrap_err();
                        assert_eq!(
                            crate::clash_api::probes::local_failure(&error),
                            local,
                            "padding={padding} lazy={lazy}: {error:?}"
                        );
                        drop(inbound);
                        drop(stream);
                        drop(session);
                        server.abort();
                        let _ = server.await;
                    }
                }
            }
        })
        .await
        .unwrap();
    }
    #[tokio::test]
    async fn streams_own_driver_until_last_stream_is_dropped() {
        for _ in 0..16 {
            let (client, peer) = tokio::io::duplex(65536);
            let peer = tokio::spawn(async move {
                let mut session = super::super::H2MuxServerSession::new(peer).await.unwrap();
                let mut inbound = session.accept().await.unwrap();
                let mut bytes = [0; 3];
                inbound.stream.read_exact(&mut bytes).await.unwrap();
                inbound.stream.write_all(&bytes).await.unwrap();
                inbound.stream.flush().await.unwrap();
                while session.accept().await.is_some() {}
            });
            let mut session = H2MuxClientSession::new(client, &H2MuxOptions::default())
                .await
                .unwrap();
            let owner = Arc::downgrade(&session._driver_handle);
            let closed = Arc::clone(&session.is_closed);
            let destination = NetLocation::from_str("example.com:443", None).unwrap();
            let mut stream = session.open_tcp(&destination).await.unwrap();
            drop(session);
            tokio::time::timeout(std::time::Duration::from_secs(1), async {
                stream.write_all(b"abc").await.unwrap();
                stream.flush().await.unwrap();
                let mut bytes = [0; 3];
                stream.read_exact(&mut bytes).await.unwrap();
                assert_eq!(&bytes, b"abc");
            })
            .await
            .unwrap();
            drop(stream);
            assert!(owner.upgrade().is_none());
            tokio::time::timeout(std::time::Duration::from_secs(1), async {
                while !closed.load(Ordering::Relaxed) {
                    tokio::task::yield_now().await;
                }
            })
            .await
            .unwrap();
            peer.abort();
            let _ = peer.await;
        }
    }

    #[tokio::test]
    async fn last_stream_drop_drains_tail_after_peer_half_close() {
        let (client, mut peer) = tokio::io::duplex(65536);
        let peer = tokio::spawn(async move {
            SessionRequest::decode(&mut peer).await.unwrap();
            let mut connection = h2::server::handshake(peer).await.unwrap();
            let (request, mut respond) = connection.accept().await.unwrap().unwrap();
            let mut send = respond
                .send_response(http::Response::new(()), false)
                .unwrap();
            let mut receive = request.into_body();
            let read = async {
                let warmup = receive.data().await.unwrap().unwrap();
                assert!(warmup.ends_with(b"warmup"));
                receive
                    .flow_control()
                    .release_capacity(warmup.len())
                    .unwrap();
                send.send_data(Bytes::from_static(&[0]), true).unwrap();

                let mut tail = Vec::new();
                while let Some(data) = receive.data().await {
                    let data = data.unwrap();
                    receive.flow_control().release_capacity(data.len()).unwrap();
                    tail.extend_from_slice(&data);
                }
                tail
            };
            tokio::pin!(read);
            tokio::select! {
                tail = &mut read => tail,
                accepted = connection.accept() => {
                    assert!(!matches!(accepted, Some(Ok(_))));
                    read.await
                }
            }
        });
        let options = H2MuxOptions { padding: false };
        let mut session = H2MuxClientSession::new(client, &options).await.unwrap();
        let destination = NetLocation::from_str("example.com:443", None).unwrap();
        let mut stream = session.open_tcp(&destination).await.unwrap();
        drop(session);
        stream.write_all(b"warmup").await.unwrap();
        stream.read_to_end(&mut Vec::new()).await.unwrap();
        stream.write_all(b"FINAL-TAIL").await.unwrap();
        stream.flush().await.unwrap();
        stream.shutdown().await.unwrap();
        drop(stream);
        let tail = tokio::time::timeout(std::time::Duration::from_secs(1), peer)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(tail, b"FINAL-TAIL");
    }

    #[tokio::test(start_paused = true)]
    async fn only_silent_connections_are_closed_without_a_pong() {
        const SETTINGS: &[u8] = &[0, 0, 0, 4, 0, 0, 0, 0, 0];
        const WINDOW_UPDATE: &[u8] = &[0, 0, 4, 8, 0, 0, 0, 0, 0, 0, 0, 0, 1];
        let second = std::time::Duration::from_secs(1);
        let (client, mut peer) = tokio::io::duplex(65536);
        let session = H2MuxClientSession::new(client, &H2MuxOptions::default())
            .await
            .unwrap();
        peer.write_all(SETTINGS).await.unwrap();
        for _ in 0..30 {
            tokio::time::sleep(10 * second).await;
            peer.write_all(WINDOW_UPDATE).await.unwrap();
        }
        tokio::time::sleep(PING_INTERVAL + PING_TIMEOUT - second).await;
        assert!(session.is_ready());
        tokio::time::sleep(2 * second).await;
        assert!(!session.is_ready());
    }

    #[tokio::test]
    async fn paused_downloads_do_not_stall_other_streams() {
        const PAUSED: usize = 8;
        tokio::time::timeout(std::time::Duration::from_secs(60), async {
            let (client, peer) = tokio::io::duplex(65536);
            let (filled, all_filled) = oneshot::channel();
            let server = tokio::spawn(async move {
                let mut session = super::super::H2MuxServerSession::new(peer).await.unwrap();
                let mut paused = Vec::new();
                for _ in 0..PAUSED {
                    let mut stream = session.accept().await.unwrap().stream;
                    // The status byte takes the rest of the stream's window.
                    let download = vec![0; STREAM_WINDOW_SIZE as usize - 1];
                    stream.write_all(&download).await.unwrap();
                    paused.push(stream);
                }
                filled.send(()).unwrap();
                let mut stream = session.accept().await.unwrap().stream;
                stream.write_all(b"reply").await.unwrap();
                while session.accept().await.is_some() {}
            });
            let mut session = H2MuxClientSession::new(client, &H2MuxOptions::default())
                .await
                .unwrap();
            let destination = NetLocation::from_str("example.com:443", None).unwrap();
            let mut paused = Vec::new();
            for _ in 0..PAUSED {
                let mut stream = session.open_tcp(&destination).await.unwrap();
                stream.write_all(b"request").await.unwrap();
                paused.push(stream);
            }
            all_filled.await.unwrap();
            let mut stream = session.open_tcp(&destination).await.unwrap();
            stream.write_all(b"request").await.unwrap();
            let mut reply = [0; 5];
            stream.read_exact(&mut reply).await.unwrap();
            assert_eq!(&reply, b"reply");
            server.abort();
        })
        .await
        .unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn last_owner_drain_is_bounded_when_peer_stalls() {
        let (client, _peer) = tokio::io::duplex(64);
        let mut session = H2MuxClientSession::new(client, &H2MuxOptions::default())
            .await
            .unwrap();
        let closed = Arc::clone(&session.is_closed);
        let destination = NetLocation::from_str("example.com:443", None).unwrap();
        let stream = session.open_tcp(&destination).await.unwrap();
        drop(session);
        drop(stream);
        tokio::task::yield_now().await;
        assert!(!closed.load(Ordering::Relaxed));
        tokio::time::sleep(SHUTDOWN_DRAIN_TIMEOUT + std::time::Duration::from_millis(1)).await;
        assert!(closed.load(Ordering::Relaxed));
    }

    #[test]
    fn test_session_clone() {
        fn assert_clone<T: Clone>() {}
        assert_clone::<H2MuxClientSession>();
    }
}
