use std::collections::HashMap;
use std::io;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use bytes::Bytes;
use http::Request;
use log::debug;
use tokio::sync::{Notify, oneshot};

use crate::async_stream::AsyncStream;

use super::stream::H2MultiStream;
use super::transport::{TransportErrors, pong_overdue};

#[derive(Clone)]
pub struct H2ClientSession {
    send_request: h2::client::SendRequest<Bytes>,
    driver_handle: Arc<DriverHandle>,
}

struct DriverHandle {
    errors: TransportErrors,
    driver: tokio::task::AbortHandle,
    _drain: oneshot::Sender<()>,
    active: Arc<ActiveStreams>,
}

#[derive(Default)]
struct ActiveStreams {
    /// Reservations and tunnels that keep the driver and take a place.
    count: AtomicUsize,
    /// Tells which tunnels the server reset, even if the application does not read. h2 reports
    /// that to the handle for pushed streams as well, which have no other use here.
    tunnels: parking_lot::Mutex<HashMap<h2::StreamId, h2::client::PushPromises>>,
    /// Set once the session takes no new streams.
    retired: AtomicBool,
    /// Tells the driver that the last stream ended.
    idle: Notify,
    /// Tells the waiting request to look for a place again.
    changed: Notify,
    /// Lets one request at a time wait for `changed`, in order of arrival.
    turn: tokio::sync::Mutex<()>,
}

impl ActiveStreams {
    async fn wait_idle(&self) {
        while self.count.load(Ordering::SeqCst) != 0 {
            self.idle.notified().await;
        }
    }

    fn release(&self, places: usize) {
        if places != 0 && self.count.fetch_sub(places, Ordering::SeqCst) == places {
            self.idle.notify_one();
        }
    }

    /// Releases the places of tunnels that the server reset.
    fn release_reset(&self) {
        let mut cx = Context::from_waker(Waker::noop());
        let reset: Vec<_> = self
            .tunnels
            .lock()
            .extract_if(|_, pushed| {
                matches!(
                    pushed.poll_push_promise(&mut cx),
                    Poll::Ready(Some(Err(error))) if error.is_reset()
                )
            })
            .collect();
        self.release(reset.len());
    }

    fn retire(&self) {
        self.retired.store(true, Ordering::SeqCst);
        self.changed.notify_waiters();
    }
}

/// Retires the session however its driver ends, also when it is aborted.
struct DriverExit(Arc<ActiveStreams>);

impl Drop for DriverExit {
    fn drop(&mut self) {
        self.0.retire();
    }
}

pub(crate) struct StreamReservation {
    session: H2ClientSession,
    tunnel: Option<h2::StreamId>,
}

impl Drop for StreamReservation {
    fn drop(&mut self) {
        let active = &self.session.driver_handle.active;
        let holds_place = match self.tunnel {
            Some(id) => {
                let tunnel = active.tunnels.lock().remove(&id);
                tunnel.is_some()
            }
            None => true,
        };
        active.release(holds_place.into());
        active.changed.notify_waiters();
    }
}

#[derive(Debug)]
pub(crate) struct OpenError {
    pub error: h2::Error,
    pub sent: bool,
    cause: Option<Arc<io::Error>>,
}

impl OpenError {
    fn new(error: h2::Error, sent: bool, errors: &TransportErrors) -> Self {
        Self {
            cause: errors.cause(&error),
            error,
            sent,
        }
    }
}

impl From<OpenError> for io::Error {
    fn from(error: OpenError) -> Self {
        TransportErrors::map_captured(error.error, error.cause)
    }
}

impl H2ClientSession {
    pub async fn new(
        stream: Box<dyn AsyncStream>,
        header_limit: Option<u32>,
        initial_max_send_streams: usize,
    ) -> io::Result<Self> {
        const MAX_FRAME_SIZE: u32 = 16 * 1024;

        let errors = TransportErrors::default();
        let received = Arc::new(parking_lot::Mutex::new(tokio::time::Instant::now()));
        let mut builder = super::client_builder();
        builder
            .initial_window_size(super::CLIENT_STREAM_WINDOW)
            .initial_connection_window_size(super::CLIENT_CONNECTION_WINDOW)
            .enable_push(false)
            .max_frame_size(MAX_FRAME_SIZE)
            .max_concurrent_streams(1024)
            .initial_max_send_streams(initial_max_send_streams);
        if let Some(limit) = header_limit {
            builder.max_header_list_size(limit);
        }
        let (send_request, mut connection) = builder
            .handshake(errors.wrap(stream).observe_receive(received.clone()))
            .await
            .map_err(|e| errors.map_with("H2 client handshake failed", e))?;
        errors.start_driver();

        let ping = connection.ping_pong().unwrap();
        let (drain_tx, mut drain_rx) = oneshot::channel();
        let active = Arc::new(ActiveStreams::default());
        let exit = DriverExit(active.clone());
        let abort_handle = crate::network_tasks::spawn(async move {
            let connection = &mut connection;
            let mut drive = std::future::poll_fn(|cx| {
                let result = std::pin::Pin::new(&mut *connection).poll(cx);
                // Any frame can change the stream limit or end the session.
                exit.0.changed.notify_waiters();
                result
            });
            let completed = tokio::select! {
                result = &mut drive => Some(result),
                _ = &mut drain_rx => None,
                overdue = pong_overdue(ping, received, Duration::from_secs(30), Duration::from_secs(15)) => {
                    if overdue {
                        debug!("HTTP/2 client session retired after receive-idle PING timeout");
                        exit.0.retire();
                    }
                    // A delayed PONG stops reuse, not already-established tunnels.
                    tokio::select! {
                        result = &mut drive => Some(result),
                        _ = exit.0.wait_idle() => None,
                    }
                },
            };
            drop(drive);
            // Retired sessions must flush queued DATA and END_STREAM before teardown.
            let result = match completed {
                Some(result) => Some(result),
                None => tokio::time::timeout(crate::util::SHUTDOWN_TIMEOUT, connection)
                    .await
                    .ok(),
            };
            if let Some(Err(e)) = result {
                debug!("HTTP/2 client connection ended: {}", e);
            }
        })
        .abort_handle();

        debug!("H2ClientSession: H2 handshake complete, session ready for multiplexing");

        Ok(Self {
            send_request,
            driver_handle: Arc::new(DriverHandle {
                errors,
                driver: abort_handle,
                _drain: drain_tx,
                active,
            }),
        })
    }

    /// Check if this session is still usable for new streams.
    pub fn is_ready(&self) -> bool {
        !self.driver_handle.active.retired.load(Ordering::SeqCst)
            && !self.driver_handle.driver.is_finished()
            && matches!(
                self.send_request
                    .clone()
                    .poll_ready(&mut Context::from_waker(Waker::noop())),
                Poll::Ready(Ok(()))
            )
    }

    pub fn try_reserve(&self) -> Option<StreamReservation> {
        if !self.is_ready() {
            return None;
        }
        let limit = self.max_streams();
        let mut active = self.driver_handle.active.count.load(Ordering::SeqCst);
        loop {
            if active >= limit {
                return None;
            }
            match self.driver_handle.active.count.compare_exchange_weak(
                active,
                active + 1,
                Ordering::SeqCst,
                Ordering::SeqCst,
            ) {
                Ok(_) => break,
                Err(current) => active = current,
            }
        }
        Some(StreamReservation {
            session: self.clone(),
            tunnel: None,
        })
    }

    pub(crate) fn max_streams(&self) -> usize {
        self.send_request.current_max_send_streams()
    }

    pub(crate) fn has_room(&self) -> bool {
        self.driver_handle.active.count.load(Ordering::SeqCst) < self.max_streams()
    }

    /// Waits for a place on the connection. Returns `None` once it takes no new streams.
    pub async fn reserve_when_free(&self) -> Option<StreamReservation> {
        let _turn = self.driver_handle.active.turn.lock().await;
        loop {
            let notified = self.driver_handle.active.changed.notified();
            tokio::pin!(notified);
            if let Some(reservation) = self.try_reserve().or_else(|| {
                self.driver_handle.active.release_reset();
                self.try_reserve()
            }) {
                return Some(reservation);
            }
            if !self.is_ready() {
                return None;
            }
            notified.await;
        }
    }

    pub fn reserve(&self) -> StreamReservation {
        self.driver_handle
            .active
            .count
            .fetch_add(1, Ordering::SeqCst);
        StreamReservation {
            session: self.clone(),
            tunnel: None,
        }
    }

    #[cfg(test)]
    pub async fn open(
        &mut self,
        request: Request<()>,
    ) -> Result<(http::response::Parts, H2MultiStream), OpenError> {
        self.reserve().open(request).await
    }
}

impl StreamReservation {
    pub(super) fn errors(&self) -> &TransportErrors {
        &self.session.driver_handle.errors
    }

    pub async fn open(
        mut self,
        request: Request<()>,
    ) -> Result<(http::response::Parts, H2MultiStream), OpenError> {
        std::future::poll_fn(|cx| self.session.send_request.poll_ready(cx))
            .await
            .map_err(|error| OpenError::new(error, false, self.errors()))?;
        // A reservation may predate keepalive retirement; it must not restart idle draining.
        if self
            .session
            .driver_handle
            .active
            .retired
            .load(Ordering::SeqCst)
        {
            return Err(OpenError::new(
                h2::Reason::REFUSED_STREAM.into(),
                false,
                self.errors(),
            ));
        }
        let (mut response, send) = self
            .session
            .send_request
            .send_request(request, false)
            .map_err(|error| OpenError::new(error, false, self.errors()))?;
        let pushed = response.push_promises();
        let response = response
            .await
            .map_err(|error| OpenError::new(error, true, self.errors()))?;
        let id = send.stream_id();
        self.session
            .driver_handle
            .active
            .tunnels
            .lock()
            .insert(id, pushed);
        self.tunnel = Some(id);
        let (parts, recv) = response.into_parts();
        let mut stream = H2MultiStream::new(send, recv);
        stream.set_reservation(self);
        Ok((parts, stream))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use http::Method;
    use shoes_test_support::HANG_LIMIT;

    fn request() -> Request<()> {
        Request::builder()
            .method(Method::CONNECT)
            .uri("example.com:443")
            .version(http::Version::HTTP_2)
            .body(())
            .unwrap()
    }

    #[tokio::test(start_paused = true)]
    async fn keepalive_retires_blackholed_but_not_responsive_carriers() {
        for responsive in [false, true] {
            let (client, peer) = tokio::io::duplex(8192);
            let (ready_tx, ready_rx) = oneshot::channel();
            let server = tokio::spawn(async move {
                let mut connection = h2::server::handshake(peer).await.unwrap();
                ready_tx.send(()).unwrap();
                if responsive {
                    while connection.accept().await.is_some() {}
                } else {
                    // Keep the transport open without processing PINGs.
                    std::future::pending::<()>().await;
                    drop(connection);
                }
            });
            let session = H2ClientSession::new(Box::new(client), Some(16 * 1024), 100)
                .await
                .unwrap();
            ready_rx.await.unwrap();
            tokio::time::sleep(Duration::from_secs(46)).await;
            assert_eq!(session.is_ready(), responsive);
            tokio::time::sleep(crate::util::SHUTDOWN_TIMEOUT + Duration::from_secs(1)).await;
            assert_eq!(session.driver_handle.driver.is_finished(), !responsive);
            server.abort();
            let _ = server.await;
        }
    }

    #[tokio::test(start_paused = true)]
    async fn parked_waiter_notices_every_change() {
        use tokio::io::AsyncWriteExt;

        #[derive(Clone, Copy, Debug, PartialEq)]
        enum Change {
            PlaceFreed,
            LimitRaised,
            Goaway,
            ConnectionLost,
            PongMissed,
            DriverAborted,
        }
        use Change::*;
        const LIMIT_ONE: &[u8] = &[0, 0, 6, 4, 0, 0, 0, 0, 0, 0, 3, 0, 0, 0, 1];
        const LIMIT_TWO: &[u8] = &[0, 0, 6, 4, 0, 0, 0, 0, 0, 0, 3, 0, 0, 0, 2];
        const ACCEPTED: &[u8] = &[0, 0, 1, 1, 4, 0, 0, 0, 1, 0x88];
        const GOAWAY: &[u8] = &[0, 0, 8, 7, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0];
        let mut missed = Vec::new();
        for change in [
            PlaceFreed,
            LimitRaised,
            Goaway,
            ConnectionLost,
            PongMissed,
            DriverAborted,
        ] {
            let (client, mut peer) = tokio::io::duplex(8192);
            let session = H2ClientSession::new(Box::new(client), None, 1)
                .await
                .unwrap();
            peer.write_all(LIMIT_ONE).await.unwrap();
            let (_tunnel, mut reservation) = if change == PlaceFreed {
                (None, Some(session.reserve()))
            } else {
                let mut opening = Box::pin(session.reserve().open(request()));
                assert!(futures::poll!(&mut opening).is_pending());
                tokio::time::sleep(Duration::from_millis(1)).await;
                peer.write_all(ACCEPTED).await.unwrap();
                (Some(opening.await.unwrap()), None)
            };
            let mut waiter = tokio::spawn({
                let session = session.clone();
                async move { session.reserve_when_free().await.is_some() }
            });
            // Lets the connection become silent, so that only the change can wake the waiter.
            tokio::time::sleep(Duration::from_secs(1)).await;
            assert!(!waiter.is_finished());
            let mut peer = Some(peer);
            match change {
                PlaceFreed => drop(reservation.take()),
                LimitRaised => peer.as_mut().unwrap().write_all(LIMIT_TWO).await.unwrap(),
                Goaway => peer.as_mut().unwrap().write_all(GOAWAY).await.unwrap(),
                ConnectionLost => drop(peer.take()),
                PongMissed => {}
                DriverAborted => session.driver_handle.driver.abort(),
            }
            let patience = Duration::from_secs(if change == PongMissed { 46 } else { 10 });
            match tokio::time::timeout(patience, &mut waiter).await {
                Ok(reserved) => assert_eq!(
                    reserved.unwrap(),
                    matches!(change, PlaceFreed | LimitRaised),
                    "{change:?}"
                ),
                Err(_) => missed.push(change),
            }
            waiter.abort();
        }
        assert!(missed.is_empty(), "never woken after {missed:?}");
    }

    #[tokio::test(start_paused = true)]
    async fn receive_activity_defers_keepalive() {
        use tokio::io::AsyncWriteExt;

        const SETTINGS: &[u8] = &[0, 0, 0, 4, 0, 0, 0, 0, 0];
        const WINDOW_UPDATE: &[u8] = &[0, 0, 4, 8, 0, 0, 0, 0, 0, 0, 0, 0, 1];
        let (client, mut peer) = tokio::io::duplex(8192);
        let session = H2ClientSession::new(Box::new(client), Some(16 * 1024), 100)
            .await
            .unwrap();
        peer.write_all(SETTINGS).await.unwrap();
        for _ in 0..6 {
            tokio::time::sleep(Duration::from_secs(10)).await;
            peer.write_all(WINDOW_UPDATE).await.unwrap();
        }
        assert!(session.is_ready());
        tokio::time::sleep(Duration::from_secs(46)).await;
        assert!(!session.is_ready());
    }

    #[tokio::test(start_paused = true)]
    async fn late_pong_retires_reuse_without_interrupting_an_active_tunnel() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let (client, peer) = tokio::io::duplex(8192);
        let (pause_tx, pause_rx) = oneshot::channel();
        let (paused_tx, paused_rx) = oneshot::channel();
        let (resume_tx, resume_rx) = oneshot::channel();
        let server = tokio::spawn(async move {
            let mut connection = h2::server::handshake(peer).await.unwrap();
            let (request, mut respond) = connection.accept().await.unwrap().unwrap();
            let send = respond
                .send_response(http::Response::new(()), false)
                .unwrap();
            let mut tasks = tokio::task::JoinSet::new();
            tasks.spawn(async move {
                let mut stream = H2MultiStream::new(send, request.into_body());
                let mut data = Vec::new();
                stream.read_to_end(&mut data).await.unwrap();
                stream.write_all(&data).await.unwrap();
                stream.shutdown().await.unwrap();
            });
            tokio::select! {
                _ = connection.accept() => panic!("unexpected request"),
                _ = pause_rx => {},
            }
            paused_tx.send(()).unwrap();
            resume_rx.await.unwrap();
            while connection.accept().await.is_some() {}
        });
        let mut session = H2ClientSession::new(Box::new(client), Some(16 * 1024), 100)
            .await
            .unwrap();
        let (_, mut stream) = session
            .open(
                Request::builder()
                    .method("CONNECT")
                    .uri("example.com:443")
                    .body(())
                    .unwrap(),
            )
            .await
            .unwrap();
        let reserved = session.try_reserve().unwrap();
        pause_tx.send(()).unwrap();
        paused_rx.await.unwrap();
        tokio::time::sleep(Duration::from_secs(46)).await;
        assert!(!session.is_ready());
        assert!(!session.driver_handle.driver.is_finished());
        for reservation in [reserved, session.reserve()] {
            let request = Request::builder()
                .method("CONNECT")
                .uri("example.com:443")
                .body(())
                .unwrap();
            let error = tokio::time::timeout(Duration::from_secs(1), reservation.open(request))
                .await
                .expect("retired carriers must reject pending opens without sending")
                .err()
                .expect("a retired carrier accepted a new request");
            assert!(!error.sent);
            assert_eq!(error.error.reason(), Some(h2::Reason::REFUSED_STREAM));
        }
        resume_tx.send(()).unwrap();
        stream.write_all(b"tail").await.unwrap();
        stream.shutdown().await.unwrap();
        let mut data = Vec::new();
        stream.read_to_end(&mut data).await.unwrap();
        assert_eq!(data, b"tail");
        assert!(!session.is_ready());
        drop(stream);
        tokio::time::sleep(crate::util::SHUTDOWN_TIMEOUT + Duration::from_secs(1)).await;
        assert!(session.driver_handle.driver.is_finished());
        server.abort();
        let _ = server.await;
    }

    #[tokio::test]
    async fn unread_download_does_not_block_another_tunnel() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let (client, peer) = tokio::io::duplex(8192);
        let (filled_tx, filled_rx) = oneshot::channel();
        let server = tokio::spawn(async move {
            let mut connection = h2::server::handshake(peer).await.unwrap();
            let mut filled = Some(filled_tx);
            let mut tasks = tokio::task::JoinSet::new();
            loop {
                tokio::select! {
                    incoming = connection.accept() => {
                        let Some(Ok((request, mut respond))) = incoming else { break };
                        let send = respond.send_response(http::Response::new(()), false).unwrap();
                        let signal = filled.take();
                        tasks.spawn(async move {
                            let mut stream = H2MultiStream::new(send, request.into_body());
                            if let Some(signal) = signal {
                                stream.write_all(&vec![0; super::super::CLIENT_STREAM_WINDOW as usize]).await.unwrap();
                                signal.send(()).unwrap();
                                let _ = stream.read(&mut [0]).await;
                            } else {
                                stream.write_all(b"ok").await.unwrap();
                                stream.shutdown().await.unwrap();
                            }
                        });
                    }
                    _ = tasks.join_next(), if !tasks.is_empty() => {}
                }
            }
        });
        let mut session = H2ClientSession::new(Box::new(client), Some(16 * 1024), 100)
            .await
            .unwrap();
        let request = || {
            Request::builder()
                .method("CONNECT")
                .uri("example.com:443")
                .body(())
                .unwrap()
        };
        let (_, unread) = session.open(request()).await.unwrap();
        filled_rx.await.unwrap();
        let (_, mut second) = session.open(request()).await.unwrap();
        let mut data = Vec::new();
        tokio::time::timeout(HANG_LIMIT, second.read_to_end(&mut data))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(data, b"ok");
        drop(unread);
        server.abort();
        let _ = server.await;
    }

    #[tokio::test(start_paused = true)]
    async fn last_owner_drain_is_bounded_when_peer_stalls() {
        let (client, _peer) = tokio::io::duplex(64);
        let mut session = H2ClientSession::new(Box::new(client), Some(16 * 1024), 100)
            .await
            .unwrap();
        let request = Request::builder()
            .method(Method::CONNECT)
            .uri("example.com:443")
            .body(())
            .unwrap();
        drop(session.send_request.send_request(request, false).unwrap());
        let driver = session.driver_handle.driver.clone();
        drop(session);
        tokio::task::yield_now().await;
        assert!(!driver.is_finished());
        tokio::time::sleep(crate::util::SHUTDOWN_TIMEOUT + std::time::Duration::from_millis(1))
            .await;
        assert!(driver.is_finished());
    }

    #[tokio::test]
    async fn active_stream_keeps_driver_after_session_slot_is_dropped() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let (client, peer) = tokio::io::duplex(8192);
        let server = tokio::spawn(async move {
            let mut conn = h2::server::handshake(peer).await.unwrap();
            let (req, mut respond) = conn.accept().await.unwrap().unwrap();
            let send = respond
                .send_response(http::Response::new(()), false)
                .unwrap();
            let mut stream = H2MultiStream::new(send, req.into_body());
            let echo = async {
                let mut data = [0; 4];
                stream.read_exact(&mut data).await.unwrap();
                stream.write_all(&data).await.unwrap();
                stream.shutdown().await.unwrap();
            };
            tokio::select! { _ = echo => {}, _ = conn.accept() => {} }
            let _ =
                tokio::time::timeout(std::time::Duration::from_millis(100), conn.accept()).await;
        });
        let mut session = H2ClientSession::new(Box::new(client), Some(16 * 1024), 100)
            .await
            .unwrap();
        let weak = Arc::downgrade(&session.driver_handle);
        let (_, mut stream) = session
            .open(
                Request::builder()
                    .method(Method::CONNECT)
                    .uri("example.com:443")
                    .body(())
                    .unwrap(),
            )
            .await
            .unwrap();
        drop(session);
        assert!(weak.upgrade().is_some());
        stream.write_all(b"test").await.unwrap();
        let mut data = [0; 4];
        tokio::time::timeout(HANG_LIMIT, stream.read_exact(&mut data))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&data, b"test");
        drop(stream);
        assert!(weak.upgrade().is_none());
        server.abort();
        let _ = server.await;
    }
}
