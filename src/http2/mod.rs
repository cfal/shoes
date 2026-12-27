use std::task::{Context, Poll, Waker};
use std::time::Duration;

pub(crate) mod client;
pub(crate) mod route_cache;
pub(crate) mod server;
pub(crate) mod stream;
pub(crate) mod transport;

#[cfg(test)]
mod reuse_tests;

pub(crate) const CLIENT_STREAM_WINDOW: u32 = 1024 * 1024;
pub(crate) const SERVER_STREAM_WINDOW: u32 = 256 * 1024;
pub(crate) const SERVER_CONNECTION_WINDOW: u32 = 2 * 1024 * 1024;

/// Initial stream limit before the peer's SETTINGS, as in Go's HTTP/2 client.
pub(crate) const INITIAL_MAX_STREAMS: usize = 100;
pub(crate) const PING_INTERVAL: Duration = Duration::from_secs(30);
pub(crate) const PING_TIMEOUT: Duration = Duration::from_secs(15);

// Bounds late-frame tracking independently of advertised live-stream limits.
const RESET_STREAM_MAX: usize = 50;
const RESET_STREAM_DURATION: Duration = Duration::from_secs(1);

pub(crate) fn client_builder() -> h2::client::Builder {
    let mut builder = h2::client::Builder::new();
    builder
        .max_concurrent_reset_streams(RESET_STREAM_MAX)
        .reset_stream_duration(RESET_STREAM_DURATION);
    builder
}

/// Shared by H2MUX, NaiveProxy and HTTP/2 CONNECT. XHTTP sets its own windows and stream limits.
pub(crate) fn tunnel_builder(stream_window: u32, initial_streams: usize) -> h2::client::Builder {
    let mut builder = client_builder();
    builder
        .initial_window_size(stream_window)
        // Matches Go's 1 GiB window so paused streams do not exhaust shared credit.
        .initial_connection_window_size(1 << 30)
        .max_frame_size(16 * 1024)
        .max_concurrent_streams(1024)
        .initial_max_send_streams(initial_streams);
    builder
}

/// A fresh sender has no request queued behind h2's stream limit.
pub(crate) fn sender_ready(sender: &h2::client::SendRequest<bytes::Bytes>) -> bool {
    matches!(
        sender
            .clone()
            .poll_ready(&mut Context::from_waker(Waker::noop())),
        Poll::Ready(Ok(()))
    )
}

pub(crate) fn server_builder() -> h2::server::Builder {
    let mut builder = h2::server::Builder::new();
    builder
        .max_concurrent_reset_streams(RESET_STREAM_MAX)
        .reset_stream_duration(RESET_STREAM_DURATION);
    builder
}
