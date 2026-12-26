//! H2MUX - sing-box compatible HTTP/2 multiplexing protocol
//!
//! This module implements the h2mux protocol used by sing-box for multiplexing
//! multiple proxy streams over a single connection using HTTP/2 framing.
//!
//! ## Protocol Overview
//!
//! h2mux uses three layers:
//! 1. Session layer: Version negotiation and padding configuration
//! 2. HTTP/2 layer: Stream multiplexing via standard HTTP/2 framing
//! 3. Stream layer: Destination addressing for each logical stream
//!
//! ## Usage
//!
//! As a client handler wrapper:
//! ```ignore
//! let mux_handler = H2MuxClientHandler::new(inner_handler, mux_options, reuse_limits);
//! ```
//!
//! As a server handler:
//! ```ignore
//! // Detected via magic destination "sp.mux.sing-box.arpa:444"
//! ```

mod activity_tracked_stream;
mod activity_tracker;
mod h2mux_client_handler;
mod h2mux_client_pool;
mod h2mux_client_session;
mod h2mux_client_stream;
mod h2mux_padding;
pub mod h2mux_protocol;
mod h2mux_server_session;
mod h2mux_server_stream;
mod h2mux_stream;

// Re-exports for external use
pub use h2mux_client_handler::H2MuxClientHandler;
pub(crate) use h2mux_server_session::h2mux_session;
#[cfg(test)]
pub use h2mux_server_session::handle_h2mux_session;

#[cfg(test)]
pub(crate) use h2mux_client_session::H2MuxClientSession;
#[cfg(test)]
use h2mux_server_session::H2MuxServerSession;

/// Magic destination used to identify mux connections
pub const MUX_DESTINATION_HOST: &str = "sp.mux.sing-box.arpa";
pub const MUX_DESTINATION_PORT: u16 = 444;

/// Protocol identifiers
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum MuxProtocol {
    Smux = 0,
    Yamux = 1,
    H2Mux = 2,
}

impl MuxProtocol {
    pub fn from_u8(v: u8) -> Option<Self> {
        match v {
            0 => Some(Self::Smux),
            1 => Some(Self::Yamux),
            2 => Some(Self::H2Mux),
            _ => None,
        }
    }
}

/// Configuration options for h2mux.
#[derive(Debug, Clone, Default)]
pub struct H2MuxOptions {
    /// Enable padding
    pub padding: bool,
}

/// Decides when a new client stream shares a connection and when it opens another one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReuseLimits {
    /// Opens another connection once all have `min_streams` streams, up to `max` connections.
    Connections { max: usize, min_streams: usize },
    /// Opens another connection once all have `max` streams.
    Streams { max: usize },
}
