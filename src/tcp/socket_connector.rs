//! SocketConnector trait - Creates socket connections (TCP or QUIC).
//!
//! This trait handles the socket-level connection at hop 0 of a chain.
//! It is responsible for:
//! - Creating TCP sockets with bind_interface
//! - Creating and caching QUIC endpoints
//! - UDP socket creation for direct connections
//!
//! ## Design
//!
//! Every `ResolvedClientConfig` implicitly defines a `SocketConnector` through its
//! socket-related fields: `bind_interface`, `transport`, `tcp_settings`, `quic_settings`.
//!
//! When a config is used:
//! - **As hop 0**: The SocketConnector is used to create the connection
//! - **As hop 1+**: The SocketConnector config is ignored (connection comes from previous hop)

use std::fmt::Debug;
use std::sync::Arc;

use async_trait::async_trait;

use crate::address::ResolvedLocation;
use crate::async_stream::{AsyncMessageStream, AsyncStream};
use crate::resolver::Resolver;

/// Trait for creating socket connections at hop 0.
///
/// Only used at the first hop of a chain. Handles TCP and QUIC transports
/// with optional bind_interface.
#[async_trait]
#[allow(
    clippy::double_must_use,
    reason = "async-trait adds must_use to boxed futures"
)]
pub trait SocketConnector: Send + Sync + Debug {
    fn supports_udp(&self) -> bool {
        true
    }

    /// Propagate new forwarding demand into a shared carrier without redialing it.
    fn record_demand(&self) {}

    async fn connect_quic(
        &self,
        _resolver: &Arc<dyn Resolver>,
        _address: &ResolvedLocation,
    ) -> std::io::Result<super::carrier_dialer::QuicCarrier> {
        Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "not a QUIC socket connector",
        ))
    }

    /// Create a TCP/QUIC connection to the given address.
    ///
    /// # Arguments
    /// * `resolver` - DNS resolver for address resolution (used if address not pre-resolved)
    /// * `address` - Target address to connect to, with optional pre-resolved SocketAddr
    async fn connect(
        &self,
        resolver: &Arc<dyn Resolver>,
        address: &ResolvedLocation,
    ) -> std::io::Result<Box<dyn AsyncStream>>;

    /// Create a UDP socket for bidirectional communication with a fixed target.
    ///
    /// # Arguments
    /// * `resolver` - DNS resolver for address resolution (used if target not pre-resolved)
    /// * `target` - The destination for all UDP packets, with optional pre-resolved SocketAddr
    ///
    /// # Returns
    /// An AsyncMessageStream connected to the target.
    async fn connect_udp_bidirectional(
        &self,
        resolver: &Arc<dyn Resolver>,
        target: ResolvedLocation,
    ) -> std::io::Result<Box<dyn AsyncMessageStream>>;

    /// Direct UDP with replies restricted to the resolved target IP and port.
    async fn connect_udp_target_only(
        &self,
        _resolver: &Arc<dyn Resolver>,
        _target: ResolvedLocation,
    ) -> std::io::Result<Box<dyn AsyncMessageStream>> {
        Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "UDP source filtering unavailable",
        ))
    }

    /// Returns the bind interface configured for this socket connector, if any.
    fn bind_interface(&self) -> Option<&str>;
}
