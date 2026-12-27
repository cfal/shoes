//! H2MUX Client Handler
//!
//! Wraps an inner TcpClientHandler to multiplex multiple streams over h2mux.
//! Connections are pooled by route. A transport supplied without its route is never pooled.

use std::io;

use async_trait::async_trait;
use log::debug;

use crate::address::{Address, NetLocation, ResolvedLocation};
use crate::async_stream::{AsyncMessageStream, AsyncStream};
use crate::tcp::tcp_handler::{ClientTransport, TcpClientHandler, TcpClientSetupResult};
use crate::vless::VlessMessageStream;

use super::h2mux_client_pool::SessionPool;
use super::h2mux_client_session::H2MuxClientSession;
use super::h2mux_client_stream::H2MuxClientStream;
use super::{H2MuxOptions, MUX_DESTINATION_HOST, MUX_DESTINATION_PORT, ReuseLimits};

/// H2MUX client handler that multiplexes streams over HTTP/2.
///
/// This handler wraps an inner protocol handler (e.g., Shadowsocks, VLESS)
/// and establishes h2mux on the transport supplied by the proxy chain.
#[derive(Debug)]
pub struct H2MuxClientHandler {
    /// Inner protocol handler used to establish connections to the proxy server
    inner: Box<dyn TcpClientHandler>,
    /// H2MUX configuration options
    options: H2MuxOptions,
    pub(super) pool: SessionPool,
}

impl H2MuxClientHandler {
    /// Create a new H2MUX client handler wrapping the given inner handler.
    pub fn new(
        inner: Box<dyn TcpClientHandler>,
        options: H2MuxOptions,
        limits: ReuseLimits,
    ) -> Self {
        Self {
            inner,
            options,
            pool: SessionPool::new(limits),
        }
    }

    async fn create_session(&self, stream: Box<dyn AsyncStream>) -> io::Result<H2MuxClientSession> {
        let magic_location = ResolvedLocation::new(NetLocation::new(
            Address::Hostname(MUX_DESTINATION_HOST.to_string()),
            MUX_DESTINATION_PORT,
        ));
        let inner_result = self
            .inner
            .setup_client_tcp_stream(stream, magic_location)
            .await?;

        debug!("H2MuxClientHandler: creating session from stream");

        // Session handles padding internally: sends request header on raw stream,
        // then applies padding layer before HTTP/2 handshake.
        H2MuxClientSession::new(inner_result.client_stream, &self.options).await
    }

    async fn open_pooled(
        &self,
        transport: ClientTransport<'_>,
        target: &NetLocation,
        is_tcp: bool,
    ) -> io::Result<H2MuxClientStream> {
        let ClientTransport { route, open } = transport;
        let mut unused = Some(open);
        loop {
            let lease = self.pool.checkout(&route);
            let mut session = self
                .pool
                .session(&lease, async {
                    self.create_session(unused.take().unwrap().await?).await
                })
                .await?;
            // A request that joined a dial did not know the server's stream limit yet.
            if unused.is_none() || !lease.is_over_limit(session.max_streams()) {
                match session.open_stream(target, is_tcp) {
                    Ok(stream) => return Ok(stream.with_lease(lease)),
                    Err(error) if unused.is_none() || session.is_ready() => return Err(error),
                    // The connection ended before it took the request, so another one can.
                    Err(_) => {}
                }
            }
        }
    }
}

#[async_trait]
impl TcpClientHandler for H2MuxClientHandler {
    fn has_session_pool(&self) -> bool {
        true
    }

    async fn connect_client_tcp(
        &self,
        transport: ClientTransport<'_>,
        target: ResolvedLocation,
    ) -> io::Result<TcpClientSetupResult> {
        let stream = self.open_pooled(transport, target.location(), true).await?;
        Ok(TcpClientSetupResult {
            client_stream: Box::new(stream),
            early_data: None,
        })
    }

    async fn connect_client_udp(
        &self,
        transport: ClientTransport<'_>,
        target: ResolvedLocation,
    ) -> io::Result<Box<dyn AsyncMessageStream>> {
        let stream = self
            .open_pooled(transport, target.location(), false)
            .await?;
        Ok(Box::new(VlessMessageStream::new(stream)))
    }

    async fn setup_client_tcp_stream(
        &self,
        client_stream: Box<dyn AsyncStream>,
        remote_location: ResolvedLocation,
    ) -> io::Result<TcpClientSetupResult> {
        let mut session = self.create_session(client_stream).await?;
        let location = remote_location.into_location();
        let stream = session.open_stream(&location, true)?;

        Ok(TcpClientSetupResult {
            client_stream: Box::new(stream),
            early_data: None,
        })
    }

    fn supports_udp_over_tcp(&self) -> bool {
        true
    }

    async fn setup_client_udp_bidirectional(
        &self,
        client_stream: Box<dyn AsyncStream>,
        target: ResolvedLocation,
    ) -> io::Result<Box<dyn AsyncMessageStream>> {
        let mut session = self.create_session(client_stream).await?;
        let location = target.into_location();
        let stream = session.open_stream(&location, false)?;

        Ok(Box::new(VlessMessageStream::new(stream)))
    }
}
