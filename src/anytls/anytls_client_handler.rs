//! AnyTLS Client Handler
//!
//! Implements TcpClientHandler for AnyTLS protocol outbound connections.

use async_trait::async_trait;
use std::sync::Arc;
use tokio::io::AsyncWriteExt;

use super::anytls_client_pool::{OpeningSession, PoolOptions, SessionPool};
use super::anytls_client_session::{AnyTlsClientSession, validate_destination};
use super::anytls_stream::AnyTlsStream;
use crate::address::{Address, NetLocation, ResolvedLocation};
use crate::anytls::anytls_padding::{PaddingFactory, SharedPadding};
use crate::async_stream::AsyncMessageStream;
use crate::async_stream::AsyncStream;
use crate::socks_handler::write_location_to_vec;
use crate::tcp::tcp_handler::{
    ClientTransport, TcpClientHandler, TcpClientSetupResult, TcpTransport,
};
use crate::uot::UOT_V2_MAGIC_ADDRESS;
use crate::vless::VlessMessageStream;

/// AnyTLS client handler implementing TcpClientHandler.
///
/// Creates an AnyTLS session on the provided transport (expected to be TLS-wrapped),
/// opens multiplexed streams to destinations, and supports UDP-over-TCP via UoT magic addresses.
#[derive(Clone)]
pub struct AnyTlsClientHandler {
    /// Authentication password
    password: String,
    /// Padding factory for traffic obfuscation
    padding: SharedPadding,
    pool: Arc<SessionPool>,
    /// UDP enabled
    udp_enabled: bool,
}

impl std::fmt::Debug for AnyTlsClientHandler {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AnyTlsClientHandler")
            .field("udp_enabled", &self.udp_enabled)
            .finish()
    }
}

impl AnyTlsClientHandler {
    pub fn with_options(
        password: String,
        padding: Arc<PaddingFactory>,
        udp_enabled: bool,
        options: PoolOptions,
    ) -> Self {
        Self {
            password,
            padding: Arc::new(parking_lot::RwLock::new(padding)),
            pool: SessionPool::new(options),
            udp_enabled,
        }
    }

    async fn open_stream(
        &self,
        transport: TcpTransport<'_>,
        destination: NetLocation,
    ) -> std::io::Result<(
        OpeningSession,
        AnyTlsStream,
        Arc<dyn crate::tcp::carrier_dialer::CarrierDialer>,
    )> {
        // A ready carrier replaces the idle route before the session is rechecked.
        // Deferred carriers keep the idle route alive without building a replacement.
        let cached = match &transport {
            TcpTransport::Ready(ready) => self
                .pool
                .take(ready.route.route_key())
                .map(|session| (session, ready.route.clone())),
            TcpTransport::Deferred { matches, .. } => self.pool.take_matching(*matches),
        };
        if let Some((session, route)) = cached {
            let opening = OpeningSession::new(session);
            // Errors may follow queued frames; only None permits a fresh transport.
            if let Some(stream) = opening.session.try_open_stream(destination.clone()).await? {
                return Ok((opening, stream, route));
            }
        }
        let transport = transport.build();
        let opening = self.create(transport.open.await?).await?;
        let stream = opening.session.open_stream(destination).await?;
        Ok((opening, stream, transport.route))
    }

    async fn create(&self, transport: Box<dyn AsyncStream>) -> std::io::Result<OpeningSession> {
        Ok(OpeningSession::new(
            AnyTlsClientSession::new(transport, &self.password, self.padding.clone()).await?,
        ))
    }

    fn validate_udp(&self, target: &ResolvedLocation) -> std::io::Result<()> {
        if !self.udp_enabled {
            return Err(std::io::Error::new(
                std::io::ErrorKind::Unsupported,
                "UDP not enabled for AnyTLS client",
            ));
        }
        validate_destination(target.location())
    }

    fn udp_destination() -> NetLocation {
        NetLocation::new(Address::Hostname(UOT_V2_MAGIC_ADDRESS.to_string()), 0)
    }

    async fn write_udp_request(
        stream: &mut AnyTlsStream,
        target: &ResolvedLocation,
    ) -> std::io::Result<()> {
        stream.write_u8(1).await?;
        stream
            .write_all(&write_location_to_vec(target.location())?)
            .await?;
        stream.flush().await
    }
}

#[async_trait]
impl TcpClientHandler for AnyTlsClientHandler {
    fn has_session_pool(&self) -> bool {
        true
    }

    async fn connect_client_tcp(
        &self,
        transport: TcpTransport<'_>,
        target: ResolvedLocation,
    ) -> std::io::Result<TcpClientSetupResult> {
        validate_destination(target.location())?;
        let (opening, stream, route) = self.open_stream(transport, target.into_location()).await?;
        stream.attach_pool(&self.pool, route);
        opening.disarm();
        Ok(TcpClientSetupResult {
            client_stream: Box::new(stream),
            early_data: None,
        })
    }

    async fn connect_client_udp(
        &self,
        transport: ClientTransport<'_>,
        target: ResolvedLocation,
    ) -> std::io::Result<Box<dyn AsyncMessageStream>> {
        self.validate_udp(&target)?;
        let (opening, mut stream, route) = self
            .open_stream(transport.into(), Self::udp_destination())
            .await?;
        Self::write_udp_request(&mut stream, &target).await?;
        stream.attach_pool(&self.pool, route);
        opening.disarm();
        Ok(Box::new(VlessMessageStream::new(stream)))
    }

    async fn setup_client_tcp_stream(
        &self,
        client_stream: Box<dyn AsyncStream>,
        remote_location: ResolvedLocation,
    ) -> std::io::Result<TcpClientSetupResult> {
        validate_destination(remote_location.location())?;
        let opening = self.create(client_stream).await?;
        let stream = opening
            .session
            .open_stream(remote_location.into_location())
            .await?;
        opening.disarm();

        Ok(TcpClientSetupResult {
            client_stream: Box::new(stream),
            early_data: None,
        })
    }

    fn supports_udp_over_tcp(&self) -> bool {
        self.udp_enabled
    }

    async fn setup_client_udp_bidirectional(
        &self,
        client_stream: Box<dyn AsyncStream>,
        target: ResolvedLocation,
    ) -> std::io::Result<Box<dyn AsyncMessageStream>> {
        self.validate_udp(&target)?;
        let opening = self.create(client_stream).await?;
        let mut stream = opening.session.open_stream(Self::udp_destination()).await?;
        Self::write_udp_request(&mut stream, &target).await?;
        opening.disarm();
        Ok(Box::new(VlessMessageStream::new(stream)))
    }
}

#[cfg(test)]
#[path = "pool_tests/stale_checkout.rs"]
mod tests;
