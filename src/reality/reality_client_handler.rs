//! REALITY client setup using the shared rustls transport.

use super::RealityClientConfig;
use crate::async_stream::AsyncStream;
use crate::crypto::{CryptoTlsStream, TlsReadMode};
use crate::tcp::tcp_handler::{Layered, TcpClientHandler};
use crate::tls_client_handler::{TlsConnect, VisionVlessClientHandler};

#[derive(Debug)]
pub struct RealityClientHandler {
    config: RealityClientConfig,
    handler: Box<dyn TcpClientHandler>,
}

impl std::fmt::Debug for RealityClientConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RealityClientConfig")
            .field("server_name", &self.server_name)
            .field("cipher_suites", &self.cipher_suites)
            .field("short_id", &"<redacted>")
            .finish_non_exhaustive()
    }
}

impl RealityClientHandler {
    pub fn new(config: RealityClientConfig, handler: Box<dyn TcpClientHandler>) -> Self {
        Self { config, handler }
    }

    pub(crate) fn new_vision_vless(
        tls: RealityClientConfig,
        uuid: Box<[u8]>,
        udp_enabled: bool,
    ) -> VisionVlessClientHandler<RealityClientConfig> {
        VisionVlessClientHandler {
            tls,
            uuid,
            udp_enabled,
        }
    }
}

impl Layered for RealityClientHandler {
    fn inner(&self) -> &dyn TcpClientHandler {
        self.handler.as_ref()
    }

    async fn wrap_stream(
        &self,
        stream: Box<dyn AsyncStream>,
    ) -> std::io::Result<Box<dyn AsyncStream>> {
        Ok(Box::new(
            self.config.connect(stream, TlsReadMode::Stream).await?,
        ))
    }
}

impl TlsConnect for RealityClientConfig {
    async fn connect(
        &self,
        client_stream: Box<dyn AsyncStream>,
        mode: TlsReadMode,
    ) -> std::io::Result<CryptoTlsStream<Box<dyn AsyncStream>>> {
        match &self.server_name {
            rustls::pki_types::ServerName::DnsName(_) => {}
            rustls::pki_types::ServerName::IpAddress(ip) => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    format!("REALITY requires DNS name, got IP address: {:?}", ip),
                ));
            }
            _ => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "REALITY requires DNS name",
                ));
            }
        };

        log::debug!("REALITY CLIENT: Creating authenticated TLS connection");
        let connection = self.clone().create_connection()?;
        let stream = CryptoTlsStream::handshake(client_stream, connection, mode, &[]).await?;
        log::debug!(
            "REALITY CLIENT: Handshake completed successfully, negotiated_group={:?}",
            stream.negotiated_group()
        );

        Ok(stream)
    }
}
