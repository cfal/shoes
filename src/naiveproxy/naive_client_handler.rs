use std::io;

use async_trait::async_trait;
use base64::engine::{Engine as _, general_purpose::STANDARD as BASE64};
use http::{Method, Request, Version};
use log::debug;
use rand::RngExt;

use crate::address::ResolvedLocation;
use crate::async_stream::AsyncStream;
use crate::http2::route_cache::RouteCache;
use crate::http2::stream::H2MultiStream;
use crate::tcp::tcp_handler::{ClientTransport, TcpClientHandler, TcpClientSetupResult};

use super::naive_padding_stream::{
    NaivePaddingStream, PaddingDirection, PaddingType, generate_padding_header,
};

/// NaiveProxy client handler with HTTP/2 multiplexing.
///
/// Establishes HTTP/2 CONNECT tunnels with padding support, reusing H2 sessions
/// across multiple connections for efficient multiplexing.
pub struct NaiveProxyTcpClientHandler {
    /// Base64-encoded credentials for Basic Auth
    auth_header: String,
    /// Enable padding
    padding_enabled: bool,
    sessions: RouteCache,
}

impl std::fmt::Debug for NaiveProxyTcpClientHandler {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NaiveProxyTcpClientHandler")
            .field("padding_enabled", &self.padding_enabled)
            .finish()
    }
}

impl NaiveProxyTcpClientHandler {
    pub fn new(username: &str, password: &str, padding_enabled: bool) -> Self {
        let credentials = format!("{}:{}", username, password);
        let auth_header = format!("Basic {}", BASE64.encode(&credentials));

        Self {
            auth_header,
            padding_enabled,
            sessions: RouteCache::new(None, true),
        }
    }

    fn request(&self, target: &ResolvedLocation) -> io::Result<Request<()>> {
        let mut request = Request::builder()
            .method(Method::CONNECT)
            .uri(target.location().authority())
            .version(Version::HTTP_2)
            .header("proxy-authorization", &self.auth_header);
        if self.padding_enabled {
            let padding_len = rand::rng().random_range(16..=32);
            request = request
                .header("padding", generate_padding_header(padding_len))
                .header("padding-type-request", "1, 0");
        }
        request
            .body(())
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))
    }

    fn result(
        &self,
        response: http::response::Parts,
        stream: H2MultiStream,
    ) -> io::Result<TcpClientSetupResult> {
        debug!(
            "NaiveProxy CONNECT response: status={}, headers={:?}",
            response.status, response.headers
        );
        if response.status != http::StatusCode::OK {
            return Err(io::Error::other(format!(
                "CONNECT failed with status: {}",
                response.status
            )));
        }

        let padding_type = if !self.padding_enabled {
            PaddingType::None
        } else if let Some(reply) = response.headers.get("padding-type-reply") {
            reply
                .to_str()
                .ok()
                .and_then(|reply| reply.trim().parse().ok())
                .and_then(PaddingType::from_u8)
                .unwrap_or(PaddingType::Variant1)
        } else if response.headers.contains_key("padding") {
            PaddingType::Variant1
        } else {
            PaddingType::None
        };
        let client_stream: Box<dyn AsyncStream> = if padding_type == PaddingType::None {
            Box::new(stream)
        } else {
            Box::new(NaivePaddingStream::new(
                stream,
                PaddingDirection::Client,
                padding_type,
            ))
        };
        Ok(TcpClientSetupResult {
            client_stream,
            early_data: None,
        })
    }
}

#[async_trait]
impl TcpClientHandler for NaiveProxyTcpClientHandler {
    fn has_session_pool(&self) -> bool {
        true
    }

    async fn connect_client_tcp(
        &self,
        transport: ClientTransport<'_>,
        target: ResolvedLocation,
    ) -> io::Result<TcpClientSetupResult> {
        let (response, stream) = self
            .sessions
            .connect(transport, self.request(&target)?)
            .await?;
        self.result(response, stream)
    }

    async fn setup_client_tcp_stream(
        &self,
        client_stream: Box<dyn AsyncStream>,
        remote_location: ResolvedLocation,
    ) -> io::Result<TcpClientSetupResult> {
        let (response, stream) = self
            .sessions
            .connect_uncached(client_stream, self.request(&remote_location)?)
            .await?;
        self.result(response, stream)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_handler_new_encodes_credentials() {
        let handler = NaiveProxyTcpClientHandler::new("user", "pass", true);
        assert_eq!(handler.auth_header, "Basic dXNlcjpwYXNz");
    }

    #[test]
    fn test_handler_new_special_chars_in_credentials() {
        let handler = NaiveProxyTcpClientHandler::new("user@domain", "p@ss:word!", false);
        assert!(handler.auth_header.starts_with("Basic "));
    }
}
