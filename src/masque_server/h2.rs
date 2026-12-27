use super::{Datagrams, Request, Response, Service};
use crate::{
    async_stream::AsyncStream,
    client_proxy_selector::ClientProxySelector,
    config::MasqueServerConfig,
    http2::stream::H2MultiStream,
    resolver::Resolver,
    tcp::tcp_handler::{TcpServerHandler, TcpServerSetupResult},
};
use async_trait::async_trait;
use bytes::Bytes;
use h2::{RecvStream, server::SendResponse};
use http::{StatusCode, header};
use std::{io, sync::Arc};
use tokio::task::JoinSet;

#[derive(Clone)]
pub(crate) struct MasqueH2Server(Arc<Service>);

impl std::fmt::Debug for MasqueH2Server {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("MasqueH2Server")
    }
}

impl MasqueH2Server {
    pub(crate) fn new(
        config: MasqueServerConfig,
        selector: Arc<ClientProxySelector>,
        resolver: Arc<dyn Resolver>,
    ) -> io::Result<Self> {
        Service::new(config, selector, resolver).map(Self)
    }

    async fn run(self, stream: Box<dyn AsyncStream>) -> io::Result<()> {
        let peer = stream.peer_addr();
        let limit = crate::resources::limits()
            .max_streams_per_connection
            .unwrap_or(1024)
            .min(u32::MAX as usize);
        let mut conn = crate::util::timeout_stream_setup(async {
            crate::http2::server_builder()
                .enable_connect_protocol()
                .initial_window_size(crate::http2::SERVER_STREAM_WINDOW)
                .initial_connection_window_size(crate::http2::SERVER_CONNECTION_WINDOW)
                .max_header_list_size(16384)
                .max_concurrent_streams(limit as u32)
                .handshake(stream)
                .await
                .map_err(io::Error::other)
        })
        .await?;
        let mut tasks = JoinSet::new();
        loop {
            let next = tokio::select! {
                item = conn.accept() => item,
                _ = tasks.join_next(), if !tasks.is_empty() => continue,
            };
            let Some(next) = next else {
                break;
            };
            let (request, mut respond) = next.map_err(io::Error::other)?;
            let Some(permit) = crate::resources::try_stream() else {
                respond.send_reset(h2::Reason::REFUSED_STREAM);
                continue;
            };
            let service = self.0.clone();
            crate::network_tasks::spawn_in(&mut tasks, async move {
                let _permit = permit;
                let (parts, recv) = request.into_parts();
                let mut auth = parts.headers.get_all(header::PROXY_AUTHORIZATION).iter();
                let authorization = auth
                    .next()
                    .and_then(|v| v.to_str().ok())
                    .filter(|_| auth.next().is_none());
                let request = Request {
                    method: parts.method.as_str(),
                    authority: parts.uri.authority().map_or("", |v| v.as_str()),
                    path: parts.uri.path_and_query().map_or("", |v| v.as_str()),
                    protocol: parts
                        .extensions
                        .get::<h2::ext::Protocol>()
                        .map(|p| p.as_str()),
                    authorization,
                    peer,
                };
                if let Err(error) = service
                    .serve(
                        request,
                        H2Response(respond, recv, service.challenges),
                        CapsulesOnly,
                    )
                    .await
                {
                    log::debug!("MASQUE H2 stream ended: {error}");
                }
            });
        }
        let _ = tokio::time::timeout(crate::util::SHUTDOWN_TIMEOUT, async {
            while tasks.join_next().await.is_some() {}
        })
        .await;
        Ok(())
    }
}

#[async_trait]
impl TcpServerHandler for MasqueH2Server {
    async fn setup_server_stream(
        &self,
        stream: Box<dyn AsyncStream>,
    ) -> io::Result<TcpServerSetupResult> {
        let server = self.clone();
        Ok(TcpServerSetupResult::Session(Box::pin(async move {
            if let Err(error) = server.run(stream).await {
                log::debug!("MASQUE H2 session ended: {error}");
            }
        })))
    }
}

struct H2Response(SendResponse<Bytes>, RecvStream, &'static [&'static str]);

impl Response for H2Response {
    type Stream = H2MultiStream;

    async fn reset_before_response(&mut self) {
        let _ = std::future::poll_fn(|cx| self.0.poll_reset(cx)).await;
    }

    fn stream_reset(stream: &Self::Stream) -> impl Future + use<> {
        stream.reset()
    }

    async fn respond(
        mut self,
        status: StatusCode,
        extended: bool,
    ) -> io::Result<Option<Self::Stream>> {
        let mut builder = http::Response::builder().status(status);
        if status == StatusCode::PROXY_AUTHENTICATION_REQUIRED {
            for &challenge in self.2 {
                builder = builder.header(header::PROXY_AUTHENTICATE, challenge);
            }
        }
        if extended {
            builder = builder.header("capsule-protocol", "?1");
        }
        let send = self
            .0
            .send_response(builder.body(()).unwrap(), !status.is_success())
            .map_err(io::Error::other)?;
        Ok(status
            .is_success()
            .then(|| H2MultiStream::new(send, self.1)))
    }
}

struct CapsulesOnly;

impl Datagrams for CapsulesOnly {
    async fn receive(&mut self) -> Bytes {
        std::future::pending().await
    }
    fn send(&self, _: &[u8]) -> io::Result<bool> {
        Ok(false)
    }
}
