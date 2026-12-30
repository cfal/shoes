use std::{io, net::SocketAddr, time::Duration};

use tokio::time::{sleep, timeout};

use super::{
    stack::{Channel, Tunnel, Writer},
    transport,
};
use crate::{
    crypto::{CryptoTlsStream, TlsConnection, TlsReadMode},
    http2::stream::H2MultiStream,
    masque::ResolvedMasqueConfig,
};

pub(super) async fn dial_tls(
    endpoint: SocketAddr,
    config: &ResolvedMasqueConfig,
    bind_interface: Option<String>,
    carrier: Option<Box<dyn crate::async_stream::AsyncStream>>,
) -> io::Result<CryptoTlsStream<Box<dyn crate::async_stream::AsyncStream>>> {
    let tls = transport::tls_config(config, "h2")?;
    let name = config
        .sni()
        .to_owned()
        .try_into()
        .map_err(io::Error::other)?;
    let socket = match carrier {
        Some(socket) => socket,
        None => {
            let socket = crate::socket_util::new_tcp_socket(bind_interface, endpoint.is_ipv6())?
                .connect(endpoint)
                .await?;
            socket.set_nodelay(true)?;
            Box::new(socket)
        }
    };
    let connection =
        rustls::ClientConnection::new(std::sync::Arc::new(tls), name).map_err(io::Error::other)?;
    let tls = CryptoTlsStream::handshake(
        socket,
        TlsConnection::new(connection),
        TlsReadMode::Stream,
        &[],
    )
    .await?;
    if tls.alpn_protocol() != Some(b"h2") {
        return Err(io::Error::other("MASQUE peer did not negotiate h2"));
    }
    Ok(tls)
}

pub(super) async fn connect(
    endpoint: SocketAddr,
    config: &ResolvedMasqueConfig,
    bind_interface: Option<String>,
    carrier: Option<Box<dyn crate::async_stream::AsyncStream>>,
) -> io::Result<(Tunnel, Vec<std::net::IpAddr>)> {
    let tls = dial_tls(endpoint, config, bind_interface, carrier).await?;
    let (mut client, mut connection) = crate::http2::client_builder()
        .enable_push(false)
        .initial_window_size(crate::http2::CLIENT_STREAM_WINDOW)
        .initial_connection_window_size(crate::http2::CLIENT_CONNECTION_WINDOW)
        .handshake(tls)
        .await
        .map_err(io::Error::other)?;
    let mut ping = connection.ping_pong().unwrap();
    if !config.is_warp() {
        // h2's ready() only checks stream capacity. A PONG follows the peer's
        // initial SETTINGS, so an absent extension can be distinguished from a late one.
        tokio::select! {
            result = ping.ping(h2::Ping::opaque()) => result.map_err(io::Error::other)?,
            _ = &mut connection => return Err(io::Error::other("MASQUE HTTP/2 closed before SETTINGS")),
        };
        if !client.is_extended_connect_protocol_enabled() {
            return Err(io::Error::other(
                "MASQUE peer did not enable extended CONNECT",
            ));
        }
    }
    // Keep ownership of the socket in the dial future until the stack takes over.
    let interval = config.keepalive();
    let mut driver = Box::pin(async move {
        let keepalive = async {
            let Some(interval) = interval else {
                return std::future::pending().await;
            };
            loop {
                sleep(interval).await;
                if !matches!(
                    timeout(Duration::from_secs(15), ping.ping(h2::Ping::opaque())).await,
                    Ok(Ok(_))
                ) {
                    break;
                }
            }
        };
        tokio::select! {
            _ = connection => (),
            _ = keepalive => (),
        }
    });
    let uri = config.connect_uri()?;
    let request = if config.is_warp() {
        // Ordinary HTTP/2 CONNECT carries only the authority, including its port.
        let authority = uri
            .authority()
            .ok_or_else(|| io::Error::other("missing CONNECT authority"))?;
        let target = format!(
            "{}:{}",
            authority.host(),
            authority.port_u16().unwrap_or(443)
        );
        http::Request::connect(target)
            .header("cf-connect-proto", "cf-connect-ip")
            .header("pq-enabled", "false")
            .header("user-agent", "")
    } else {
        http::Request::connect(uri)
            .version(http::Version::HTTP_2)
            .extension(h2::ext::Protocol::from_static("connect-ip"))
            .header("capsule-protocol", "?1")
    };
    let mut request = request.body(()).map_err(io::Error::other)?;
    request.headers_mut().extend(transport::headers(config)?);
    let (response, send) = client
        .send_request(request, false)
        .map_err(io::Error::other)?;
    let response = tokio::select! {
        result = response => result.map_err(io::Error::other)?,
        _ = &mut driver => return Err(io::Error::other("MASQUE HTTP/2 connection closed during CONNECT")),
    };
    if !response.status().is_success() {
        return Err(io::Error::other(format!(
            "MASQUE CONNECT returned {}",
            response.status()
        )));
    }
    let (reader, writer) = tokio::io::split(H2MultiStream::new(send, response.into_body()));
    Channel {
        conn: None,
        datagrams: false,
        reader: Box::pin(reader),
        writer: Writer::H2(writer),
        driver,
        context: config.include_context_id(),
        idle: config
            .idle_timeout_secs
            .filter(|&s| s != 0)
            .map(|s| Duration::from_secs(s.into())),
    }
    .negotiate(config)
    .await
}
