use std::{io, net::SocketAddr, time::Duration};

use quinn::VarInt;
use quinn_proto::coding::Codec;
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    time::{sleep, timeout},
};

use super::{stack::Tunnel, transport};
use crate::{
    crypto::{CryptoTlsStream, TlsConnection, TlsReadMode},
    http2::stream::H2MultiStream,
    ip_stack::packet::PacketBuffer,
    masque::MasqueClientConfig,
};

pub(super) async fn connect(
    endpoint: SocketAddr,
    config: &MasqueClientConfig,
    bind_interface: Option<String>,
    carrier: Option<Box<dyn crate::async_stream::AsyncStream>>,
) -> io::Result<Tunnel> {
    let tls = transport::tls_config(&config.private_key, &config.peer_public_key, b"h2")?;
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

    let (mut client, mut connection) = crate::http2::client_builder()
        .enable_push(false)
        .initial_window_size(crate::http2::STREAM_WINDOW)
        .initial_connection_window_size(crate::http2::CONNECTION_WINDOW)
        .handshake(tls)
        .await
        .map_err(io::Error::other)?;
    let mut ping = connection.ping_pong().unwrap();
    // Keep ownership of the socket in the dial future until the stack takes over.
    let mut driver = Box::pin(async move {
        let keepalive = async {
            loop {
                sleep(Duration::from_secs(15)).await;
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
    // Ordinary HTTP/2 CONNECT carries only the authority, including its port.
    let uri = config.connect_uri()?;
    let authority = uri
        .authority()
        .ok_or_else(|| io::Error::other("missing CONNECT authority"))?;
    let target = format!(
        "{}:{}",
        authority.host(),
        authority.port_u16().unwrap_or(443)
    );
    let request = http::Request::connect(target)
        .header("cf-connect-proto", "cf-connect-ip")
        .header("pq-enabled", "false")
        .header("user-agent", "")
        .body(())
        .map_err(io::Error::other)?;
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
    Ok(Tunnel::H2(
        H2MultiStream::new(send, response.into_body()),
        driver,
    ))
}

pub(super) const MAX_CAPSULE: usize = 65535;

async fn varint(reader: &mut (impl AsyncRead + Unpin)) -> io::Result<u64> {
    let mut bytes = [0; 8];
    bytes[0] = reader.read_u8().await?;
    let width = 1 << (bytes[0] >> 6);
    reader.read_exact(&mut bytes[1..width]).await?;
    Ok(VarInt::decode(&mut &bytes[..width]).unwrap().into_inner())
}

pub(super) async fn receive(
    reader: &mut (impl AsyncRead + Unpin),
    mtu: usize,
) -> io::Result<PacketBuffer> {
    loop {
        let kind = varint(reader).await?;
        let len = varint(reader).await?;
        if len > MAX_CAPSULE as u64 || (kind == 0 && len > mtu as u64) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "oversized MASQUE capsule",
            ));
        }
        if kind != 0 {
            tokio::io::copy(&mut reader.take(len), &mut tokio::io::sink()).await?;
            continue;
        }
        let mut packet = PacketBuffer::with_capacity(len as usize);
        packet.resize(len as usize);
        reader.read_exact(&mut packet).await?;
        return Ok(packet);
    }
}

pub(super) async fn send(writer: &mut (impl AsyncWrite + Unpin), packet: &[u8]) -> io::Result<()> {
    // Unlike HTTP/3 datagrams, type zero carries the IP packet without a context ID.
    let mut frame = Vec::with_capacity(packet.len() + 3);
    frame.push(0);
    VarInt::from_u32(packet.len() as u32).encode(&mut frame);
    frame.extend_from_slice(packet);
    writer.write_all(&frame).await
}
