use futures::ready;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::task::{Context, Poll};
use tokio::io::ReadBuf;

use crate::address::{Address, NetLocation};
use crate::async_stream::{
    AsyncFlushMessage, AsyncMessageStream, AsyncPing, AsyncReadMessage, AsyncReadSourcedMessage,
    AsyncReadTargetedMessage, AsyncShutdownMessage, AsyncSourcedMessageStream,
    AsyncTargetedMessageStream, AsyncWriteMessage, AsyncWriteSourcedMessage,
    AsyncWriteTargetedMessage,
};
use crate::util::allocate_vec;

pub struct SnellUdpStream {
    stream: Box<dyn AsyncMessageStream>,
    peer: Option<SocketAddr>,
    max_payload_size: usize,

    read_buf: Box<[u8]>,

    write_buf: Box<[u8]>,
    write_buf_end_offset: usize,

    is_eof: bool,
}

impl SnellUdpStream {
    pub fn new(stream: Box<dyn AsyncMessageStream>, max_payload_size: usize) -> Self {
        Self {
            stream,
            peer: None,
            max_payload_size,

            read_buf: allocate_vec(65535).into_boxed_slice(),

            write_buf: allocate_vec(65535).into_boxed_slice(),
            write_buf_end_offset: 0,

            is_eof: false,
        }
    }

    pub fn with_peer(mut self, peer: Option<SocketAddr>) -> Self {
        self.peer = peer;
        self
    }
}

impl AsyncReadTargetedMessage for SnellUdpStream {
    fn poll_read_targeted_message(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<NetLocation>> {
        let this = self.get_mut();
        if this.is_eof {
            return Poll::Ready(Ok(NetLocation::UNSPECIFIED));
        }

        let mut read_buf = ReadBuf::new(&mut this.read_buf);
        ready!(Pin::new(&mut this.stream).poll_read_message(cx, &mut read_buf))?;

        let len = read_buf.filled().len();
        if len == 0 {
            this.is_eof = true;
            return Poll::Ready(Ok(NetLocation::UNSPECIFIED));
        }

        if len < 4 {
            return Poll::Ready(Err(std::io::Error::other("snell packet size too small")));
        }

        if len > this.max_payload_size {
            return Poll::Ready(Err(std::io::Error::other("snell packet size too big")));
        }

        let cmd = this.read_buf[0];
        if cmd != 1 {
            return Poll::Ready(Err(std::io::Error::other(format!(
                "invalid snell command: {cmd}"
            ))));
        }

        let address_len = this.read_buf[1] as usize;
        let (location, data_offset) = if address_len == 0 {
            let ip_version = this.read_buf[2];
            if ip_version == 4 {
                if len < 9 {
                    return Poll::Ready(Err(std::io::Error::other(
                        "invalid snell packet size for ipv4 target",
                    )));
                }
                let ip_bytes: [u8; 4] = this.read_buf[3..7].try_into().unwrap();
                let ip_addr = Ipv4Addr::from(ip_bytes);
                let port = u16::from_be_bytes(this.read_buf[7..9].try_into().unwrap());
                (NetLocation::new(Address::Ipv4(ip_addr), port), 9)
            } else if ip_version == 6 {
                if len < 21 {
                    return Poll::Ready(Err(std::io::Error::other(
                        "invalid snell packet size for ipv6 target",
                    )));
                }
                let ip_bytes: [u8; 16] = this.read_buf[3..19].try_into().unwrap();
                let ip_addr = Ipv6Addr::from(ip_bytes);
                let port = u16::from_be_bytes(this.read_buf[19..21].try_into().unwrap());
                (NetLocation::new(Address::Ipv6(ip_addr), port), 21)
            } else {
                return Poll::Ready(Err(std::io::Error::other(format!(
                    "invalid ip version: {ip_version}"
                ))));
            }
        } else {
            if len < 4 + address_len {
                return Poll::Ready(Err(std::io::Error::other(
                    "invalid snell packet size for host target",
                )));
            }
            let hostname_bytes = &this.read_buf[2..2 + address_len];
            let hostname = std::str::from_utf8(hostname_bytes)
                .map_err(|e| std::io::Error::other(format!("could not parse hostname: {e}")))?;
            let port = u16::from_be_bytes(
                this.read_buf[2 + address_len..4 + address_len]
                    .try_into()
                    .unwrap(),
            );
            (
                NetLocation::new(Address::Hostname(hostname.to_string()), port),
                4 + address_len,
            )
        };

        buf.put_slice(&this.read_buf[data_offset..len]);
        Poll::Ready(Ok(location))
    }
}

impl AsyncWriteSourcedMessage for SnellUdpStream {
    fn supports_hostname_source(&self) -> bool {
        false
    }

    fn poll_write_sourced_message(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
        source: &NetLocation,
    ) -> Poll<std::io::Result<()>> {
        let mut this = self.get_mut();

        if this.write_buf_end_offset > 0 {
            // Buffer may be written but flush incomplete; continues in that case.
            if let Poll::Ready(Err(e)) = Pin::new(&mut this).poll_flush_message(cx) {
                return Poll::Ready(Err(e));
            }
            if this.write_buf_end_offset > 0 {
                return Poll::Pending;
            }
        }

        let buf_len = buf.len();
        let source = source.to_socket_addr_nonblocking().ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::Unsupported,
                "Snell UDP replies require an IP address",
            )
        })?;
        let offset = match source {
            SocketAddr::V4(socket_addr) => {
                this.write_buf[0] = 4;
                this.write_buf[1..5].copy_from_slice(&socket_addr.ip().octets());
                this.write_buf[5..7].copy_from_slice(&socket_addr.port().to_be_bytes());
                7
            }
            SocketAddr::V6(socket_addr) => {
                this.write_buf[0] = 6;
                this.write_buf[1..17].copy_from_slice(&socket_addr.ip().octets());
                this.write_buf[17..19].copy_from_slice(&socket_addr.port().to_be_bytes());
                19
            }
        };

        if buf_len
            > this
                .max_payload_size
                .min(this.write_buf.len())
                .saturating_sub(offset)
        {
            return Poll::Ready(Ok(()));
        }
        this.write_buf[offset..offset + buf_len].copy_from_slice(buf);
        this.write_buf_end_offset = offset + buf_len;

        Poll::Ready(Ok(()))
    }
}

impl AsyncFlushMessage for SnellUdpStream {
    fn poll_flush_message(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        let this = self.get_mut();
        if this.write_buf_end_offset > 0 {
            ready!(
                Pin::new(&mut this.stream)
                    .poll_write_message(cx, &this.write_buf[0..this.write_buf_end_offset])
            )?;
            this.write_buf_end_offset = 0;
        }
        Pin::new(&mut this.stream).poll_flush_message(cx)
    }
}

impl AsyncShutdownMessage for SnellUdpStream {
    fn poll_shutdown_message(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<std::io::Result<()>> {
        let mut this = self.get_mut();
        ready!(Pin::new(&mut this).poll_flush_message(cx))?;
        Pin::new(&mut this.stream).poll_shutdown_message(cx)
    }
}

impl AsyncPing for SnellUdpStream {
    fn supports_ping(&self) -> bool {
        self.stream.supports_ping()
    }

    /// Writes a ping message to the highest level stream abstraction that supports pings.
    fn poll_write_ping(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<bool>> {
        Pin::new(&mut self.get_mut().stream).poll_write_ping(cx)
    }
}

impl AsyncTargetedMessageStream for SnellUdpStream {
    fn peer_addr(&self) -> Option<SocketAddr> {
        self.peer
    }
}

/// Client-side Snell UDP stream.
/// Writes requests with target (cmd + address format) and reads responses with source (ip_version format).
pub struct SnellUdpClientStream {
    stream: Box<dyn AsyncMessageStream>,
    max_payload_size: usize,

    read_buf: Box<[u8]>,

    write_buf: Box<[u8]>,
    write_buf_end_offset: usize,

    is_eof: bool,
}

impl SnellUdpClientStream {
    pub fn new(stream: Box<dyn AsyncMessageStream>, max_payload_size: usize) -> Self {
        Self {
            stream,
            max_payload_size,

            read_buf: allocate_vec(65535).into_boxed_slice(),

            write_buf: allocate_vec(65535).into_boxed_slice(),
            write_buf_end_offset: 0,

            is_eof: false,
        }
    }
}

/// Reads response format: ip_version(1) + ip(4/16) + port(2) + data
/// Returns the source SocketAddr
impl AsyncReadSourcedMessage for SnellUdpClientStream {
    fn poll_read_sourced_message(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<SocketAddr>> {
        let this = self.get_mut();
        if this.is_eof {
            return Poll::Ready(Ok(SocketAddr::new(
                std::net::IpAddr::V4(Ipv4Addr::UNSPECIFIED),
                0,
            )));
        }

        let mut read_buf = ReadBuf::new(&mut this.read_buf);
        ready!(Pin::new(&mut this.stream).poll_read_message(cx, &mut read_buf))?;

        let len = read_buf.filled().len();
        if len == 0 {
            this.is_eof = true;
            return Poll::Ready(Ok(SocketAddr::new(
                std::net::IpAddr::V4(Ipv4Addr::UNSPECIFIED),
                0,
            )));
        }

        // Response format: ip_version(1) + ip(4/16) + port(2) + data
        if len < 7 {
            return Poll::Ready(Err(std::io::Error::other(
                "snell response packet too small",
            )));
        }

        if len > this.max_payload_size {
            return Poll::Ready(Err(std::io::Error::other("snell response packet too big")));
        }

        let ip_version = this.read_buf[0];
        let (source_addr, data_offset) = if ip_version == 4 {
            if len < 7 {
                return Poll::Ready(Err(std::io::Error::other(
                    "invalid snell response packet size for ipv4",
                )));
            }
            let ip_bytes: [u8; 4] = this.read_buf[1..5].try_into().unwrap();
            let ip_addr = Ipv4Addr::from(ip_bytes);
            let port = u16::from_be_bytes(this.read_buf[5..7].try_into().unwrap());
            (SocketAddr::new(std::net::IpAddr::V4(ip_addr), port), 7)
        } else if ip_version == 6 {
            if len < 19 {
                return Poll::Ready(Err(std::io::Error::other(
                    "invalid snell response packet size for ipv6",
                )));
            }
            let ip_bytes: [u8; 16] = this.read_buf[1..17].try_into().unwrap();
            let ip_addr = Ipv6Addr::from(ip_bytes);
            let port = u16::from_be_bytes(this.read_buf[17..19].try_into().unwrap());
            (SocketAddr::new(std::net::IpAddr::V6(ip_addr), port), 19)
        } else {
            return Poll::Ready(Err(std::io::Error::other(format!(
                "invalid snell response ip version: {ip_version}"
            ))));
        };

        buf.put_slice(&this.read_buf[data_offset..len]);
        Poll::Ready(Ok(source_addr))
    }
}

/// Writes request format: cmd(1=0x01) + address_len(1) + [hostname bytes | ip_version(1) + ip(4/16)] + port(2) + data
impl AsyncWriteTargetedMessage for SnellUdpClientStream {
    fn poll_write_targeted_message(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
        target: &NetLocation,
    ) -> Poll<std::io::Result<()>> {
        let mut this = self.get_mut();

        if this.write_buf_end_offset > 0 {
            if let Poll::Ready(Err(e)) = Pin::new(&mut this).poll_flush_message(cx) {
                return Poll::Ready(Err(e));
            }
            if this.write_buf_end_offset > 0 {
                return Poll::Pending;
            }
        }

        let buf_len = buf.len();
        this.write_buf[0] = 1; // cmd = data

        let offset = match target.address() {
            Address::Ipv4(ip) => {
                // address_len = 0 means IP address follows
                this.write_buf[1] = 0;
                this.write_buf[2] = 4; // ip_version
                this.write_buf[3..7].copy_from_slice(&ip.octets());
                this.write_buf[7..9].copy_from_slice(&target.port().to_be_bytes());
                9
            }
            Address::Ipv6(ip) => {
                this.write_buf[1] = 0;
                this.write_buf[2] = 6; // ip_version
                this.write_buf[3..19].copy_from_slice(&ip.octets());
                this.write_buf[19..21].copy_from_slice(&target.port().to_be_bytes());
                21
            }
            Address::Hostname(hostname) => {
                let hostname_bytes = hostname.as_bytes();
                let hostname_len = hostname_bytes.len();
                if hostname_len > 255 {
                    return Poll::Ready(Err(std::io::Error::other("hostname too long")));
                }
                this.write_buf[1] = hostname_len as u8;
                this.write_buf[2..2 + hostname_len].copy_from_slice(hostname_bytes);
                let port_offset = 2 + hostname_len;
                this.write_buf[port_offset..port_offset + 2]
                    .copy_from_slice(&target.port().to_be_bytes());
                port_offset + 2
            }
        };

        if buf_len
            > this
                .max_payload_size
                .min(this.write_buf.len())
                .saturating_sub(offset)
        {
            return Poll::Ready(Ok(()));
        }
        this.write_buf[offset..offset + buf_len].copy_from_slice(buf);
        this.write_buf_end_offset = offset + buf_len;

        Poll::Ready(Ok(()))
    }
}

impl AsyncFlushMessage for SnellUdpClientStream {
    fn poll_flush_message(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        let this = self.get_mut();
        if this.write_buf_end_offset > 0 {
            ready!(
                Pin::new(&mut this.stream)
                    .poll_write_message(cx, &this.write_buf[0..this.write_buf_end_offset])
            )?;
            this.write_buf_end_offset = 0;
        }
        Pin::new(&mut this.stream).poll_flush_message(cx)
    }
}

impl AsyncShutdownMessage for SnellUdpClientStream {
    fn poll_shutdown_message(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<std::io::Result<()>> {
        let mut this = self.get_mut();
        ready!(Pin::new(&mut this).poll_flush_message(cx))?;
        Pin::new(&mut this.stream).poll_shutdown_message(cx)
    }
}

impl AsyncPing for SnellUdpClientStream {
    fn supports_ping(&self) -> bool {
        self.stream.supports_ping()
    }

    fn poll_write_ping(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<bool>> {
        Pin::new(&mut self.get_mut().stream).poll_write_ping(cx)
    }
}

impl AsyncSourcedMessageStream for SnellUdpClientStream {}

#[cfg(test)]
mod tests {
    use super::*;

    use crate::shadowsocks::{DefaultKey, ShadowsocksStream, ShadowsocksStreamType};
    use futures::future::poll_fn;
    use std::sync::Arc;
    use tokio::time::{Duration, timeout};

    fn encrypted(io: tokio::io::DuplexStream) -> ShadowsocksStream {
        ShadowsocksStream::new(
            Box::new(io),
            ShadowsocksStreamType::Aead,
            &aws_lc_rs::aead::AES_128_GCM,
            16,
            Arc::new(Box::new(DefaultKey::new("test", 16))),
            None,
        )
    }

    #[tokio::test]
    async fn ssmsg_empty_first_write() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let (left, right) = tokio::io::duplex(256);
        let mut writer = encrypted(left);
        assert_eq!(writer.write(&[]).await.unwrap(), 0);
        writer.write_all(b"x").await.unwrap();
        assert_eq!(encrypted(right).read_u8().await.unwrap(), b'x');
    }

    #[tokio::test]
    async fn ssmsg_shutdown_drains_cached_message() {
        use tokio::io::AsyncReadExt;
        let (left, right) = tokio::io::duplex(256);
        let mut writer = encrypted(left);
        poll_fn(|cx| Pin::new(&mut writer).poll_write_message(cx, b"last"))
            .await
            .unwrap();
        poll_fn(|cx| Pin::new(&mut writer).poll_shutdown_message(cx))
            .await
            .unwrap();
        let mut received = Vec::new();
        encrypted(right).read_to_end(&mut received).await.unwrap();
        assert_eq!(received, b"last");
    }

    #[tokio::test]
    async fn ssmsg_requests_resume_after_backpressure() {
        let (left, right) = tokio::io::duplex(256);
        let mut writer = SnellUdpClientStream::new(Box::new(encrypted(left)), 16383);
        let mut reader = SnellUdpStream::new(Box::new(encrypted(right)), 16383);
        let peer = NetLocation::from_str("127.0.0.1:53", None).unwrap();
        let send = async {
            for id in 1..=4 {
                let payload = vec![id; 12000];
                poll_fn(|cx| {
                    Pin::new(&mut writer).poll_write_targeted_message(cx, &payload, &peer)
                })
                .await
                .unwrap();
            }
            poll_fn(|cx| Pin::new(&mut writer).poll_shutdown_message(cx))
                .await
                .unwrap();
        };
        let receive = async {
            let mut data = vec![0; 16383];
            for id in 1..=5 {
                let mut buf = ReadBuf::new(&mut data);
                let from =
                    poll_fn(|cx| Pin::new(&mut reader).poll_read_targeted_message(cx, &mut buf))
                        .await
                        .unwrap();
                if id == 5 {
                    assert!(buf.filled().is_empty());
                } else {
                    assert_eq!(from, peer);
                    assert_eq!(buf.filled(), vec![id; 12000]);
                }
            }
        };
        timeout(Duration::from_secs(3), async {
            tokio::join!(send, receive);
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn ssmsg_responses_resume_after_backpressure() {
        let (left, right) = tokio::io::duplex(256);
        let mut writer = SnellUdpStream::new(Box::new(encrypted(left)), 16383);
        let mut reader = SnellUdpClientStream::new(Box::new(encrypted(right)), 16383);
        let peer = NetLocation::from_str("127.0.0.1:53", None).unwrap();
        let send = async {
            for id in 1..=4 {
                let payload = vec![id; 12000];
                poll_fn(|cx| Pin::new(&mut writer).poll_write_sourced_message(cx, &payload, &peer))
                    .await
                    .unwrap();
            }
            poll_fn(|cx| Pin::new(&mut writer).poll_shutdown_message(cx))
                .await
                .unwrap();
        };
        let receive = async {
            let mut data = vec![0; 16383];
            for id in 1..=5 {
                let mut buf = ReadBuf::new(&mut data);
                let from =
                    poll_fn(|cx| Pin::new(&mut reader).poll_read_sourced_message(cx, &mut buf))
                        .await
                        .unwrap();
                if id == 5 {
                    assert!(buf.filled().is_empty());
                } else {
                    assert_eq!(from, peer.to_socket_addr_nonblocking().unwrap());
                    assert_eq!(buf.filled(), vec![id; 12000]);
                }
            }
        };
        timeout(Duration::from_secs(3), async {
            tokio::join!(send, receive);
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn oversized_datagrams_are_dropped_without_poisoning_the_relay() {
        let peer = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        socket.connect(peer.local_addr().unwrap()).await.unwrap();
        let mut client = SnellUdpClientStream::new(Box::new(socket), 16383);
        for (target, header_len) in [
            (NetLocation::from_str("127.0.0.1:53", None).unwrap(), 9),
            (NetLocation::from_str("[::1]:53", None).unwrap(), 21),
            (
                NetLocation::new(Address::Hostname("a".repeat(255)), 53),
                259,
            ),
        ] {
            for size in [65535, 16384 - header_len, 16383 - header_len] {
                futures::future::poll_fn(|cx| {
                    Pin::new(&mut client).poll_write_targeted_message(cx, &vec![1; size], &target)
                })
                .await
                .unwrap();
                assert_eq!(
                    client.write_buf_end_offset,
                    if size + header_len > 16383 { 0 } else { 16383 }
                );
            }
            futures::future::poll_fn(|cx| Pin::new(&mut client).poll_flush_message(cx))
                .await
                .unwrap();
            let mut received = vec![0; 16384];
            assert_eq!(peer.recv(&mut received).await.unwrap(), 16383);
        }
        let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        socket.connect(peer.local_addr().unwrap()).await.unwrap();
        let mut server = SnellUdpStream::new(Box::new(socket), 16383);
        for (source, header_len) in [
            (NetLocation::from_str("127.0.0.1:53", None).unwrap(), 7),
            (NetLocation::from_str("[::1]:53", None).unwrap(), 19),
        ] {
            for size in [65535, 16384 - header_len, 16383 - header_len] {
                futures::future::poll_fn(|cx| {
                    Pin::new(&mut server).poll_write_sourced_message(cx, &vec![1; size], &source)
                })
                .await
                .unwrap();
                assert_eq!(
                    server.write_buf_end_offset,
                    if size + header_len > 16383 { 0 } else { 16383 }
                );
            }
            futures::future::poll_fn(|cx| Pin::new(&mut server).poll_flush_message(cx))
                .await
                .unwrap();
            let mut received = vec![0; 16384];
            assert_eq!(peer.recv(&mut received).await.unwrap(), 16383);
        }
    }
}

#[cfg(test)]
mod wire_vectors;
