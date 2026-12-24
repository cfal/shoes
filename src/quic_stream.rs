use std::pin::Pin;
use std::task::{Context, Poll};

use quinn::{RecvStream, SendStream};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use crate::async_stream::{AsyncPing, AsyncStream};

pub struct QuicStream {
    send_stream: SendStream,
    recv_stream: RecvStream,
    peer: Option<std::net::SocketAddr>,
    owner: Option<std::sync::Arc<dyn Send + Sync>>,
}

impl QuicStream {
    pub fn from(send_stream: quinn::SendStream, recv_stream: quinn::RecvStream) -> Self {
        Self {
            send_stream,
            recv_stream,
            peer: None,
            owner: None,
        }
    }

    pub fn with_peer(mut self, peer: std::net::SocketAddr) -> Self {
        self.peer = Some(peer);
        self
    }

    pub(crate) fn with_owner(mut self, owner: std::sync::Arc<dyn Send + Sync>) -> Self {
        self.owner = Some(owner);
        self
    }
}

impl AsyncRead for QuicStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let this = self.get_mut();
        Pin::new(&mut this.recv_stream).poll_read(cx, buf)
    }
}

impl AsyncWrite for QuicStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        let this = self.get_mut();
        Pin::new(&mut this.send_stream)
            .poll_write(cx, buf)
            .map_err(|err| err.into())
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        // this is a no-op, so return ready directly
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        // TODO: this was previously disabled because, because it caused a panic with a mutex poison error in quinn.
        // ref: https://github.com/quinn-rs/quinn/issues/1298
        let this = self.get_mut();
        Pin::new(&mut this.send_stream).poll_shutdown(cx)
    }
}

impl AsyncPing for QuicStream {
    fn supports_ping(&self) -> bool {
        false
    }
}

impl AsyncStream for QuicStream {
    fn peer_addr(&self) -> Option<std::net::SocketAddr> {
        self.peer
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn quic_stream_without_ping_returns_ok_false() {
        let certificate = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let mut roots = rustls::RootCertStore::empty();
        roots.add(certificate.cert.der().clone()).unwrap();
        let server_config = quinn::ServerConfig::with_single_cert(
            vec![certificate.cert.der().clone()],
            rustls::pki_types::PrivatePkcs8KeyDer::from(certificate.signing_key.serialize_der())
                .into(),
        )
        .unwrap();
        let server =
            quinn::Endpoint::server(server_config, "127.0.0.1:0".parse().unwrap()).unwrap();
        let mut client = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
        client.set_default_client_config(
            quinn::ClientConfig::with_root_certificates(std::sync::Arc::new(roots)).unwrap(),
        );
        let connect = client
            .connect(server.local_addr().unwrap(), "localhost")
            .unwrap();
        let (client_conn, server_conn) = tokio::join!(async { connect.await.unwrap() }, async {
            server.accept().await.unwrap().await.unwrap()
        },);
        let (send, recv) = client_conn.open_bi().await.unwrap();
        drop(server_conn);

        let mut stream = QuicStream::from(send, recv);
        assert!(!stream.supports_ping());
        let mut cx = Context::from_waker(std::task::Waker::noop());
        assert!(matches!(
            Pin::new(&mut stream).poll_write_ping(&mut cx),
            Poll::Ready(Ok(false))
        ));
    }
}

#[cfg(test)]
crate::stream_contract::contract!(stream_contract, crate::stream_contract::quic(b"", |s| s));
