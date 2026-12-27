//! Ordinary HTTP/3 CONNECT. Each TCP flow gets a request stream, with
//! independent send and receive halves on the shared connection.
use std::{
    io,
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    task::{Context, Poll, ready},
};

use bytes::{Buf, Bytes};
use h3::client::{RequestStream, SendRequest};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio_util::sync::ReusableBoxFuture;

use crate::async_stream::{AsyncPing, AsyncStream};

type H3SendRequest = SendRequest<h3_quinn::OpenStreams, Bytes>;
type H3Upload = RequestStream<h3_quinn::SendStream<Bytes>, Bytes>;

#[derive(Clone)]
pub(super) struct Client {
    conn: quinn::Connection,
    sender: H3SendRequest,
    retired: Arc<AtomicBool>,
}

impl Client {
    pub(super) async fn new(conn: quinn::Connection) -> io::Result<Self> {
        let (mut driver, sender) = h3::client::builder()
            .max_field_section_size(65536)
            .send_grease(false)
            .build(h3_quinn::Connection::new(conn.clone()))
            .await
            .map_err(io::Error::other)?;
        let retired = Arc::new(AtomicBool::new(false));
        let done = retired.clone();
        tokio::spawn(crate::network_tasks::inherit(async move {
            driver.wait_idle().await;
            done.store(true, Ordering::Release);
        }));
        Ok(Self {
            conn,
            sender,
            retired,
        })
    }

    pub(super) fn closed(&self) -> bool {
        self.retired.load(Ordering::Acquire) || self.conn.close_reason().is_some()
    }

    pub(super) async fn connect(mut self, authority: String) -> io::Result<Box<dyn AsyncStream>> {
        let authority: http::uri::Authority = authority.parse().map_err(io::Error::other)?;
        if authority.as_str().contains('@') || authority.port_u16().is_none() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid CONNECT authority",
            ));
        }
        let request = http::Request::connect(authority)
            .body(())
            .map_err(io::Error::other)?;
        let request_error = |e| {
            if matches!(
                e,
                h3::error::StreamError::RemoteClosing | h3::error::StreamError::ConnectionError(_)
            ) {
                self.retired.store(true, Ordering::Release);
            }
            io::Error::other(e)
        };
        let mut stream = self
            .sender
            .send_request(request)
            .await
            .map_err(request_error)?;
        loop {
            let status = stream
                .recv_response()
                .await
                .map_err(request_error)?
                .status();
            if status.is_informational() {
                continue;
            }
            if !status.is_success() {
                return Err(io::Error::other(format!(
                    "WARP CONNECT failed with {status}"
                )));
            }
            break;
        }
        let (send, recv) = stream.split();
        Ok(Box::new(Stream {
            send: Some(send),
            recv,
            buffered: Bytes::new(),
            pending: ReusableBoxFuture::new(std::future::pending()),
            pending_active: false,
            _owner: self.sender,
        }))
    }
}

struct Stream {
    send: Option<H3Upload>,
    recv: RequestStream<h3_quinn::RecvStream, Bytes>,
    buffered: Bytes,
    pending: ReusableBoxFuture<'static, io::Result<Option<H3Upload>>>,
    pending_active: bool,
    // Dropping the last H3 sender closes the connection, including active flows.
    _owner: H3SendRequest,
}

impl AsyncPing for Stream {}
impl AsyncStream for Stream {}

impl AsyncRead for Stream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if out.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        while self.buffered.is_empty() {
            let Some(mut data) = ready!(self.recv.poll_recv_data(cx)).map_err(io::Error::other)?
            else {
                return Poll::Ready(Ok(()));
            };
            self.buffered = data.copy_to_bytes(data.remaining());
        }
        let len = out.remaining().min(self.buffered.len());
        out.put_slice(&self.buffered.split_to(len));
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for Stream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        ready!(self.as_mut().poll_flush(cx))?;
        let Some(mut send) = self.send.take() else {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        };
        // At most one bounded DATA frame is accepted ahead of QUIC flow control.
        let len = buf.len().min(16384);
        let chunk = Bytes::copy_from_slice(&buf[..len]);
        self.pending_active = true;
        self.pending.set(async move {
            send.send_data(chunk).await.map_err(io::Error::other)?;
            Ok(Some(send))
        });
        if let Poll::Ready(result) = self.poll_flush(cx) {
            result?;
        }
        Poll::Ready(Ok(len))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.pending_active {
            let result = ready!(self.pending.poll(cx));
            self.pending_active = false;
            self.send = result?;
        }
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(self.as_mut().poll_flush(cx))?;
        if let Some(mut send) = self.send.take() {
            self.pending_active = true;
            self.pending.set(async move {
                send.finish().await.map_err(io::Error::other)?;
                Ok(None)
            });
        }
        self.poll_flush(cx)
    }
}
