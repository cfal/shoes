//! RFC 9298 CONNECT-UDP over HTTP Datagrams and DATAGRAM capsules.

use std::{
    collections::HashMap,
    io,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll, ready},
};

use bytes::{Buf, Bytes};
use futures::{Stream, stream};
use parking_lot::Mutex;
use quinn::{Connection, SendDatagramError, VarInt};
use quinn_proto::coding::Codec;
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, ReadBuf, WriteHalf},
    sync::mpsc,
};
use tokio_util::task::AbortOnDropHandle;

use super::tcp_proxy::{
    ConnectTcpH2Client, ConnectTcpH3Client, ExtraHeaders, H2Session, H3Session, TcpProxyMode,
    next_number, number, request, skip,
};
use crate::{
    address::NetLocation,
    async_stream::{
        AsyncFlushMessage, AsyncMessageStream, AsyncPing, AsyncReadMessage, AsyncShutdownMessage,
        AsyncStream, AsyncWriteMessage,
    },
    network_tasks,
};

const MAX_PAYLOAD: usize = 65527;
const ROUTE_CAPACITY: usize = 64;

pub(super) fn default_template(authority: &str) -> String {
    format!("https://{authority}/.well-known/masque/udp/{{target_host}}/{{target_port}}/")
}

#[derive(Clone)]
pub(super) struct ConnectUdpH2Client {
    session: H2Session,
    uri_template: String,
    headers: ExtraHeaders,
    disable_capsule_context_id: bool,
}

impl ConnectUdpH2Client {
    pub(super) async fn new<T>(
        io: T,
        uri_template: String,
        headers: ExtraHeaders,
        disable_capsule_context_id: bool,
    ) -> io::Result<Self>
    where
        T: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        Ok(Self {
            session: H2Session::new(io, true).await?,
            uri_template,
            headers,
            disable_capsule_context_id,
        })
    }

    pub(super) fn tcp_client(&self, mode: TcpProxyMode) -> ConnectTcpH2Client {
        ConnectTcpH2Client::from_session(self.session.clone(), mode, self.headers.clone())
    }

    pub(super) fn closed(&self) -> bool {
        self.session.closed()
    }

    pub(super) async fn connect_udp(
        &self,
        target: &NetLocation,
    ) -> io::Result<Box<dyn AsyncMessageStream>> {
        let req = request(
            target,
            Some(("connect-udp", &self.uri_template)),
            &self.headers,
        )?;
        let stream = self.session.connect(req).await?;
        Ok(Box::new(UdpStream::new(
            Box::new(stream),
            None,
            !self.disable_capsule_context_id,
        )))
    }
}

type Routes = Arc<Mutex<HashMap<u64, mpsc::Sender<Bytes>>>>;

struct Demux {
    routes: Routes,
    _task: AbortOnDropHandle<()>,
}

impl Demux {
    fn new(conn: Connection) -> Arc<Self> {
        let routes = Routes::default();
        let table = routes.clone();
        let task = network_tasks::spawn(async move {
            while let Ok(mut data) = conn.read_datagram().await {
                let Ok(id) = VarInt::decode(&mut data) else {
                    continue;
                };
                if VarInt::decode(&mut data).map(|v| v.into_inner()) != Ok(0)
                    || data.len() > MAX_PAYLOAD
                {
                    continue;
                }
                // Never let a stalled UDP consumer block unrelated tunnels.
                if let Some(tx) = table.lock().get(&id.into_inner()) {
                    let _ = tx.try_send(data);
                }
            }
        });
        Arc::new(Self {
            routes,
            _task: AbortOnDropHandle::new(task),
        })
    }

    fn register(self: &Arc<Self>, id: u64, session: &H3Session) -> Route {
        let (tx, rx) = mpsc::channel(ROUTE_CAPACITY);
        self.routes.lock().insert(id, tx);
        let mut prefix = Vec::with_capacity(9);
        VarInt::from_u64(id).unwrap().encode(&mut prefix);
        prefix.push(0);
        Route {
            demux: self.clone(),
            id,
            rx,
            prefix,
            sender: session.datagrams.then(|| session.conn.clone()),
        }
    }
}

struct Route {
    demux: Arc<Demux>,
    id: u64,
    rx: mpsc::Receiver<Bytes>,
    prefix: Vec<u8>,
    sender: Option<Connection>,
}

impl Drop for Route {
    fn drop(&mut self) {
        self.demux.routes.lock().remove(&self.id);
    }
}

impl Route {
    fn try_send(&self, payload: &[u8]) -> io::Result<bool> {
        let Some(conn) = &self.sender else {
            return Ok(false);
        };
        let len = self.prefix.len() + payload.len();
        if conn.max_datagram_size().is_none_or(|max| len > max) {
            return Ok(false);
        }
        let mut packet = Vec::with_capacity(len);
        packet.extend_from_slice(&self.prefix);
        packet.extend_from_slice(payload);
        match conn.send_datagram(packet.into()) {
            Ok(()) => Ok(true),
            Err(SendDatagramError::ConnectionLost(e)) => Err(e.into()),
            // The path MTU can change between the size check and the send.
            Err(_) => Ok(false),
        }
    }
}

#[derive(Clone)]
pub(super) struct ConnectUdpH3Client {
    session: Arc<H3Session>,
    demux: Arc<Demux>,
    uri_template: String,
    headers: ExtraHeaders,
}

impl ConnectUdpH3Client {
    pub(super) async fn new(
        conn: Connection,
        uri_template: String,
        headers: ExtraHeaders,
    ) -> io::Result<Self> {
        let session = H3Session::new(conn, true).await?;
        let demux = Demux::new(session.conn.clone());
        Ok(Self {
            session,
            demux,
            uri_template,
            headers,
        })
    }

    pub(super) fn tcp_client(&self, mode: TcpProxyMode) -> ConnectTcpH3Client {
        ConnectTcpH3Client::from_session(self.session.clone(), mode, self.headers.clone())
    }

    pub(super) fn closed(&self) -> bool {
        self.session.closed()
    }

    pub(super) async fn connect_udp(
        &self,
        target: &NetLocation,
    ) -> io::Result<Box<dyn AsyncMessageStream>> {
        let req = request(
            target,
            Some(("connect-udp", &self.uri_template)),
            &self.headers,
        )?;
        let (stream, route) = self
            .session
            .connect(req, |id| self.demux.register(id, &self.session))
            .await?;
        Ok(Box::new(UdpStream::new(stream, Some(route), true)))
    }

    #[cfg(test)]
    pub(super) fn route_count(&self) -> usize {
        self.demux.routes.lock().len()
    }
}

fn capsule(payload: &[u8], with_context: bool) -> Bytes {
    let mut data = Vec::with_capacity(payload.len() + 6);
    data.push(0);
    VarInt::from_u32((payload.len() + usize::from(with_context)) as u32).encode(&mut data);
    if with_context {
        data.push(0);
    }
    data.extend_from_slice(payload);
    data.into()
}

type UdpProxyPackets = Pin<Box<dyn Stream<Item = io::Result<Bytes>> + Send>>;

fn capsules(
    reader: impl AsyncRead + Unpin + Send + 'static,
    with_context: bool,
) -> UdpProxyPackets {
    Box::pin(stream::try_unfold(reader, move |mut reader| async move {
        while let Some(kind) = next_number(&mut reader).await? {
            let len = number(&mut reader).await?;
            if kind != 0 {
                skip(&mut reader, len).await?;
                continue;
            }
            // The Context ID may use a non-minimal varint. Never consume the next capsule.
            let mut body = (&mut reader).take(len);
            if with_context && number(&mut body).await? != 0 {
                let remaining = body.limit();
                skip(&mut body, remaining).await?;
                continue;
            }
            if body.limit() > MAX_PAYLOAD as u64 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "oversized UDP payload",
                ));
            }
            let mut data = vec![0; body.limit() as usize];
            body.read_exact(&mut data).await?;
            return Ok(Some((Bytes::from(data), reader)));
        }
        Ok(None)
    }))
}

struct UdpStream {
    packets: UdpProxyPackets,
    writer: WriteHalf<Box<dyn AsyncStream>>,
    route: Option<Route>,
    with_context: bool,
    pending: Bytes,
    prefer_datagram: bool,
    eof: bool,
    shutdown: bool,
}

impl UdpStream {
    fn new(stream: Box<dyn AsyncStream>, route: Option<Route>, with_context: bool) -> Self {
        let (reader, writer) = tokio::io::split(stream);
        Self {
            packets: capsules(reader, with_context),
            writer,
            route,
            with_context,
            pending: Bytes::new(),
            prefer_datagram: true,
            eof: false,
            shutdown: false,
        }
    }

    fn poll_packet(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<Bytes>> {
        if self.eof {
            return Poll::Ready(Ok(Bytes::new()));
        }
        if self.prefer_datagram
            && let Some(route) = &mut self.route
            && let Poll::Ready(Some(packet)) = route.rx.poll_recv(cx)
        {
            self.prefer_datagram = false;
            return Poll::Ready(Ok(packet));
        }
        match self.packets.as_mut().poll_next(cx) {
            Poll::Ready(Some(packet)) => {
                self.prefer_datagram = true;
                Poll::Ready(packet)
            }
            Poll::Ready(None) => {
                self.eof = true;
                Poll::Ready(Ok(Bytes::new()))
            }
            Poll::Pending => {
                if !self.prefer_datagram
                    && let Some(route) = &mut self.route
                    && let Poll::Ready(Some(packet)) = route.rx.poll_recv(cx)
                {
                    return Poll::Ready(Ok(packet));
                }
                Poll::Pending
            }
        }
    }
}

impl AsyncPing for UdpStream {}
impl AsyncMessageStream for UdpStream {
    fn max_message_size(&self) -> Option<usize> {
        Some(MAX_PAYLOAD)
    }
}

impl AsyncReadMessage for UdpStream {
    fn read_message_eof_on_empty(&self) -> bool {
        self.eof
    }

    fn poll_read_message(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let data = ready!(self.poll_packet(cx))?;
        if data.len() > buf.remaining() {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "UDP receive buffer too small",
            )));
        }
        buf.put_slice(&data);
        Poll::Ready(Ok(()))
    }
}

impl AsyncWriteMessage for UdpStream {
    fn poll_write_message(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<()>> {
        if self.shutdown {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        if buf.len() > MAX_PAYLOAD {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "oversized UDP payload",
            )));
        }
        ready!(self.as_mut().poll_flush_message(cx))?;
        if let Some(route) = &self.route
            && route.try_send(buf)?
        {
            return Poll::Ready(Ok(()));
        }
        self.pending = capsule(buf, self.with_context);
        if let Poll::Ready(result) = self.poll_flush_message(cx) {
            result?;
        }
        Poll::Ready(Ok(()))
    }
}

impl AsyncFlushMessage for UdpStream {
    fn poll_flush_message(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        while !this.pending.is_empty() {
            let sent = ready!(Pin::new(&mut this.writer).poll_write(cx, &this.pending))?;
            if sent == 0 {
                return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
            }
            this.pending.advance(sent);
        }
        Pin::new(&mut this.writer).poll_flush(cx)
    }
}

impl AsyncShutdownMessage for UdpStream {
    fn poll_shutdown_message(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<()>> {
        self.shutdown = true;
        ready!(self.as_mut().poll_flush_message(cx))?;
        Pin::new(&mut self.writer).poll_shutdown(cx)
    }
}
