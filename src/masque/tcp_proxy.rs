//! CONNECT clients and the request/transport layer shared with CONNECT-UDP.

use std::{
    io,
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    task::{Context, Poll, Waker, ready},
};

use bytes::{Buf, Bytes};
use futures::{
    Stream, StreamExt,
    stream::{self, FuturesUnordered},
};
use h3::qpack::{HeaderField, decode_stateless, encode_stateless};
use http::{HeaderName, HeaderValue, Request, StatusCode, Uri};
use quinn::{Connection, RecvStream, SendStream, VarInt};
use quinn_proto::coding::Codec;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, ReadBuf};
use tokio_util::{io::StreamReader, task::AbortOnDropHandle};

use crate::{
    address::NetLocation,
    async_stream::{AsyncPing, AsyncStream},
    http2::stream::H2MultiStream,
    network_tasks,
};

pub(super) type ExtraHeaders = Vec<(HeaderName, HeaderValue)>;

#[derive(Clone)]
pub(super) enum TcpProxyMode {
    ClassicConnect,
    ConnectTcp { uri_template: String },
}

impl TcpProxyMode {
    pub(super) fn connect_tcp(authority: &str) -> Self {
        Self::ConnectTcp {
            uri_template: format!(
                "https://{authority}/.well-known/masque/tcp/{{target_host}}/{{target_port}}/"
            ),
        }
    }

    fn request(&self, target: &NetLocation, headers: &ExtraHeaders) -> io::Result<Request<()>> {
        let extended = match self {
            Self::ClassicConnect => None,
            Self::ConnectTcp { uri_template } => Some(("connect-tcp", uri_template.as_str())),
        };
        request(target, extended, headers)
    }
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

fn input(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}

fn validate(target: &NetLocation) -> io::Result<()> {
    if target.port() == 0 {
        return Err(input("missing CONNECT target port"));
    }
    if let Some(host) = target.address().hostname() {
        let host = host.strip_suffix('.').unwrap_or(host);
        if host.len() > 253
            || host.split('.').any(|label| {
                label.is_empty()
                    || label.len() > 63
                    || label.starts_with('-')
                    || label.ends_with('-')
                    || !label
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'-')
            })
        {
            return Err(input("invalid CONNECT target hostname"));
        }
    }
    Ok(())
}

pub(super) fn validate_template(template: &str) -> io::Result<()> {
    // Exercise the same expansion used by each stream before opening any sockets.
    let target = NetLocation::new(crate::address::Address::UNSPECIFIED, 443);
    let uri = expand(template, &target)?;
    crate::config::client::parse_masque_uri(&uri.to_string())?;
    if template.split('%').skip(1).any(|suffix| {
        !suffix
            .as_bytes()
            .get(..2)
            .is_some_and(|pair| pair.iter().all(u8::is_ascii_hexdigit))
    }) {
        return Err(input("invalid MASQUE URI escape"));
    }
    Ok(())
}

fn expand(template: &str, target: &NetLocation) -> io::Result<Uri> {
    // Target variables belong in the path/query. Keep them out of the proxy authority.
    let (origin, path) = template
        .strip_prefix("https://")
        .and_then(|s| s.split_once('/'))
        .ok_or_else(|| input("expected HTTPS MASQUE URI template"))?;
    if origin.is_empty()
        || origin.contains(['{', '}', '@', '?', '#'])
        || !path.contains("{target_host}")
        || !path.contains("{target_port}")
        || path.contains('#')
    {
        return Err(input("invalid MASQUE URI template"));
    }
    // Valid DNS names and IP literals contain only unreserved characters and IPv6 colons.
    let host = target.address().to_string().replace(':', "%3A");
    let path = path
        .replace("{target_host}", &host)
        .replace("{target_port}", &target.port().to_string());
    if path.contains(['{', '}']) {
        return Err(input("unsupported MASQUE URI variable"));
    }
    format!("https://{origin}/{path}")
        .parse()
        .map_err(|_| input("invalid MASQUE URI"))
}

pub(super) fn request(
    target: &NetLocation,
    extended: Option<(&'static str, &str)>,
    headers: &ExtraHeaders,
) -> io::Result<Request<()>> {
    validate(target)?;
    let mut builder = if let Some((protocol, template)) = extended {
        Request::connect(expand(template, target)?)
            .extension(h2::ext::Protocol::from_static(protocol))
            .header("capsule-protocol", "?1")
    } else {
        Request::connect(target.authority())
    };
    for (name, value) in headers {
        if matches!(
            name.as_str(),
            "host"
                | "connection"
                | "proxy-connection"
                | "upgrade"
                | "keep-alive"
                | "transfer-encoding"
                | "content-length"
                | "capsule-protocol"
        ) {
            return Err(input("invalid CONNECT extra header"));
        }
        builder = builder.header(name, value);
    }
    builder
        .version(http::Version::HTTP_2)
        .body(())
        .map_err(io::Error::other)
}

fn check_status(status: StatusCode) -> io::Result<()> {
    if status.is_success() {
        return Ok(());
    }
    let kind = if status == StatusCode::PROXY_AUTHENTICATION_REQUIRED {
        io::ErrorKind::PermissionDenied
    } else {
        io::ErrorKind::Other
    };
    Err(io::Error::new(
        kind,
        format!("MASQUE CONNECT failed with {status}"),
    ))
}

#[derive(Clone)]
pub(super) struct H2Session(h2::client::SendRequest<Bytes>);

impl H2Session {
    pub(super) async fn new<T>(io: T, extended: bool) -> io::Result<Self>
    where
        T: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let (client, mut connection) = crate::http2::client_builder()
            .enable_push(false)
            .initial_window_size(crate::http2::STREAM_WINDOW)
            .initial_connection_window_size(crate::http2::CONNECTION_WINDOW)
            .handshake(io)
            .await
            .map_err(io::Error::other)?;
        if extended {
            // h2's handshake returns before peer SETTINGS. A PONG comes after them.
            let mut ping = connection.ping_pong().unwrap();
            tokio::select! {
                pong = ping.ping(h2::Ping::opaque()) => { pong.map_err(io::Error::other)?; }
                result = &mut connection => {
                    result.map_err(io::Error::other)?;
                    return Err(io::ErrorKind::UnexpectedEof.into());
                }
            }
            if !client.is_extended_connect_protocol_enabled() {
                return Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    "HTTP/2 peer disabled extended CONNECT",
                ));
            }
        }
        // h2 drives existing streams to completion even after the last client is dropped.
        network_tasks::spawn(connection);
        Ok(Self(client))
    }

    pub(super) fn closed(&self) -> bool {
        matches!(
            self.0
                .clone()
                .poll_ready(&mut Context::from_waker(Waker::noop())),
            Poll::Ready(Err(_))
        )
    }

    pub(super) async fn connect(&self, request: Request<()>) -> io::Result<H2MultiStream> {
        let mut client = self.0.clone().ready().await.map_err(io::Error::other)?;
        let (response, send) = client
            .send_request(request, false)
            .map_err(io::Error::other)?;
        let response = response.await.map_err(io::Error::other)?;
        check_status(response.status())?;
        Ok(H2MultiStream::new(send, response.into_body()))
    }
}

#[derive(Clone)]
pub(super) struct ConnectTcpH2Client {
    session: H2Session,
    mode: TcpProxyMode,
    headers: ExtraHeaders,
}

impl ConnectTcpH2Client {
    pub(super) async fn new<T>(io: T, mode: TcpProxyMode, headers: ExtraHeaders) -> io::Result<Self>
    where
        T: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let session = H2Session::new(io, !matches!(mode, TcpProxyMode::ClassicConnect)).await?;
        Ok(Self::from_session(session, mode, headers))
    }

    pub(super) fn from_session(
        session: H2Session,
        mode: TcpProxyMode,
        headers: ExtraHeaders,
    ) -> Self {
        Self {
            session,
            mode,
            headers,
        }
    }

    pub(super) fn closed(&self) -> bool {
        self.session.closed()
    }

    pub(super) async fn connect_tcp(
        &self,
        target: &NetLocation,
    ) -> io::Result<Box<dyn AsyncStream>> {
        let request = self.mode.request(target, &self.headers)?;
        Ok(Box::new(self.session.connect(request).await?))
    }
}

pub(super) async fn number(reader: &mut (impl AsyncRead + Unpin)) -> io::Result<u64> {
    next_number(reader)
        .await?
        .ok_or_else(|| io::ErrorKind::UnexpectedEof.into())
}

pub(super) async fn next_number(reader: &mut (impl AsyncRead + Unpin)) -> io::Result<Option<u64>> {
    let mut bytes = [0; 8];
    if reader.read(&mut bytes[..1]).await? == 0 {
        return Ok(None);
    }
    let width = 1 << (bytes[0] >> 6);
    reader.read_exact(&mut bytes[1..width]).await?;
    Ok(Some(
        VarInt::decode(&mut &bytes[..width]).unwrap().into_inner(),
    ))
}

pub(super) async fn skip(reader: &mut (impl AsyncRead + Unpin), len: u64) -> io::Result<()> {
    if tokio::io::copy(&mut reader.take(len), &mut tokio::io::sink()).await? != len {
        return Err(io::ErrorKind::UnexpectedEof.into());
    }
    Ok(())
}

async fn block(reader: &mut RecvStream, len: u64) -> io::Result<Vec<u8>> {
    if len > 65536 {
        return Err(invalid("oversized HTTP/3 control or header block"));
    }
    let mut data = vec![0; len as usize];
    AsyncReadExt::read_exact(reader, &mut data).await?;
    Ok(data)
}

fn settings(mut data: &[u8]) -> io::Result<(bool, bool)> {
    let (mut extended, mut datagrams) = (None, None);
    while !data.is_empty() {
        let mut next = || {
            VarInt::decode(&mut data)
                .map(|v| v.into_inner())
                .map_err(|_| invalid("malformed HTTP/3 SETTINGS"))
        };
        let (id, value) = (next()?, next()?);
        let setting = match id {
            8 => &mut extended,
            0x33 => &mut datagrams,
            _ => continue,
        };
        if value > 1 || setting.replace(value == 1).is_some() {
            return Err(invalid("invalid HTTP/3 SETTINGS"));
        }
    }
    Ok((extended.unwrap_or(false), datagrams.unwrap_or(false)))
}

async fn uni_header(mut stream: RecvStream) -> (io::Result<u64>, RecvStream) {
    (number(&mut stream).await, stream)
}

async fn control(
    conn: Connection,
    retired: Arc<AtomicBool>,
    ready: tokio::sync::oneshot::Sender<(bool, bool)>,
) -> io::Result<()> {
    let mut send = conn.open_uni().await?;
    send.write_all(&[0, 4, 4, 8, 1, 0x33, 1]).await?;
    let (tx, rx) = tokio::sync::oneshot::channel::<RecvStream>();
    let mut control_tx = Some(tx);
    let mut qpack = [None, None];
    let mut incoming = FuturesUnordered::new();
    let monitor = async {
        let mut remote = rx
            .await
            .map_err(|_| invalid("missing HTTP/3 control stream"))?;
        if number(&mut remote).await? != 4 {
            return Err(invalid("missing HTTP/3 SETTINGS"));
        }
        let len = number(&mut remote).await?;
        let _ = ready.send(settings(&block(&mut remote, len).await?)?);
        loop {
            let kind = number(&mut remote).await?;
            let len = number(&mut remote).await?;
            match kind {
                7 => retired.store(true, Ordering::Release),
                4 => return Err(invalid("duplicate HTTP/3 SETTINGS")),
                _ => (),
            }
            skip(&mut remote, len).await?;
        }
    };
    tokio::pin!(monitor);
    loop {
        tokio::select! {
            result = &mut monitor => return result,
            stream = conn.accept_uni() => {
                incoming.push(uni_header(stream?));
            }
            Some((kind, stream)) = incoming.next(), if !incoming.is_empty() => match kind? {
                0 => {
                    let tx = control_tx.take().ok_or_else(|| invalid("duplicate HTTP/3 control stream"))?;
                    let _ = tx.send(stream);
                }
                id @ (2 | 3) => qpack[(id-2) as usize] = Some(stream),
                _ => (),
            }
        }
    }
}

pub(super) struct H3Session {
    pub(super) conn: Connection,
    pub(super) datagrams: bool,
    retired: Arc<AtomicBool>,
    driver: AbortOnDropHandle<()>,
}

impl H3Session {
    pub(super) async fn new(conn: Connection, extended: bool) -> io::Result<Arc<Self>> {
        let retired = Arc::new(AtomicBool::new(false));
        let (tx, rx) = tokio::sync::oneshot::channel();
        let task = control(conn.clone(), retired.clone(), tx);
        let driver = AbortOnDropHandle::new(network_tasks::spawn(async move {
            let _ = task.await;
        }));
        let (enabled, datagrams) = rx
            .await
            .map_err(|_| invalid("HTTP/3 SETTINGS handshake failed"))?;
        if extended && !enabled {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "HTTP/3 peer disabled extended CONNECT",
            ));
        }
        Ok(Arc::new(Self {
            conn,
            datagrams,
            retired,
            driver,
        }))
    }

    pub(super) fn closed(&self) -> bool {
        self.conn.close_reason().is_some()
            || self.retired.load(Ordering::Acquire)
            || self.driver.is_finished()
    }

    pub(super) async fn connect<T>(
        self: &Arc<Self>,
        request: Request<()>,
        register: impl FnOnce(u64) -> T,
    ) -> io::Result<(Box<dyn AsyncStream>, T)> {
        if self.closed() {
            return Err(io::ErrorKind::NotConnected.into());
        }
        let headers = encode_request(request)?;
        let (mut send, mut recv) = self.conn.open_bi().await?;
        if self.closed() {
            return Err(io::ErrorKind::NotConnected.into());
        }
        // Register before sending HEADERS so a fast peer cannot race the first datagram.
        let route = register(send.id().index());
        send.write_all(&headers).await?;
        response(&mut recv).await?;
        let stream = H3Stream {
            _session: self.clone(),
            send,
            recv: data_reader(recv),
            pending: Bytes::new(),
            shutdown: false,
        };
        Ok((Box::new(stream), route))
    }
}

fn encode_request(request: Request<()>) -> io::Result<Bytes> {
    let uri = request.uri();
    let mut fields = vec![
        HeaderField::new(":method", "CONNECT"),
        HeaderField::new(":authority", uri.authority().unwrap().as_str()),
    ];
    if let Some(protocol) = request.extensions().get::<h2::ext::Protocol>() {
        fields.extend([
            HeaderField::new(":protocol", protocol.as_str()),
            HeaderField::new(":scheme", "https"),
            HeaderField::new(":path", uri.path_and_query().unwrap().as_str()),
        ]);
    }
    fields.extend(
        request
            .headers()
            .iter()
            .map(|(n, v)| HeaderField::new(n.as_str(), v.as_bytes())),
    );
    let mut block = Vec::new();
    encode_stateless(&mut block, &fields).map_err(|_| invalid("CONNECT QPACK encoding failed"))?;
    Ok(frame(1, &block))
}

async fn response(recv: &mut RecvStream) -> io::Result<()> {
    loop {
        let kind = number(recv).await?;
        let len = number(recv).await?;
        match kind {
            0 => return Err(invalid("HTTP/3 DATA before CONNECT response")),
            1 => {
                let data = block(recv, len).await?;
                let headers = decode_stateless(&mut data.as_slice(), 65536)
                    .map_err(|_| invalid("invalid CONNECT response headers"))?;
                let status = headers
                    .fields
                    .iter()
                    .find(|field| field.name.as_ref() == b":status")
                    .and_then(|field| StatusCode::from_bytes(&field.value).ok())
                    .ok_or_else(|| invalid("missing CONNECT status"))?;
                if !status.is_informational() {
                    return check_status(status);
                }
            }
            _ => skip(recv, len).await?,
        }
    }
}

pub(super) fn frame(kind: u8, payload: &[u8]) -> Bytes {
    let mut data = Vec::with_capacity(payload.len() + 5);
    data.push(kind);
    VarInt::from_u32(payload.len() as u32).encode(&mut data);
    data.extend_from_slice(payload);
    data.into()
}

type Reader = StreamReader<Pin<Box<dyn Stream<Item = io::Result<Bytes>> + Send + Sync>>, Bytes>;

fn data_reader(recv: RecvStream) -> Reader {
    let chunks = stream::try_unfold((recv, 0u64), |(mut recv, mut remaining)| async move {
        while remaining == 0 {
            let Some(kind) = next_number(&mut recv).await? else {
                return Ok(None);
            };
            let len = number(&mut recv).await?;
            if kind == 0 {
                remaining = len;
            } else {
                skip(&mut recv, len).await?;
            }
        }
        let chunk = recv
            .read_chunk(remaining.min(16384) as usize, true)
            .await?
            .ok_or(io::ErrorKind::UnexpectedEof)?;
        remaining -= chunk.bytes.len() as u64;
        Ok(Some((chunk.bytes, (recv, remaining))))
    });
    StreamReader::new(Box::pin(chunks))
}

struct H3Stream {
    _session: Arc<H3Session>,
    send: SendStream,
    recv: Reader,
    pending: Bytes,
    shutdown: bool,
}

impl AsyncPing for H3Stream {}
impl AsyncStream for H3Stream {}

impl AsyncRead for H3Stream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.recv).poll_read(cx, buf)
    }
}

impl AsyncWrite for H3Stream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.shutdown {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        ready!(self.as_mut().poll_flush(cx))?;
        let len = buf.len().min(16384);
        self.pending = frame(0, &buf[..len]);
        if let Poll::Ready(result) = self.poll_flush(cx) {
            result?;
        }
        Poll::Ready(Ok(len))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        while !this.pending.is_empty() {
            let sent = ready!(Pin::new(&mut this.send).poll_write(cx, &this.pending))?;
            this.pending.advance(sent);
        }
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(self.as_mut().poll_flush(cx))?;
        if !self.shutdown {
            self.send.finish().map_err(io::Error::other)?;
            self.shutdown = true;
        }
        Poll::Ready(Ok(()))
    }
}

#[derive(Clone)]
pub(super) struct ConnectTcpH3Client {
    session: Arc<H3Session>,
    mode: TcpProxyMode,
    headers: ExtraHeaders,
}

impl ConnectTcpH3Client {
    pub(super) async fn new(
        conn: Connection,
        mode: TcpProxyMode,
        headers: ExtraHeaders,
    ) -> io::Result<Self> {
        let session = H3Session::new(conn, !matches!(mode, TcpProxyMode::ClassicConnect)).await?;
        Ok(Self::from_session(session, mode, headers))
    }

    pub(super) fn from_session(
        session: Arc<H3Session>,
        mode: TcpProxyMode,
        headers: ExtraHeaders,
    ) -> Self {
        Self {
            session,
            mode,
            headers,
        }
    }

    pub(super) fn closed(&self) -> bool {
        self.session.closed()
    }

    pub(super) async fn connect_tcp(
        &self,
        target: &NetLocation,
    ) -> io::Result<Box<dyn AsyncStream>> {
        let request = self.mode.request(target, &self.headers)?;
        Ok(self.session.connect(request, |_| ()).await?.0)
    }
}
