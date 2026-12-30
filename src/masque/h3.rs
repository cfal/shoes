// WARP uses a custom extended CONNECT protocol that h3's Protocol enum cannot express.
// Use one request on stream zero, with the QPACK dynamic table disabled.
use super::{
    ResolvedMasqueConfig,
    stack::{Channel, Tunnel, Writer},
    transport,
};
use bytes::{Buf, Bytes};
use futures::{StreamExt, stream::FuturesUnordered};
use h3::{
    error::Code,
    qpack::{HeaderField, decode_stateless, encode_stateless},
};
use quinn::{Connection, RecvStream, SendStream, VarInt};
use quinn_proto::coding::Codec;
use std::{
    collections::HashSet,
    io,
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    task::{Context, Poll, ready},
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite},
    sync::oneshot,
};
use tokio_util::task::AbortOnDropHandle;

pub(super) fn encode(packet: &[u8]) -> Bytes {
    let mut frame = Vec::with_capacity(packet.len() + 2);
    frame.extend_from_slice(&[0, 0]);
    frame.extend_from_slice(packet);
    frame.into()
}

pub(super) fn decode(mut frame: &[u8]) -> Option<&[u8]> {
    for _ in 0..2 {
        if VarInt::decode(&mut frame).ok()?.into_inner() != 0 {
            return None;
        }
    }
    (!frame.is_empty()).then_some(frame)
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

async fn number(stream: &mut RecvStream) -> io::Result<u64> {
    let mut bytes = [0; 8];
    stream
        .read_exact(&mut bytes[..1])
        .await
        .map_err(io::Error::other)?;
    let width = 1 << (bytes[0] >> 6);
    stream
        .read_exact(&mut bytes[1..width])
        .await
        .map_err(io::Error::other)?;
    Ok(VarInt::decode(&mut &bytes[..width])
        .map_err(|_| invalid("bad HTTP/3 integer"))?
        .into_inner())
}

pub(super) async fn frame(stream: &mut RecvStream) -> io::Result<(u64, Vec<u8>)> {
    let kind = number(stream).await?;
    let size = number(stream).await?;
    if size > 65536 {
        return Err(invalid("oversized MASQUE handshake frame"));
    }
    let mut data = vec![0; size as usize];
    stream
        .read_exact(&mut data)
        .await
        .map_err(io::Error::other)?;
    Ok((kind, data))
}

fn settings(mut data: &[u8]) -> Result<(bool, bool), Code> {
    let mut seen = HashSet::new();
    let (mut extended, mut datagrams) = (false, false);
    while !data.is_empty() {
        let mut next = || {
            VarInt::decode(&mut data)
                .map(|v| v.into_inner())
                .map_err(|_| Code::H3_SETTINGS_ERROR)
        };
        let (id, value) = (next()?, next()?);
        if !seen.insert(id) {
            return Err(Code::H3_SETTINGS_ERROR);
        }
        match id {
            8 if value <= 1 => extended = value == 1,
            0x33 if value <= 1 => datagrams = value == 1,
            2..=5 | 8 | 0x33 => return Err(Code::H3_SETTINGS_ERROR),
            _ => (),
        }
    }
    Ok((extended, datagrams))
}

pub(crate) struct Control {
    pub(super) extended: bool,
    pub(crate) datagrams: bool,
    retired: Arc<AtomicBool>,
    driver: AbortOnDropHandle<()>,
}

impl Control {
    pub(crate) async fn open(conn: &Connection, warp: bool) -> io::Result<Self> {
        let mut send = conn.open_uni().await?;
        // Control stream, SETTINGS, extended CONNECT, H3_DATAGRAM and WARP's draft 0x276.
        if warp {
            send.write_all(&[0, 4, 7, 8, 1, 0x33, 1, 0x42, 0x76, 1])
                .await?;
        } else {
            send.write_all(&[0, 4, 4, 8, 1, 0x33, 1]).await?;
        }
        let (tx, rx) = oneshot::channel();
        let retired = Arc::new(AtomicBool::new(false));
        let retiring = retired.clone();
        let conn = conn.clone();
        let driver = AbortOnDropHandle::new(crate::network_tasks::spawn(async move {
            let code = tokio::select! {
                _ = send.stopped() => Code::H3_CLOSED_CRITICAL_STREAM,
                code = receive_uni(&conn, tx, &retiring) => code,
            };
            conn.close(
                VarInt::from_u64(code.value()).unwrap(),
                b"HTTP/3 stream error",
            );
        }));
        let (extended, datagrams) = rx
            .await
            .map_err(|_| invalid("HTTP/3 SETTINGS handshake failed"))?;
        Ok(Self {
            extended,
            datagrams,
            retired,
            driver,
        })
    }

    pub(super) fn closed(&self) -> bool {
        self.retired.load(Ordering::Acquire) || self.driver.is_finished()
    }
}

type SettingsSender = oneshot::Sender<(bool, bool)>;

async fn receive_uni(conn: &Connection, ready: SettingsSender, retired: &AtomicBool) -> Code {
    let mut ready = Some(ready);
    let mut seen = HashSet::new();
    let mut headers = FuturesUnordered::new();
    let mut critical = FuturesUnordered::new();
    loop {
        tokio::select! {
            stream = conn.accept_uni() => {
                let Ok(mut stream) = stream else { return Code::H3_NO_ERROR };
                // An incomplete type prefix must not stall SETTINGS on a later stream.
                headers.push(async move { (number(&mut stream).await, stream) });
            }
            Some((kind, mut stream)) = headers.next(), if !headers.is_empty() => {
                // RFC 9114 §6.2 permits FIN or RESET before the type is known.
                let Ok(kind) = kind else { continue };
                if kind > 3 {
                    let _ = stream.stop(VarInt::from_u64(Code::H3_STREAM_CREATION_ERROR.value()).unwrap());
                    continue;
                }
                if kind == 1 || !seen.insert(kind) {
                    return Code::H3_STREAM_CREATION_ERROR;
                }
                let settings = if kind == 0 { ready.take() } else { None };
                critical.push(watch_critical(stream, settings, retired, conn.side()));
            }
            Some(Err(code)) = critical.next(), if !critical.is_empty() => return code,
        }
    }
}

async fn watch_critical(
    mut stream: RecvStream,
    ready: Option<SettingsSender>,
    retired: &AtomicBool,
    side: quinn::Side,
) -> Result<(), Code> {
    let Some(ready) = ready else {
        // Static QPACK needs no instructions, but both QPACK streams are critical.
        while let Ok(Some(_)) = stream.read_chunk(8192, true).await {}
        return Err(Code::H3_CLOSED_CRITICAL_STREAM);
    };
    let closed = |_| Code::H3_CLOSED_CRITICAL_STREAM;
    if number(&mut stream).await.map_err(closed)? != 4 {
        return Err(Code::H3_MISSING_SETTINGS);
    }
    let size = number(&mut stream).await.map_err(closed)?;
    if size > 65536 {
        return Err(Code::H3_EXCESSIVE_LOAD);
    }
    let mut data = vec![0; size as usize];
    stream
        .read_exact(&mut data)
        .await
        .map_err(|_| Code::H3_CLOSED_CRITICAL_STREAM)?;
    let _ = ready.send(settings(&data)?);
    let mut last_id = u64::MAX;
    loop {
        let kind = number(&mut stream).await.map_err(closed)?;
        let len = number(&mut stream).await.map_err(closed)?;
        match kind {
            0 | 1 | 4 | 5 => return Err(Code::H3_FRAME_UNEXPECTED),
            7 => {
                let mut buf = [0; 8];
                if !matches!(len, 1 | 2 | 4 | 8) {
                    return Err(Code::H3_FRAME_ERROR);
                }
                stream
                    .read_exact(&mut buf[..len as usize])
                    .await
                    .map_err(|_| Code::H3_CLOSED_CRITICAL_STREAM)?;
                let mut data = &buf[..len as usize];
                let id = VarInt::decode(&mut data)
                    .map_err(|_| Code::H3_FRAME_ERROR)?
                    .into_inner();
                if !data.is_empty() {
                    return Err(Code::H3_FRAME_ERROR);
                }
                if id > last_id || (side.is_client() && id % 4 != 0) {
                    return Err(Code::H3_ID_ERROR);
                }
                last_id = id;
                // A client's GOAWAY limits pushes only. Keep reading both control streams.
                if side.is_client() {
                    retired.store(true, Ordering::Release);
                }
            }
            _ => skip(&mut stream, len).await.map_err(closed)?,
        }
    }
}

pub(super) async fn skip(reader: &mut (impl AsyncRead + Unpin), len: u64) -> io::Result<()> {
    if tokio::io::copy(&mut reader.take(len), &mut tokio::io::sink()).await? != len {
        return Err(io::ErrorKind::UnexpectedEof.into());
    }
    Ok(())
}

pub(super) fn encode_frame(kind: u8, payload: &[u8]) -> Bytes {
    let mut data = Vec::with_capacity(payload.len() + 5);
    data.push(kind);
    VarInt::from_u32(payload.len() as u32).encode(&mut data);
    data.extend_from_slice(payload);
    data.into()
}

pub(super) async fn write_data(send: &mut SendStream, data: &[u8]) -> io::Result<()> {
    send.write_all(&encode_frame(0, data)).await?;
    Ok(())
}

pub(super) async fn handshake(
    conn: &Connection,
    config: &ResolvedMasqueConfig,
) -> io::Result<(Tunnel, Vec<std::net::IpAddr>)> {
    let uri = config.connect_uri()?;
    let warp = config.is_warp();
    let control = Control::open(conn, warp).await?;
    let datagrams = control.datagrams;
    if !control.extended {
        return Err(invalid("MASQUE requires extended CONNECT"));
    }
    if warp && !datagrams {
        return Err(invalid("WARP requires HTTP/3 datagrams"));
    }
    let (mut send, mut recv) = conn.open_bi().await?;
    if control.closed() {
        return Err(io::ErrorKind::NotConnected.into());
    }
    if send.id().index() != 0 {
        return Err(invalid("MASQUE requires a fresh QUIC connection"));
    }
    let mut headers = [
        (":method", "CONNECT"),
        (":scheme", "https"),
        (
            ":authority",
            uri.authority()
                .ok_or_else(|| invalid("missing CONNECT authority"))?
                .as_str(),
        ),
        (
            ":path",
            uri.path_and_query().map_or("/", |path| path.as_str()),
        ),
        (
            ":protocol",
            if warp { "cf-connect-ip" } else { "connect-ip" },
        ),
        ("capsule-protocol", "?1"),
    ]
    .into_iter()
    .map(|(name, value)| HeaderField::new(name, value))
    .collect::<Vec<_>>();
    let extra = transport::headers(config)?;
    headers.extend(
        extra
            .iter()
            .map(|(name, value)| HeaderField::new(name.as_str(), value.as_bytes())),
    );
    let mut block = Vec::new();
    encode_stateless(&mut block, &headers)
        .map_err(|_| invalid("MASQUE request encoding failed"))?;
    let mut request = vec![1u8];
    VarInt::from_u32(block.len() as u32).encode(&mut request);
    request.extend(block);
    send.write_all(&request).await?;
    loop {
        let (kind, data) = frame(&mut recv).await?;
        if kind == 0 {
            return Err(invalid("MASQUE DATA before response headers"));
        }
        if kind != 1 {
            continue;
        }
        let headers = decode_stateless(&mut data.as_slice(), 65536)
            .map_err(|_| invalid("invalid MASQUE response headers"))?;
        let status = headers
            .fields
            .iter()
            .find(|h| h.name.as_ref() == b":status")
            .and_then(|h| http::StatusCode::from_bytes(&h.value).ok())
            .ok_or_else(|| invalid("missing MASQUE status"))?;
        if status.is_informational() {
            continue;
        }
        if !status.is_success() {
            return Err(io::Error::other(format!(
                "MASQUE CONNECT failed with {status}"
            )));
        }
        break;
    }
    let driver = Box::pin(async move {
        let _ = control.driver.await;
    });
    // Capsules can span DATA frames and a single frame can contain multiple
    // capsules. StreamReader retains any bytes following ADDRESS_ASSIGN.
    let data = futures::stream::try_unfold((recv, 0u64), |(mut recv, mut remaining)| async move {
        loop {
            if remaining == 0 {
                let kind = number(&mut recv).await?;
                let len = number(&mut recv).await?;
                if kind != 0 {
                    if matches!(kind, 1 | 4 | 7 | 13) {
                        return Err(invalid("unexpected frame on CONNECT stream"));
                    }
                    let skipped = tokio::io::copy(
                        &mut tokio::io::AsyncReadExt::take(&mut recv, len),
                        &mut tokio::io::sink(),
                    )
                    .await?;
                    if skipped != len {
                        return Err(invalid("truncated HTTP/3 frame"));
                    }
                    continue;
                }
                remaining = len;
                if remaining == 0 {
                    continue;
                }
            }
            let chunk = recv
                .read_chunk(remaining.min(16384) as usize, true)
                .await
                .map_err(io::Error::other)?
                .ok_or_else(|| invalid("truncated HTTP/3 DATA"))?;
            remaining -= chunk.bytes.len() as u64;
            return Ok(Some((chunk.bytes, (recv, remaining))));
        }
    });
    Channel {
        conn: Some(conn.clone()),
        datagrams,
        reader: Box::pin(tokio_util::io::StreamReader::new(Box::pin(data))),
        writer: Writer::H3(send),
        driver,
        context: config.include_context_id(),
        idle: None,
    }
    .negotiate(config)
    .await
}

// Own each accepted payload until its entire frame has reached QUIC. A cancelled
// write may be followed by shutdown or a write with a completely different buffer.
pub(crate) struct DataWriter {
    send: SendStream,
    pending: Bytes,
    shutdown: bool,
}

impl DataWriter {
    pub(crate) fn new(send: SendStream) -> Self {
        Self {
            send,
            pending: Bytes::new(),
            shutdown: false,
        }
    }
}

impl AsyncWrite for DataWriter {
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
        self.pending = encode_frame(0, &buf[..len]);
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

#[cfg(test)]
#[path = "h3_tests.rs"]
pub(crate) mod tests;
