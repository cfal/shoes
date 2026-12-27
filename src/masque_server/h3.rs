//! Static QPACK lets us accept CONNECT protocols outside h3's closed Protocol enum.
use ::h3::qpack::{HeaderField, decode_stateless, encode_stateless};
use bytes::{Buf, Bytes};
use http::StatusCode;
use parking_lot::Mutex;
use quinn::{Connection, RecvStream, SendStream};
use std::{
    collections::HashMap,
    io,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, ReadBuf},
    sync::mpsc,
    task::JoinSet,
};

use super::{
    Datagrams, Request, Response, Service,
    capsules::{self, invalid, number, put, take},
};
use crate::{
    client_proxy_selector::ClientProxySelector,
    config::MasqueServerConfig,
    masque::h3::{Control, DataWriter},
    quic_endpoint::Incoming,
    quic_server::QuicConnectionHandler,
    resolver::Resolver,
    util::timeout_stream_setup,
};

pub(crate) struct MasqueH3Server(Arc<Service>);

impl MasqueH3Server {
    pub(crate) fn new(
        config: MasqueServerConfig,
        selector: Arc<ClientProxySelector>,
        resolver: Arc<dyn Resolver>,
    ) -> io::Result<Self> {
        Service::new(config, selector, resolver).map(Self)
    }
}

impl QuicConnectionHandler for MasqueH3Server {
    fn prepare(&self, incoming: Incoming) -> Option<impl Future<Output = ()> + Send + 'static> {
        let connecting = incoming.accept().ok()?;
        let service = self.0.clone();
        Some(async move {
            if let Ok(conn) = connecting.await
                && let Err(error) = serve(service, conn).await
            {
                log::debug!("MASQUE H3 connection ended: {error}");
            }
        })
    }
}

type Sessions = Arc<Mutex<HashMap<u64, mpsc::Sender<Bytes>>>>;

struct H3Datagrams {
    conn: Connection,
    id: u64,
    enabled: bool,
    sessions: Sessions,
    receiver: mpsc::Receiver<Bytes>,
}

impl Drop for H3Datagrams {
    fn drop(&mut self) {
        self.sessions.lock().remove(&self.id);
    }
}

impl Datagrams for H3Datagrams {
    async fn receive(&mut self) -> Bytes {
        self.receiver
            .recv()
            .await
            .expect("registered for the stream lifetime")
    }
    fn send(&self, packet: &[u8]) -> io::Result<bool> {
        if !self.enabled {
            return Ok(false);
        }
        let mut frame = Vec::with_capacity(packet.len() + 9);
        put(&mut frame, self.id);
        frame.push(0);
        if self
            .conn
            .max_datagram_size()
            .is_none_or(|max| packet.len() + frame.len() > max)
        {
            return Ok(false);
        }
        frame.extend_from_slice(packet);
        match self.conn.send_datagram(frame.into()) {
            Ok(()) => Ok(true),
            // Path MTU can change between checking capacity and sending.
            Err(
                quinn::SendDatagramError::TooLarge | quinn::SendDatagramError::UnsupportedByPeer,
            ) => Ok(false),
            Err(error) => Err(io::Error::other(error)),
        }
    }
}

fn dispatch(sessions: &Sessions, mut frame: Bytes) {
    let mut data = &frame[..];
    let Ok(id) = take(&mut data) else { return };
    frame.advance(frame.len() - data.len());
    // Malformed unreliable packets must never reach the strict capsule parser.
    // A complete context ID alone is a valid empty UDP payload.
    if take(&mut &frame[..]).is_ok()
        && let Some(session) = sessions.lock().get(&id)
    {
        // A slow association cannot stall delivery for unrelated streams.
        let _ = session.try_send(frame);
    }
}

async fn serve(service: Arc<Service>, conn: Connection) -> io::Result<()> {
    let control = timeout_stream_setup(Control::open(&conn, false)).await?;
    let enabled = control.datagrams;
    let mut tasks = JoinSet::new();
    let sessions = Sessions::default();
    loop {
        tokio::select! {
            frame = conn.read_datagram() => dispatch(&sessions, frame?),
            completed = tasks.join_next(), if !tasks.is_empty() => {
                completed.unwrap().map_err(io::Error::other)?;
            }
            next = conn.accept_bi() => {
                let (send,recv) = next?;
                let Some(permit) = crate::resources::try_stream() else { continue; };
                let sessions = sessions.clone();
                let conn = conn.clone();
                let service = service.clone();
                crate::network_tasks::spawn_in(&mut tasks,async move {
                    let _permit = permit;
                    if let Err(error) = request(service,send,recv,conn,enabled,sessions).await {
                        log::debug!("MASQUE H3 stream ended: {error}");
                    }
                });
            }
        }
    }
}

async fn skip_extension(
    recv: &mut (impl AsyncRead + Unpin),
    kind: u64,
    length: u64,
) -> io::Result<()> {
    // RFC 9114 forbids control, push and reserved HTTP/2 frame types on requests.
    // Other unknown frames, including GREASE, may be larger than the HEADERS limit.
    if matches!(kind, 0..=9 | 13) {
        return Err(invalid());
    }
    if tokio::io::copy(&mut recv.take(length), &mut tokio::io::sink()).await? != length {
        return Err(invalid());
    }
    Ok(())
}

async fn read_headers(recv: &mut (impl AsyncRead + Unpin)) -> io::Result<Vec<u8>> {
    loop {
        let kind = number(recv).await?.ok_or_else(invalid)?;
        let length = number(recv).await?.ok_or_else(invalid)?;
        if kind == 1 {
            if length > capsules::MAX_CAPSULE as u64 {
                return Err(invalid());
            }
            let mut block = vec![0; length as usize];
            recv.read_exact(&mut block).await?;
            return Ok(block);
        }
        skip_extension(recv, kind, length).await?;
    }
}

async fn request(
    service: Arc<Service>,
    send: SendStream,
    mut recv: RecvStream,
    conn: Connection,
    enabled: bool,
    sessions: Sessions,
) -> io::Result<()> {
    let block = timeout_stream_setup(read_headers(&mut recv)).await?;
    let headers = decode_stateless(&mut &block[..], 16384).map_err(|_| invalid())?;
    let field = |name: &[u8]| -> io::Result<Option<&str>> {
        let mut values = headers.fields.iter().filter(|h| h.name.as_ref() == name);
        let value = values
            .next()
            .map(|h| std::str::from_utf8(&h.value))
            .transpose()
            .map_err(|_| invalid())?;
        if values.next().is_some() {
            return Err(invalid());
        }
        Ok(value)
    };
    let request = Request {
        method: field(b":method")?.unwrap_or(""),
        authority: field(b":authority")?.unwrap_or(""),
        path: field(b":path")?.unwrap_or(""),
        protocol: field(b":protocol")?,
        authorization: field(b"proxy-authorization").unwrap_or(None),
        peer: Some(conn.remote_address()),
    };
    // Quinn's stream index is the Quarter Stream ID. Only packet tunnels need a queue.
    let id = send.id().index();
    let (sender, receiver) = mpsc::channel(64);
    if matches!(
        request.protocol,
        Some("connect-udp" | "connect-ip" | "cf-connect-ip")
    ) {
        sessions.lock().insert(id, sender);
    }
    let datagrams = H3Datagrams {
        conn,
        id,
        enabled,
        sessions,
        receiver,
    };
    let stopped = send.stopped();
    tokio::select! {
        result = service.serve(request,H3Response(send,recv,service.challenges),datagrams) => result,
        // Acknowledging our FIN still leaves the upload half open.
        Ok(Some(_)) = stopped => Ok(()),
    }
}

struct H3Response(SendStream, RecvStream, &'static [&'static str]);

impl Response for H3Response {
    type Stream = DataStream;
    async fn respond(
        mut self,
        status: StatusCode,
        extended: bool,
    ) -> io::Result<Option<DataStream>> {
        let mut headers = vec![HeaderField::new(":status", status.as_str())];
        if status == StatusCode::PROXY_AUTHENTICATION_REQUIRED {
            for &challenge in self.2 {
                headers.push(HeaderField::new("proxy-authenticate", challenge));
            }
        }
        if extended {
            headers.push(HeaderField::new("capsule-protocol", "?1"));
        }
        let mut block = Vec::new();
        encode_stateless(&mut block, &headers).map_err(|_| invalid())?;
        let mut frame = vec![1];
        put(&mut frame, block.len() as u64);
        frame.extend(block);
        self.0.write_all(&frame).await?;
        if !status.is_success() {
            self.0.finish().map_err(io::Error::other)?;
            return Ok(None);
        }
        Ok(Some(DataStream::new(self.0, self.1)))
    }
}

pub(super) struct DataStream {
    reader: Pin<Box<dyn AsyncRead + Send>>,
    send: DataWriter,
}

impl DataStream {
    pub(super) fn new(send: SendStream, recv: RecvStream) -> Self {
        // DATA frames can be arbitrarily large. Never allocate the declared length.
        let chunks =
            futures::stream::try_unfold((recv, 0u64), |(mut recv, mut remaining)| async move {
                while remaining == 0 {
                    let Some(kind) = number(&mut recv).await? else {
                        return Ok::<_, io::Error>(None);
                    };
                    let length = number(&mut recv).await?.ok_or_else(invalid)?;
                    if kind == 0 {
                        remaining = length;
                    } else {
                        skip_extension(&mut recv, kind, length).await?;
                    }
                }
                let chunk = recv
                    .read_chunk(remaining.min(16384) as usize, true)
                    .await
                    .map_err(io::Error::other)?
                    .ok_or_else(invalid)?;
                remaining -= chunk.bytes.len() as u64;
                Ok(Some((chunk.bytes, (recv, remaining))))
            });
        Self {
            reader: Box::pin(tokio_util::io::StreamReader::new(chunks)),
            send: DataWriter::new(send),
        }
    }
}

impl AsyncRead for DataStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        self.reader.as_mut().poll_read(cx, buf)
    }
}

impl AsyncWrite for DataStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.send).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.send).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.send).poll_shutdown(cx)
    }
}

#[cfg(test)]
#[path = "h3_tests.rs"]
mod tests;
