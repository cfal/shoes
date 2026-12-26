//! Static QPACK lets us accept CONNECT protocols outside h3's closed Protocol enum.
use ::h3::qpack::{HeaderField, decode_stateless, encode_stateless};
use bytes::{Buf, Bytes};
use http::StatusCode;
use parking_lot::Mutex;
use quinn::{Connection, RecvStream, SendStream};
use std::{
    collections::{HashMap, HashSet},
    io,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll, ready},
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, ReadBuf},
    sync::mpsc,
    task::JoinSet,
};

use super::{
    CHALLENGE, Datagrams, Request, Response, Service,
    capsules::{self, invalid, number, put, take},
};
use crate::{
    client_proxy_selector::ClientProxySelector, config::MasqueServerConfig,
    quic_endpoint::Incoming, quic_server::QuicConnectionHandler, resolver::Resolver,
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

async fn peer_settings(
    conn: &Connection,
    streams: &mut JoinSet<io::Result<()>>,
) -> io::Result<bool> {
    let mut qpack = HashSet::new();
    let mut control = loop {
        let mut stream = conn.accept_uni().await?;
        match number(&mut stream).await? {
            Some(0) => break stream,
            Some(kind @ (2 | 3)) if qpack.insert(kind) => drain(streams, stream),
            Some(1..=3) => return Err(invalid()),
            _ => continue,
        }
    };
    let Some((4, settings)) = capsules::read(&mut control).await? else {
        return Err(invalid());
    };
    let mut data = &settings[..];
    let mut seen = HashSet::new();
    let mut enabled = false;
    while !data.is_empty() {
        let id = take(&mut data)?;
        let value = take(&mut data)?;
        if !seen.insert(id) {
            return Err(invalid());
        }
        match id {
            0x33 if value <= 1 => enabled = value == 1,
            0x33 | 2..=5 => return Err(invalid()),
            _ => (),
        }
    }
    crate::network_tasks::spawn_in(streams, async move {
        while let Some((kind, _)) = capsules::read(&mut control).await? {
            match kind {
                7 => return Ok(()), // GOAWAY
                0 | 1 | 4 => return Err(invalid()),
                _ => (),
            }
        }
        Err(invalid())
    });
    Ok(enabled)
}

fn drain(tasks: &mut JoinSet<io::Result<()>>, mut stream: RecvStream) {
    crate::network_tasks::spawn_in(tasks, async move {
        tokio::io::copy(&mut stream, &mut tokio::io::sink()).await?;
        Ok(())
    });
}

async fn serve(service: Arc<Service>, conn: Connection) -> io::Result<()> {
    let mut control = conn.open_uni().await?;
    // Control stream, SETTINGS, ENABLE_CONNECT_PROTOCOL=1 and H3_DATAGRAM=1.
    control.write_all(&[0, 4, 4, 8, 1, 0x33, 1]).await?;
    let mut tasks = JoinSet::new();
    let enabled = timeout_stream_setup(peer_settings(&conn, &mut tasks)).await?;
    let sessions = Sessions::default();
    loop {
        tokio::select! {
            next = conn.accept_uni() => drain(&mut tasks,next?),
            frame = conn.read_datagram() => {
                let mut frame = frame?;
                let mut data = &frame[..];
                if let Ok(id) = take(&mut data) && let Some(session) = sessions.lock().get(&id) {
                    frame.advance(frame.len()-data.len());
                    // A slow association cannot stall delivery for unrelated streams.
                    let _ = session.try_send(frame);
                }
            }
            completed = tasks.join_next(), if !tasks.is_empty() => {
                completed.unwrap().map_err(io::Error::other)??;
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
                    Ok(())
                });
            }
        }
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
    let Some((1, block)) = timeout_stream_setup(capsules::read(&mut recv)).await? else {
        return Err(invalid());
    };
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
        result = service.serve(request,H3Response(send,recv),datagrams) => result,
        // Acknowledging our FIN still leaves the upload half open.
        Ok(Some(_)) = stopped => Ok(()),
    }
}

struct H3Response(SendStream, RecvStream);

impl Response for H3Response {
    type Stream = DataStream;
    async fn respond(
        mut self,
        status: StatusCode,
        extended: bool,
    ) -> io::Result<Option<DataStream>> {
        let mut headers = vec![HeaderField::new(":status", status.as_str())];
        if status == StatusCode::PROXY_AUTHENTICATION_REQUIRED {
            headers.push(HeaderField::new("proxy-authenticate", CHALLENGE));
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
    send: SendStream,
    header: Bytes,
    remaining: usize,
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
                    } else if matches!(kind, 1 | 3..=5 | 7 | 13) {
                        return Err(invalid());
                    } else if tokio::io::copy(&mut (&mut recv).take(length), &mut tokio::io::sink())
                        .await?
                        != length
                    {
                        return Err(invalid());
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
            send,
            header: Bytes::new(),
            remaining: 0,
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
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if this.remaining == 0 {
            this.remaining = buf.len();
            let mut header = vec![0];
            put(&mut header, buf.len() as u64);
            this.header = header.into();
        }
        while !this.header.is_empty() {
            let n = ready!(AsyncWrite::poll_write(
                Pin::new(&mut this.send),
                cx,
                &this.header
            ))?;
            this.header.advance(n);
        }
        let n = ready!(AsyncWrite::poll_write(
            Pin::new(&mut this.send),
            cx,
            &buf[..buf.len().min(this.remaining)]
        ))?;
        this.remaining -= n;
        Poll::Ready(Ok(n))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.send).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.send).poll_shutdown(cx)
    }
}
