// WARP uses a custom extended CONNECT protocol that h3's Protocol enum cannot express.
// Use one request on stream zero, with the QPACK dynamic table disabled.
use bytes::Bytes;
use h3::qpack::{HeaderField, decode_stateless, encode_stateless};
use quinn::{Connection, RecvStream, VarInt};
use quinn_proto::coding::Codec;
use std::io;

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

async fn frame(stream: &mut RecvStream) -> io::Result<(u64, Vec<u8>)> {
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

fn settings(mut data: &[u8]) -> io::Result<()> {
    let mut connect = false;
    let mut datagrams = false;
    while !data.is_empty() {
        let mut next = || {
            VarInt::decode(&mut data)
                .map(|v| v.into_inner())
                .map_err(|_| invalid("malformed HTTP/3 SETTINGS"))
        };
        match (next()?, next()?) {
            (8, 1) => connect = true,
            (0x33, 1) => datagrams = true,
            _ => (),
        }
    }
    if !connect || !datagrams {
        return Err(invalid(
            "WARP requires extended CONNECT and HTTP/3 datagrams",
        ));
    }
    Ok(())
}

pub(super) async fn handshake(conn: &Connection, uri: &http::Uri) -> io::Result<()> {
    let mut control = conn.open_uni().await?;
    // Control stream, SETTINGS, extended CONNECT, H3_DATAGRAM and Cloudflare's draft 0x276.
    control
        .write_all(&[0, 4, 7, 8, 1, 0x33, 1, 0x42, 0x76, 1])
        .await?;
    let mut qpack = Vec::new();
    let mut remote = loop {
        let mut stream = conn.accept_uni().await?;
        match number(&mut stream).await? {
            0 => break stream,
            2 | 3 if qpack.len() < 2 => qpack.push(stream),
            _ => continue,
        }
    };
    let (kind, data) = frame(&mut remote).await?;
    if kind != 4 {
        return Err(invalid("missing HTTP/3 SETTINGS"));
    }
    settings(&data)?;
    let (mut send, mut recv) = conn.open_bi().await?;
    if send.id().index() != 0 {
        return Err(invalid("MASQUE requires a fresh QUIC connection"));
    }
    let headers = [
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
        (":protocol", "cf-connect-ip"),
        ("capsule-protocol", "?1"),
    ]
    .map(|(name, value)| HeaderField::new(name, value));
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
                "WARP CONNECT failed with {status}"
            )));
        }
        break;
    }
    let connection = conn.clone();
    tokio::spawn(crate::network_tasks::inherit(async move {
        // Keep both send halves and peer QPACK streams alive for the lifetime of CONNECT.
        let _streams = (send, control, qpack);
        tokio::select! {
            _=drain(&mut recv)=>(),
            _=drain(&mut remote)=>(),
            _=connection.closed()=>return,
        }
        connection.close(0u32.into(), b"MASQUE stream closed");
    }));
    Ok(())
}

async fn drain(stream: &mut RecvStream) {
    while let Ok(Some(_)) = stream.read_chunk(8192, true).await {}
}
