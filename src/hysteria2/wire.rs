use std::io;

use bytes::{Buf, BufMut, Bytes, BytesMut};
use quinn_proto::coding::Codec;
use rand::{Rng, RngExt};
use tokio::io::{AsyncRead, AsyncReadExt};

use crate::{
    address::{Address, NetLocation},
    stream_reader::StreamReader,
};

pub(crate) const FRAME_TYPE_TCP_REQUEST: u64 = 0x401;
// Matches the length limits in sing-quic internal/protocol/proxy.go.
const MAX_ADDRESS_LEN: u64 = 2048;
const MAX_MESSAGE_LEN: u64 = 2048;
const MAX_PADDING_LEN: u64 = 4096;

#[derive(Clone, Copy)]
pub(crate) enum EmptyHost {
    AllowInAuthority,
    RejectInAuthority,
}

#[derive(Clone, Copy)]
pub(crate) enum FragmentIndex {
    AllowAny,
    RequireWithinNonzeroCount,
}

#[derive(Clone, Copy)]
pub(crate) struct DecodeOptions {
    pub empty_host: EmptyHost,
    pub fragment_index: FragmentIndex,
}

pub(crate) const CLIENT_DECODE: DecodeOptions = DecodeOptions {
    empty_host: EmptyHost::AllowInAuthority,
    fragment_index: FragmentIndex::AllowAny,
};

pub(crate) const SERVER_DECODE: DecodeOptions = DecodeOptions {
    empty_host: EmptyHost::RejectInAuthority,
    fragment_index: FragmentIndex::RequireWithinNonzeroCount,
};

pub(crate) struct UdpPacket<'a> {
    pub session_id: u32,
    pub packet_id: u16,
    pub fragment_id: u8,
    pub fragment_count: u8,
    pub location: NetLocation,
    pub payload: &'a [u8],
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

pub(crate) fn authority(location: &NetLocation) -> String {
    match location.address() {
        Address::Ipv6(ip) => format!("[{ip}]:{}", location.port()),
        _ => location.to_string(),
    }
}

pub(crate) fn put_varint(out: &mut BytesMut, value: u64) -> io::Result<()> {
    let value = quinn::VarInt::from_u64(value).map_err(io::Error::other)?;
    value.encode(out);
    Ok(())
}

fn take_varint(input: &mut &[u8]) -> io::Result<u64> {
    Ok(quinn::VarInt::decode(input)
        .map_err(|_| invalid("truncated HY2 varint"))?
        .into_inner())
}

pub(crate) async fn read_varint(stream: &mut (impl AsyncRead + Unpin)) -> io::Result<u64> {
    let mut bytes = [0; 8];
    stream.read_exact(&mut bytes[..1]).await?;
    let size = 1 << (bytes[0] >> 6);
    stream.read_exact(&mut bytes[1..size]).await?;
    take_varint(&mut &bytes[..size])
}

async fn read_buffered_varint(
    recv: &mut (impl AsyncRead + Unpin),
    stream_reader: &mut StreamReader,
) -> io::Result<u64> {
    let first = stream_reader.read_u8(recv).await?;
    let size = 1usize << (first >> 6);
    let mut bytes = [0; 8];
    bytes[0] = first;
    if size > 1 {
        let rest = stream_reader.read_slice(recv, size - 1).await?;
        bytes[1..size].copy_from_slice(rest);
    }
    take_varint(&mut &bytes[..size])
}

pub(crate) fn tcp_request(address: &str, padding: &str) -> io::Result<Bytes> {
    let mut bytes = BytesMut::new();
    put_varint(&mut bytes, FRAME_TYPE_TCP_REQUEST)?;
    put_varint(&mut bytes, address.len() as u64)?;
    bytes.extend_from_slice(address.as_bytes());
    put_varint(&mut bytes, padding.len() as u64)?;
    bytes.extend_from_slice(padding.as_bytes());
    Ok(bytes.freeze())
}

pub(crate) async fn read_tcp_request(
    recv: &mut (impl AsyncRead + Unpin),
) -> io::Result<(NetLocation, StreamReader)> {
    let mut stream_reader = StreamReader::new_with_buffer_size(8192);
    let tcp_request_id = read_buffered_varint(recv, &mut stream_reader).await?;
    if tcp_request_id != FRAME_TYPE_TCP_REQUEST {
        return Err(io::Error::other(format!(
            "invalid tcp request id: expected {FRAME_TYPE_TCP_REQUEST:#x}, got {tcp_request_id:#x}"
        )));
    }
    let address_len = read_buffered_varint(recv, &mut stream_reader).await?;
    if address_len > MAX_ADDRESS_LEN {
        return Err(io::Error::other("invalid address length"));
    }
    let address_bytes = stream_reader.read_slice(recv, address_len as usize).await?;
    let address = std::str::from_utf8(address_bytes)
        .map_err(|error| io::Error::other(format!("invalid address encoding: {error}")))?;
    let remote_location = NetLocation::from_authority(address, None)?;
    let padding_len = read_buffered_varint(recv, &mut stream_reader).await?;
    if padding_len > MAX_PADDING_LEN {
        return Err(io::Error::other("invalid padding length"));
    }
    stream_reader.read_slice(recv, padding_len as usize).await?;
    Ok((remote_location, stream_reader))
}

pub(crate) fn tcp_response(success: bool, message: &str) -> Vec<u8> {
    assert!(message.len() <= MAX_MESSAGE_LEN as usize);
    let mut response = BytesMut::new();
    response.put_u8(u8::from(!success));
    put_varint(&mut response, message.len() as u64).unwrap();
    response.extend_from_slice(message.as_bytes());
    let padding_len = rand::rng().random_range(0..=63);
    response.put_u8(padding_len);
    let start = response.len();
    response.resize(start + padding_len as usize, 0);
    rand::rng().fill_bytes(&mut response[start..]);
    response.to_vec()
}

pub(crate) async fn response(stream: &mut (impl AsyncRead + Unpin)) -> io::Result<()> {
    let status = stream.read_u8().await?;
    let length = read_varint(stream).await?;
    if length > MAX_MESSAGE_LEN {
        return Err(invalid("HY2 response message too long"));
    }
    let mut message = vec![0; length as usize];
    stream.read_exact(&mut message).await?;
    let length = read_varint(stream).await?;
    if length > MAX_PADDING_LEN {
        return Err(invalid("HY2 response padding too long"));
    }
    let mut padding = vec![0; length as usize];
    stream.read_exact(&mut padding).await?;
    if status != 0 {
        return Err(io::Error::other(format!(
            "HY2 target refused: {}",
            String::from_utf8_lossy(&message)
        )));
    }
    Ok(())
}

pub(crate) fn decode_datagram(
    mut input: &[u8],
    options: DecodeOptions,
) -> io::Result<UdpPacket<'_>> {
    if input.len() < 9 {
        return Err(invalid("short HY2 packet"));
    }
    let session_id = input.get_u32();
    let packet_id = input.get_u16();
    let fragment_id = input.get_u8();
    let fragment_count = input.get_u8();
    if matches!(
        options.fragment_index,
        FragmentIndex::RequireWithinNonzeroCount
    ) && (fragment_count == 0 || fragment_id >= fragment_count)
    {
        return Err(invalid("invalid Hysteria UDP datagram"));
    }
    let length = take_varint(&mut input)?;
    if length == 0 || length > MAX_ADDRESS_LEN || input.len() < length as usize {
        return Err(invalid("invalid HY2 UDP address"));
    }
    let address = std::str::from_utf8(&input[..length as usize]).map_err(io::Error::other)?;
    let location = match options.empty_host {
        EmptyHost::AllowInAuthority => NetLocation::from_str(address, None)?,
        EmptyHost::RejectInAuthority => NetLocation::from_authority(address, None)?,
    };
    Ok(UdpPacket {
        session_id,
        packet_id,
        // HY2 assigns no meaning to fragment IDs on unfragmented packets.
        fragment_id: if fragment_count == 1 { 0 } else { fragment_id },
        fragment_count,
        location,
        payload: &input[length as usize..],
    })
}

pub(crate) fn encode_datagram<'a>(
    session: u32,
    packet: u16,
    address: &str,
    payload: &'a [u8],
    mtu: usize,
) -> io::Result<impl Iterator<Item = Bytes> + 'a> {
    let mut suffix = BytesMut::with_capacity(8 + address.len());
    put_varint(&mut suffix, address.len() as u64)?;
    suffix.extend_from_slice(address.as_bytes());
    let suffix = suffix.freeze();
    let chunk = mtu
        .checked_sub(8 + suffix.len())
        .filter(|n| *n > 0)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "HY2 datagram MTU too small"))?;
    let count = payload.len().div_ceil(chunk).max(1);
    if count > 255 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "too many HY2 fragments",
        ));
    }
    Ok((0..count).map(move |index| {
        let part = &payload[index * chunk..payload.len().min((index + 1) * chunk)];
        let mut data = BytesMut::with_capacity(8 + suffix.len() + part.len());
        data.put_u32(session);
        data.put_u16(packet);
        data.put_u8(index as u8);
        data.put_u8(count as u8);
        data.extend_from_slice(&suffix);
        data.extend_from_slice(part);
        data.freeze()
    }))
}
