use std::io;

use bytes::{Buf, BufMut, Bytes, BytesMut};
use quinn_proto::coding::Codec;
use rand::{Rng, RngExt};
use tokio::io::{AsyncRead, AsyncReadExt};

use crate::{address::NetLocation, stream_reader::StreamReader};

pub(crate) const FRAME_TYPE_TCP_REQUEST: u64 = 0x401;
// Matches the length limits in sing-quic internal/protocol/proxy.go.
pub(crate) const MAX_ADDRESS_LEN: u64 = 2048;
const MAX_MESSAGE_LEN: u64 = 2048;
const MAX_PADDING_LEN: u64 = 4096;

/// The endpoint that runs the codec. The two differ on purpose: the server rejects an empty host
/// and an invalid fragment index, while the client accepts an empty host and leaves the index to
/// `UdpFragments`.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Side {
    Client,
    Server,
}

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

pub(crate) fn put_varint(out: &mut impl BufMut, value: u64) -> io::Result<()> {
    let value = quinn::VarInt::from_u64(value).map_err(io::Error::other)?;
    value.encode(out);
    Ok(())
}

fn take_varint(input: &mut &[u8]) -> io::Result<u64> {
    Ok(quinn::VarInt::decode(input)
        .map_err(|_| invalid("truncated HY2 varint"))?
        .into_inner())
}

async fn read_varint(stream: &mut (impl AsyncRead + Unpin)) -> io::Result<u64> {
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
    let mut rng = rand::rng();
    let padding_len = rng.random_range(0..=63);
    let mut response = Vec::with_capacity(4 + message.len() + padding_len as usize);
    response.put_u8(u8::from(!success));
    put_varint(&mut response, message.len() as u64).unwrap();
    response.extend_from_slice(message.as_bytes());
    response.put_u8(padding_len);
    let start = response.len();
    response.resize(start + padding_len as usize, 0);
    rng.fill_bytes(&mut response[start..]);
    response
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

pub(crate) fn decode_datagram(mut input: &[u8], side: Side) -> io::Result<UdpPacket<'_>> {
    if input.len() < 9 {
        return Err(invalid("short HY2 packet"));
    }
    let session_id = input.get_u32();
    let packet_id = input.get_u16();
    let fragment_id = input.get_u8();
    let fragment_count = input.get_u8();
    if side == Side::Server && (fragment_count == 0 || fragment_id >= fragment_count) {
        return Err(invalid("invalid Hysteria UDP datagram"));
    }
    let length = take_varint(&mut input)?;
    if length == 0 || length > MAX_ADDRESS_LEN || input.len() < length as usize {
        return Err(invalid("invalid HY2 UDP address"));
    }
    let address = std::str::from_utf8(&input[..length as usize]).map_err(io::Error::other)?;
    let location = match side {
        Side::Client => NetLocation::from_str(address, None)?,
        Side::Server => NetLocation::from_authority(address, None)?,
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
    address: &'a str,
    payload: &'a [u8],
    mtu: usize,
) -> io::Result<impl Iterator<Item = Bytes> + 'a> {
    let mut varint = [0; 8];
    let mut out = &mut varint[..];
    put_varint(&mut out, address.len() as u64)?;
    let len = 8 - out.len();
    let header_len = 8 + len + address.len();
    let chunk = mtu
        .checked_sub(header_len)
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
        let mut data = BytesMut::with_capacity(header_len + part.len());
        data.put_u32(session);
        data.put_u16(packet);
        data.put_u8(index as u8);
        data.put_u8(count as u8);
        data.extend_from_slice(&varint[..len]);
        data.extend_from_slice(address.as_bytes());
        data.extend_from_slice(part);
        data.freeze()
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire_vectors::DATAGRAMS;

    #[test]
    fn datagrams() {
        for side in [Side::Client, Side::Server] {
            for (name, _, wire) in DATAGRAMS {
                let target = NetLocation::from_str(name, None).unwrap();
                let msg = decode_datagram(wire, side).unwrap();
                assert_eq!(
                    (
                        msg.session_id,
                        msg.packet_id,
                        msg.fragment_count,
                        msg.fragment_id
                    ),
                    (258, 772, 1, 0)
                );
                assert_eq!(msg.location, target);
                assert_eq!(msg.payload, b"abc");
                let header = wire.len() - 3;
                for end in 0..header {
                    assert!(decode_datagram(&wire[..end], side).is_err());
                }
                for end in header..wire.len() {
                    assert_eq!(
                        decode_datagram(&wire[..end], side).unwrap().payload,
                        &wire[header..end]
                    );
                }
                let mut extra = wire.to_vec();
                extra.push(42);
                assert_eq!(decode_datagram(&extra, side).unwrap().payload, b"abc*");
                for (offset, value) in [(8, 0), (8, 63), (9, 255)] {
                    let mut invalid = wire.to_vec();
                    invalid[offset] = value;
                    assert!(decode_datagram(&invalid, side).is_err());
                }
                // sing-quic bypasses defragmentation when count is one, regardless of the index.
                let mut single = wire.to_vec();
                single[6] = 1;
                match side {
                    Side::Client => {
                        assert_eq!(decode_datagram(&single, side).unwrap().fragment_id, 0)
                    }
                    Side::Server => assert!(decode_datagram(&single, side).is_err()),
                }
            }
        }
    }

    #[test]
    fn authority_boundaries() {
        let empty = b"\0\0\x01\x02\x03\x04\0\x01\x03:53abc";
        assert_eq!(
            decode_datagram(empty, Side::Client)
                .unwrap()
                .location
                .to_string(),
            ":53"
        );
        assert!(decode_datagram(empty, Side::Server).is_err());
        let name = "n".repeat(255);
        let target = NetLocation::from_str(&format!("{name}:53"), None).unwrap();
        let mut long = b"\0\0\x01\x02\x03\x04\0\x01\x41\x02".to_vec();
        long.extend(name.as_bytes());
        long.extend(b":53abc");
        let encoded = crate::hysteria2::client::encode(258, 772, &target, b"abc", 1200).unwrap();
        assert_eq!(&encoded[0][..], long);
        for side in [Side::Client, Side::Server] {
            assert_eq!(decode_datagram(&long, side).unwrap().location, target);
        }
    }

    #[test]
    fn split_boundary() {
        let target = NetLocation::from_str("192.0.2.53:853", None).unwrap();
        let (payload, packets) = crate::wire_vectors::fragments(false, false);
        let mut received = Vec::new();
        for (i, wire) in packets.iter().enumerate() {
            let part = decode_datagram(wire, Side::Server).unwrap();
            assert_eq!(part.fragment_id as usize, i);
            assert_eq!(part.fragment_count as usize, packets.len());
            assert_eq!(part.location, target);
            received.extend_from_slice(part.payload);
        }
        assert_eq!(received, payload);
        // sing-quic skips reassembly for counts below two and drops invalid indices during reassembly.
        for (count, index) in [(0, 0), (2, 2)] {
            let mut wire = packets[0].clone();
            wire[7] = count;
            wire[6] = index;
            let part = decode_datagram(&wire, Side::Client).unwrap();
            assert_eq!((part.fragment_count, part.fragment_id), (count, index));
            assert!(decode_datagram(&wire, Side::Server).is_err());
        }
    }
}
