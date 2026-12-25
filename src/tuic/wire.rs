use std::{io, str};

use bytes::{Buf, BufMut, Bytes, BytesMut};
use tokio::io::AsyncRead;

use crate::{
    address::{Address, NetLocation},
    address_codec::{TUIC, location_len},
    stream_reader::StreamReader,
};

pub(crate) const VERSION: u8 = 5;
pub(crate) const COMMAND_TYPE_AUTHENTICATE: u8 = 0x00;
pub(crate) const COMMAND_TYPE_CONNECT: u8 = 0x01;
pub(crate) const COMMAND_TYPE_PACKET: u8 = 0x02;
pub(crate) const COMMAND_TYPE_DISSOCIATE: u8 = 0x03;
pub(crate) const COMMAND_TYPE_HEARTBEAT: u8 = 0x04;

const MAX_ADDRESS_BYTES_LEN: usize = 1 + 1 + 255 + 2;
pub(crate) const MAX_PACKET: usize = MAX_HEADER_LEN + 65535;
const MAX_HEADER_LEN: usize = 2 + 2 + 2 + 1 + 1 + 2 + MAX_ADDRESS_BYTES_LEN;

/// The endpoint that runs the codec. The two differ on purpose. Only the server accepts empty
/// hostnames, trailing bytes and a first fragment without an address, and only it checks the
/// fragment index here; the client leaves that to `UdpFragments`. The client splits a payload
/// into equal chunks and limits it to 65535 bytes, while the server gives later fragments the
/// room of the omitted address.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Side {
    Client,
    Server,
}

pub(crate) struct UdpPacket<'a> {
    pub assoc_id: u16,
    pub packet_id: u16,
    pub frag_total: u8,
    pub frag_id: u8,
    pub remote_location: Option<NetLocation>,
    pub payload_fragment: &'a [u8],
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

fn take<'a>(input: &mut &'a [u8], count: usize) -> io::Result<&'a [u8]> {
    if input.len() < count {
        return Err(invalid("truncated TUIC packet"));
    }
    let (value, rest) = input.split_at(count);
    *input = rest;
    Ok(value)
}

fn decode_name(bytes: &[u8]) -> io::Result<Address> {
    Address::from(str::from_utf8(bytes).map_err(io::Error::other)?)
}

fn client_name(bytes: &[u8]) -> io::Result<Address> {
    if bytes.is_empty() {
        return Err(invalid("empty TUIC hostname"));
    }
    decode_name(bytes)
}

pub(crate) fn encode_address(out: &mut impl BufMut, location: &NetLocation) {
    TUIC.put(out, location);
}

#[cfg(any(test, feature = "fuzzing"))]
pub(crate) fn serialize_address(location: &NetLocation) -> Vec<u8> {
    let mut out = Vec::with_capacity(location_len(location));
    encode_address(&mut out, location);
    out
}

pub(crate) fn decode_address(input: &mut &[u8], side: Side) -> io::Result<Option<NetLocation>> {
    let kind = take(input, 1)?[0];
    if kind == 0xff {
        return Ok(None);
    }
    let field = TUIC
        .field(kind)
        .ok_or_else(|| invalid("invalid TUIC address type"))?;
    let address = field.take(
        input,
        || invalid("truncated TUIC packet"),
        match side {
            Side::Client => client_name,
            Side::Server => decode_name,
        },
    )?;
    let port = u16::from_be_bytes(take(input, 2)?.try_into().unwrap());
    Ok(Some(NetLocation::new(address, port)))
}

pub(crate) async fn read_address<R: AsyncRead + Unpin>(
    recv: &mut R,
    stream_reader: &mut StreamReader,
) -> io::Result<Option<NetLocation>> {
    let address_type = stream_reader.read_u8(recv).await?;
    if address_type == 0xff {
        return Ok(None);
    }
    let field = TUIC.field(address_type).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("invalid address type: {address_type}"),
        )
    })?;
    let len = match field.fixed_len() {
        Some(n) => n,
        None => stream_reader.read_u8(recv).await? as usize,
    };
    let address_bytes = stream_reader.read_slice(recv, len).await?;
    let address = field
        .decode(address_bytes, decode_name)
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error.to_string()))?;
    let port = stream_reader.read_u16_be(recv).await?;
    Ok(Some(NetLocation::new(address, port)))
}

pub(crate) fn decode_datagram(mut input: &[u8], side: Side) -> io::Result<UdpPacket<'_>> {
    if take(&mut input, 2)? != [VERSION, COMMAND_TYPE_PACKET] {
        return Err(invalid("invalid TUIC packet command"));
    }
    if input.len() < 9 {
        return Err(invalid("short TUIC packet"));
    }
    let assoc_id = input.get_u16();
    let packet_id = input.get_u16();
    let frag_total = input.get_u8();
    let frag_id = input.get_u8();
    let payload_size = input.get_u16() as usize;

    // Reserves the declared payload before validating the name, allowing trailing bytes.
    let address_capacity = match side {
        Side::Server => input.len().saturating_sub(payload_size).max(1),
        Side::Client => input.len(),
    };
    let mut address_input = &input[..address_capacity];
    let remote_location = decode_address(&mut address_input, side)?;
    let address_len = address_capacity - address_input.len();
    input = &input[address_len..];

    if side == Side::Server && (frag_total == 0 || frag_id >= frag_total) {
        return Err(invalid("invalid TUIC fragment index"));
    }
    if input.len() < payload_size || (side == Side::Client && input.len() != payload_size) {
        return Err(invalid("TUIC payload size mismatch"));
    }
    if frag_id == 0 && remote_location.is_none() && side == Side::Client {
        return Err(invalid("TUIC first fragment has no address"));
    }
    Ok(UdpPacket {
        assoc_id,
        packet_id,
        frag_total,
        frag_id,
        remote_location,
        payload_fragment: &input[..payload_size],
    })
}

pub(crate) fn put_packet(
    session: u16,
    packet: u16,
    count: u8,
    index: u8,
    address: Option<&NetLocation>,
    payload: &[u8],
) -> Bytes {
    let mut data = BytesMut::with_capacity(10 + address.map_or(1, location_len) + payload.len());
    data.put_u8(VERSION);
    data.put_u8(COMMAND_TYPE_PACKET);
    data.put_u16(session);
    data.put_u16(packet);
    data.put_u8(count);
    data.put_u8(index);
    data.put_u16(payload.len() as u16);
    if let Some(address) = address {
        encode_address(&mut data, address);
    } else {
        data.put_u8(0xff);
    }
    data.extend_from_slice(payload);
    data.freeze()
}

pub(crate) fn encode_datagram<'a>(
    session: u16,
    packet: u16,
    address: &'a NetLocation,
    payload: &'a [u8],
    mtu: usize,
    side: Side,
) -> io::Result<impl Iterator<Item = Bytes> + 'a> {
    let too_small = || io::Error::new(io::ErrorKind::InvalidInput, "TUIC datagram MTU too small");
    let first = mtu
        .checked_sub(10 + location_len(address))
        .filter(|n| *n > 0 || (side == Side::Server && payload.is_empty()))
        .ok_or_else(too_small)?;
    let rest = payload.len().saturating_sub(first);
    let later = if side == Side::Server && rest > 0 {
        mtu.checked_sub(11)
            .filter(|n| *n > 0)
            .ok_or_else(too_small)?
    } else {
        first
    };
    let count = if rest == 0 {
        1
    } else {
        1 + rest.div_ceil(later)
    };
    if count > 255 || (side == Side::Client && payload.len() > 65535) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "TUIC packet too large",
        ));
    }
    Ok((0..count).map(move |index| {
        let (offset, capacity) = if index == 0 {
            (0, first)
        } else {
            (first + (index - 1) * later, later)
        };
        let end = payload.len().min(offset + capacity);
        put_packet(
            session,
            packet,
            count as u8,
            index as u8,
            (index == 0).then_some(address),
            &payload[offset..end],
        )
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire_vectors::DATAGRAMS;

    #[test]
    fn empty_server_datagram_can_fill_its_header() {
        let target = NetLocation::from_str("192.0.2.53:853", None).unwrap();
        assert_eq!(location_len(&target), 7);
        let packets = encode_datagram(258, 772, &target, b"", 17, Side::Server)
            .unwrap()
            .collect::<Vec<_>>();
        assert_eq!(packets.len(), 1);
        assert_eq!(packets[0].len(), 17);
        let packet = decode_datagram(&packets[0], Side::Server).unwrap();
        assert_eq!((packet.frag_total, packet.frag_id), (1, 0));
        assert_eq!(packet.remote_location.as_ref(), Some(&target));
        assert_eq!(packet.payload_fragment, b"");
        assert!(encode_datagram(258, 772, &target, b"", 16, Side::Server).is_err());
        assert!(encode_datagram(258, 772, &target, b"", 17, Side::Client).is_err());
    }

    #[test]
    fn datagrams() {
        for side in [Side::Client, Side::Server] {
            for (name, wire, _) in DATAGRAMS {
                let target = NetLocation::from_str(name, None).unwrap();
                let msg = decode_datagram(wire, side).unwrap();
                assert_eq!(
                    (msg.assoc_id, msg.packet_id, msg.frag_total, msg.frag_id),
                    (258, 772, 1, 0)
                );
                assert_eq!(msg.remote_location, Some(target));
                assert_eq!(msg.payload_fragment, b"abc");
                for end in 0..wire.len() {
                    assert!(decode_datagram(&wire[..end], side).is_err());
                }
                // sing-quic requires an exact datagram length. Shoes server reads only the declared prefix.
                let mut extra = wire.to_vec();
                extra.push(42);
                match side {
                    Side::Client => assert!(decode_datagram(&extra, side).is_err()),
                    Side::Server => assert_eq!(
                        decode_datagram(&extra, side).unwrap().payload_fragment,
                        b"abc"
                    ),
                }
                let mut invalid = wire.to_vec();
                invalid[9] = 4;
                assert!(decode_datagram(&invalid, side).is_err());
                invalid[9] = 3;
                invalid[10] = 9;
                assert!(decode_datagram(&invalid, side).is_err());
            }
            let mut invalid = DATAGRAMS[0].1.to_vec();
            invalid[12] = 255;
            assert!(decode_datagram(&invalid, side).is_err());
            invalid[12] = b'e';
            invalid[7] = 1;
            // sing-quic bypasses reassembly for single packets. The Shoes server checks the index eagerly.
            match side {
                Side::Client => assert_eq!(decode_datagram(&invalid, side).unwrap().frag_id, 1),
                Side::Server => assert!(decode_datagram(&invalid, side).is_err()),
            }
            let mut missing = vec![5, 2, 1, 2, 3, 4, 2, 1, 0, 1, 255, 42];
            assert_eq!(
                decode_datagram(&missing, side).unwrap().remote_location,
                None
            );
            // sing-quic decodes the absent address even on the first fragment.
            missing[7] = 0;
            match side {
                Side::Client => assert!(decode_datagram(&missing, side).is_err()),
                Side::Server => assert_eq!(
                    decode_datagram(&missing, side).unwrap().remote_location,
                    None
                ),
            }
        }
    }

    #[test]
    fn split_boundary() {
        let target = NetLocation::from_str("192.0.2.53:853", None).unwrap();
        let (payload, packets) = crate::wire_vectors::fragments(true, false);
        let mut received = Vec::new();
        for (i, wire) in packets.iter().enumerate() {
            let part = decode_datagram(wire, Side::Server).unwrap();
            assert_eq!(part.frag_id as usize, i);
            assert_eq!(part.frag_total as usize, packets.len());
            assert_eq!(part.remote_location.as_ref(), (i == 0).then_some(&target));
            received.extend_from_slice(part.payload_fragment);
        }
        assert_eq!(received, payload);
        // sing-quic skips reassembly for counts below two and drops invalid indices during reassembly.
        for (count, index) in [(0, 0), (2, 2)] {
            let mut wire = packets[0].clone();
            wire[6] = count;
            wire[7] = index;
            let part = decode_datagram(&wire, Side::Client).unwrap();
            assert_eq!((part.frag_total, part.frag_id), (count, index));
            assert!(decode_datagram(&wire, Side::Server).is_err());
        }
    }
}
