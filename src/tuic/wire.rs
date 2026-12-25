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
pub(crate) const MAX_HEADER_LEN: usize = 2 + 2 + 2 + 1 + 1 + 2 + MAX_ADDRESS_BYTES_LEN;

#[derive(Clone, Copy)]
pub(crate) enum EmptyHostnames {
    Allow,
    Reject,
}

#[derive(Clone, Copy)]
pub(crate) enum TrailingBytes {
    Allow,
    Reject,
}

#[derive(Clone, Copy)]
pub(crate) enum FragmentIndex {
    AllowAny,
    RequireWithinNonzeroCount,
}

#[derive(Clone, Copy)]
pub(crate) enum FirstFragmentAddress {
    Required,
    AllowAbsent,
}

#[derive(Clone, Copy)]
pub(crate) struct DecodeOptions {
    pub empty_hostnames: EmptyHostnames,
    pub trailing_bytes: TrailingBytes,
    pub fragment_index: FragmentIndex,
    pub first_fragment_address: FirstFragmentAddress,
}

pub(crate) const CLIENT_DECODE: DecodeOptions = DecodeOptions {
    empty_hostnames: EmptyHostnames::Reject,
    trailing_bytes: TrailingBytes::Reject,
    fragment_index: FragmentIndex::AllowAny,
    first_fragment_address: FirstFragmentAddress::Required,
};

pub(crate) const SERVER_DECODE: DecodeOptions = DecodeOptions {
    empty_hostnames: EmptyHostnames::Allow,
    trailing_bytes: TrailingBytes::Allow,
    fragment_index: FragmentIndex::RequireWithinNonzeroCount,
    first_fragment_address: FirstFragmentAddress::AllowAbsent,
};

#[derive(Clone, Copy)]
pub(crate) enum Fragmentation {
    UniformChunks,
    ReclaimAddressSpace,
}

#[derive(Clone, Copy)]
pub(crate) enum PayloadSize {
    AllowAny,
    RequireU16,
}

#[derive(Clone, Copy)]
pub(crate) struct EncodeOptions {
    pub fragmentation: Fragmentation,
    pub payload_size: PayloadSize,
}

pub(crate) const CLIENT_ENCODE: EncodeOptions = EncodeOptions {
    fragmentation: Fragmentation::UniformChunks,
    payload_size: PayloadSize::RequireU16,
};

pub(crate) const SERVER_ENCODE: EncodeOptions = EncodeOptions {
    fragmentation: Fragmentation::ReclaimAddressSpace,
    payload_size: PayloadSize::AllowAny,
};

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

fn decode_name(bytes: &[u8], empty: EmptyHostnames) -> io::Result<Address> {
    if bytes.is_empty() && matches!(empty, EmptyHostnames::Reject) {
        return Err(invalid("empty TUIC hostname"));
    }
    Address::from(str::from_utf8(bytes).map_err(io::Error::other)?)
}

fn allow_empty_name(bytes: &[u8]) -> io::Result<Address> {
    decode_name(bytes, EmptyHostnames::Allow)
}

fn reject_empty_name(bytes: &[u8]) -> io::Result<Address> {
    decode_name(bytes, EmptyHostnames::Reject)
}

fn name_decoder(empty: EmptyHostnames) -> fn(&[u8]) -> io::Result<Address> {
    match empty {
        EmptyHostnames::Allow => allow_empty_name,
        EmptyHostnames::Reject => reject_empty_name,
    }
}

pub(crate) fn encode_address(out: &mut impl BufMut, location: &NetLocation) {
    TUIC.put(out, location);
}

pub(crate) fn serialize_address(location: &NetLocation) -> Vec<u8> {
    let mut out = Vec::with_capacity(location_len(location));
    encode_address(&mut out, location);
    out
}

pub(crate) fn decode_address(
    input: &mut &[u8],
    empty: EmptyHostnames,
) -> io::Result<Option<NetLocation>> {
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
        name_decoder(empty),
    )?;
    let port = u16::from_be_bytes(take(input, 2)?.try_into().unwrap());
    Ok(Some(NetLocation::new(address, port)))
}

pub(crate) async fn read_address<R: AsyncRead + Unpin>(
    recv: &mut R,
    stream_reader: &mut StreamReader,
    empty: EmptyHostnames,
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
        .decode(address_bytes, name_decoder(empty))
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error.to_string()))?;
    let port = stream_reader.read_u16_be(recv).await?;
    Ok(Some(NetLocation::new(address, port)))
}

pub(crate) fn decode_datagram(
    mut input: &[u8],
    options: DecodeOptions,
) -> io::Result<UdpPacket<'_>> {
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
    let address_capacity = match options.trailing_bytes {
        TrailingBytes::Allow => input.len().saturating_sub(payload_size).max(1),
        TrailingBytes::Reject => input.len(),
    };
    let mut address_input = &input[..address_capacity];
    let remote_location = decode_address(&mut address_input, options.empty_hostnames)?;
    let address_len = address_capacity - address_input.len();
    input = &input[address_len..];

    if matches!(
        options.fragment_index,
        FragmentIndex::RequireWithinNonzeroCount
    ) && (frag_total == 0 || frag_id >= frag_total)
    {
        return Err(invalid("invalid TUIC fragment index"));
    }
    if input.len() < payload_size
        || (matches!(options.trailing_bytes, TrailingBytes::Reject) && input.len() != payload_size)
    {
        return Err(invalid("TUIC payload size mismatch"));
    }
    if frag_id == 0
        && remote_location.is_none()
        && matches!(
            options.first_fragment_address,
            FirstFragmentAddress::Required
        )
    {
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
    address: Option<&[u8]>,
    payload: &[u8],
) -> Bytes {
    let mut data =
        BytesMut::with_capacity(10 + address.map_or(1, |address| address.len()) + payload.len());
    data.put_u8(VERSION);
    data.put_u8(COMMAND_TYPE_PACKET);
    data.put_u16(session);
    data.put_u16(packet);
    data.put_u8(count);
    data.put_u8(index);
    data.put_u16(payload.len() as u16);
    if let Some(address) = address {
        data.extend_from_slice(address);
    } else {
        data.put_u8(0xff);
    }
    data.extend_from_slice(payload);
    data.freeze()
}

pub(crate) fn encode_datagram<'a>(
    session: u16,
    packet: u16,
    address: &'a [u8],
    payload: &'a [u8],
    mtu: usize,
    options: EncodeOptions,
) -> io::Result<impl Iterator<Item = Bytes> + 'a> {
    let header_len = 10 + address.len();
    let single_packet = matches!(options.fragmentation, Fragmentation::ReclaimAddressSpace)
        && mtu
            .checked_sub(header_len)
            .is_some_and(|capacity| payload.len() <= capacity);
    let first_capacity = mtu
        .checked_sub(header_len)
        .filter(|n| *n > 0 || single_packet)
        .ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidInput, "TUIC datagram MTU too small")
        })?;
    let other_capacity = match options.fragmentation {
        Fragmentation::ReclaimAddressSpace if payload.len() > first_capacity => {
            mtu.checked_sub(11).filter(|n| *n > 0).ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidInput, "TUIC datagram MTU too small")
            })?
        }
        _ => first_capacity,
    };
    let count = match options.fragmentation {
        Fragmentation::UniformChunks => payload.len().div_ceil(first_capacity).max(1),
        Fragmentation::ReclaimAddressSpace if payload.len() > first_capacity => {
            1 + (payload.len() - first_capacity).div_ceil(other_capacity)
        }
        Fragmentation::ReclaimAddressSpace => 1,
    };
    if count > 255
        || (matches!(options.payload_size, PayloadSize::RequireU16) && payload.len() > 65535)
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "TUIC packet too large",
        ));
    }
    let count = count as u8;
    Ok((0..count).map(move |index| {
        let (offset, capacity) = match options.fragmentation {
            Fragmentation::UniformChunks => (index as usize * first_capacity, first_capacity),
            Fragmentation::ReclaimAddressSpace if index == 0 => (0, first_capacity),
            Fragmentation::ReclaimAddressSpace => (
                first_capacity + (index as usize - 1) * other_capacity,
                other_capacity,
            ),
        };
        let end = payload.len().min(offset + capacity);
        put_packet(
            session,
            packet,
            count,
            index,
            (index == 0).then_some(address),
            &payload[offset..end],
        )
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_server_datagram_can_fill_its_header() {
        let target = NetLocation::from_str("192.0.2.53:853", None).unwrap();
        let address = serialize_address(&target);
        assert_eq!(address.len(), 7);
        let packets = encode_datagram(258, 772, &address, b"", 17, SERVER_ENCODE)
            .unwrap()
            .into_iter()
            .collect::<Vec<_>>();
        assert_eq!(packets.len(), 1);
        assert_eq!(packets[0].len(), 17);
        let packet = decode_datagram(&packets[0], SERVER_DECODE).unwrap();
        assert_eq!((packet.frag_total, packet.frag_id), (1, 0));
        assert_eq!(packet.remote_location, Some(target));
        assert_eq!(packet.payload_fragment, b"");
        assert!(encode_datagram(258, 772, &address, b"", 16, SERVER_ENCODE).is_err());
        assert!(encode_datagram(258, 772, &address, b"", 17, CLIENT_ENCODE).is_err());
    }
}
