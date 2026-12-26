use std::io;

use tokio::io::AsyncReadExt;

use crate::address::NetLocation;
use crate::fuzzing::{Datagram, now};
use crate::stream_reader::StreamReader;

pub(crate) fn decode(data: &[u8]) -> io::Result<Datagram<'_>> {
    let packet = super::parse_udp_packet(data)?;
    Ok(Datagram {
        session: packet.assoc_id.into(),
        packet: packet.packet_id,
        index: packet.frag_id,
        count: packet.frag_total,
        location: packet.remote_location,
        payload: packet.payload_fragment,
    })
}

/// Returns the length that a unidirectional stream reader derives from the first 12 bytes.
pub(crate) fn command_len(data: &[u8]) -> io::Result<Option<usize>> {
    super::pre_auth::command_len(&data[..data.len().min(12)])
}

/// Returns the address and the bytes after it.
pub(crate) fn read_address(mut data: &[u8]) -> io::Result<(Option<NetLocation>, Vec<u8>)> {
    now(async {
        let mut reader = StreamReader::new_with_buffer_size(1024);
        let location = super::read_address(&mut data, &mut reader).await?;
        let mut rest = reader.into_unparsed_data();
        data.read_to_end(&mut rest).await?;
        Ok((location, rest))
    })
}

pub(crate) fn encode_address(location: &NetLocation) -> Vec<u8> {
    super::serialize_address(location)
}
