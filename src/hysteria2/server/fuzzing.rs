use std::io;

use tokio::io::AsyncReadExt;

use crate::address::NetLocation;
use crate::fuzzing::{Datagram, now};

pub(crate) fn decode(data: &[u8]) -> io::Result<Datagram<'_>> {
    let packet = super::parse_udp_packet(data)?;
    Ok(Datagram {
        session: packet.session_id,
        packet: packet.packet_id,
        index: packet.fragment_id,
        count: packet.fragment_count,
        location: Some(packet.location),
        payload: packet.payload,
    })
}

/// Returns the requested address and the bytes after the request.
pub(crate) fn read_tcp_request(mut data: &[u8]) -> io::Result<(NetLocation, Vec<u8>)> {
    now(async {
        let (location, reader) = super::read_tcp_request(&mut data).await?;
        let mut rest = reader.into_unparsed_data();
        data.read_to_end(&mut rest).await?;
        Ok((location, rest))
    })
}

/// Encodes a request without padding, so that a finding does not depend on random bytes.
pub(crate) fn tcp_request(location: &NetLocation) -> Vec<u8> {
    super::wire::tcp_request(&location.authority(), "")
        .unwrap()
        .to_vec()
}
