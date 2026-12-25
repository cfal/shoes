use std::io;

use bytes::Bytes;

use super::udp::Fragment;
use crate::address::NetLocation;
use crate::fuzzing::{Datagram, now};
use crate::{hysteria2::client as hysteria2, tuic::client as tuic};

fn datagram(fragment: Fragment<'_>) -> Datagram<'_> {
    Datagram {
        session: fragment.session,
        packet: fragment.packet,
        index: fragment.index,
        count: fragment.count,
        location: fragment.location,
        payload: fragment.payload,
    }
}

pub(crate) fn decode_tuic(data: &[u8]) -> io::Result<Datagram<'_>> {
    tuic::decode(data).map(datagram)
}

pub(crate) fn encode_tuic(
    session: u32,
    packet: u16,
    target: &NetLocation,
    payload: &[u8],
    mtu: usize,
) -> io::Result<Vec<Bytes>> {
    tuic::encode(session, packet, target, payload, mtu)
}

pub(crate) fn decode_hysteria2(data: &[u8]) -> io::Result<Datagram<'_>> {
    hysteria2::decode(data).map(datagram)
}

pub(crate) fn encode_hysteria2(
    session: u32,
    packet: u16,
    target: &NetLocation,
    payload: &[u8],
    mtu: usize,
) -> io::Result<Vec<Bytes>> {
    hysteria2::encode(session, packet, target, payload, mtu)
}

/// Returns the length of an accepted TCP response.
pub(crate) fn read_hysteria2_response(data: &[u8]) -> io::Result<usize> {
    let mut rest = data;
    now(hysteria2::response(&mut rest))?;
    Ok(data.len() - rest.len())
}
