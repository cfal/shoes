use super::packet::PacketBuffer;
use etherparse::PacketBuilder;
use smoltcp::wire::{Ipv4Packet, Ipv6Packet};

// The driver already validated the IP header and transport checksum. Only
// quote the declared IP datagram, even if the tunnel supplied trailing bytes.
pub(super) fn too_big(packet: &[u8], mtu: usize) -> Option<PacketBuffer> {
    let mut reply = PacketBuffer::with_capacity(mtu.min(1280));
    let field = (mtu as u32).to_be_bytes();
    match packet.first()? >> 4 {
        4 => {
            let ip = Ipv4Packet::new_checked(packet).ok()?;
            if !ip.dont_frag()
                || usize::from(ip.total_len()) <= mtu
                || ip.src_addr().is_broadcast()
                || ip.dst_addr().is_broadcast()
            {
                return None;
            }
            let quote = packet.get(..usize::from(ip.header_len()) + 8)?;
            let builder = PacketBuilder::ipv4(ip.dst_addr().octets(), ip.src_addr().octets(), 64)
                .icmpv4_raw(3, 4, field);
            reply.resize(builder.size(quote.len()));
            builder.write(&mut &mut reply[..], quote).ok()?;
        }
        6 => {
            let ip = Ipv6Packet::new_checked(packet).ok()?;
            let length = 40 + ip.payload().len();
            if length <= mtu {
                return None;
            }
            let quote = &packet[..length.min(mtu.min(1280).checked_sub(48)?)];
            let builder = PacketBuilder::ipv6(ip.dst_addr().octets(), ip.src_addr().octets(), 64)
                .icmpv6_raw(2, 0, field);
            reply.resize(builder.size(quote.len()));
            builder.write(&mut &mut reply[..], quote).ok()?;
        }
        _ => return None,
    }
    Some(reply)
}

// ICMP normally quotes only a prefix, so parse the header independently of
// the original datagram length. The outer destination must have sent it.
pub(super) fn reported_mtu(local: std::net::IpAddr, body: &[u8]) -> Option<usize> {
    use etherparse::{IpNumber, Ipv4HeaderSlice, Ipv6HeaderSlice};
    use std::net::IpAddr;
    let quote = body.get(8..)?;
    let (mtu, target, protocol, header, length) = match local {
        IpAddr::V4(source) => {
            let mtu = usize::from(u16::from_be_bytes([body[6], body[7]]));
            let ip = Ipv4HeaderSlice::from_slice(quote).ok()?;
            if mtu < 576
                || ip.source_addr() != source
                || ip.is_fragmenting_payload()
                || ip.header_checksum() != ip.to_header().calc_header_checksum()
                || ip.destination_addr().is_broadcast()
            {
                return None;
            }
            (
                mtu,
                IpAddr::V4(ip.destination_addr()),
                ip.protocol(),
                ip.slice().len(),
                usize::from(ip.total_len()),
            )
        }
        IpAddr::V6(source) => {
            let mtu = u32::from_be_bytes(body[4..8].try_into().ok()?) as usize;
            let ip = Ipv6HeaderSlice::from_slice(quote).ok()?;
            if mtu < 1280
                || ip.source_addr() != source
                || ip.destination_addr().to_ipv4_mapped().is_some()
            {
                return None;
            }
            (
                mtu,
                IpAddr::V6(ip.destination_addr()),
                ip.next_header(),
                40,
                40 + usize::from(ip.payload_length()),
            )
        }
    };
    if target.is_multicast()
        || target.is_unspecified()
        || length <= mtu
        || quote.len() > length
        || !matches!(protocol, IpNumber::TCP | IpNumber::UDP)
    {
        return None;
    }
    let transport = quote.get(header..header + 8)?;
    if transport[..2] == [0, 0]
        || transport[2..4] == [0, 0]
        || (protocol == IpNumber::UDP
            && usize::from(u16::from_be_bytes([transport[4], transport[5]])) != length - header)
    {
        return None;
    }
    Some(mtu)
}
