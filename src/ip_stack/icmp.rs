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
