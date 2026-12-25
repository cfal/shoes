use std::io;

use crate::address::NetLocation;
use crate::address_codec::{Codec, SOCKS, UOT, packet_name};

/// Address format in front of each packet of a multi-destination stream.
#[derive(Clone, Copy)]
pub(crate) struct PacketAddress {
    codec: Codec,
    unknown_tag: fn(u8) -> io::Error,
}

impl PacketAddress {
    /// The `AddrParser` format of UoT V1 and V2 packets, unlike the SOCKS one of the V2 request.
    pub const UOT: Self = Self {
        codec: UOT,
        unknown_tag: |tag| io::Error::other(format!("unknown UoT ATYP: {tag}")),
    };
    /// The `SocksaddrSerializer` format of sing-mux `packet_addr` streams.
    pub const SOCKS: Self = Self {
        codec: SOCKS,
        unknown_tag: |tag| io::Error::other(format!("unknown SOCKS packet ATYP: {tag}")),
    };

    /// Returns the address and its length, or `None` if `data` ends too early.
    pub fn parse(self, data: &[u8]) -> io::Result<Option<(NetLocation, usize)>> {
        self.codec.parse(data, self.unknown_tag, packet_name)
    }

    /// Writes an address, which can be the hostname a reply came from, and returns its length.
    pub fn write(self, buf: &mut [u8], location: &NetLocation) -> io::Result<usize> {
        self.codec.write_packet(buf, location)
    }
}
