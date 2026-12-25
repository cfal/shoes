//! Common address parsing utilities for sing UoT packet payloads.
//!
//! UoT V1 packet payloads and UoT V2 non-connect packet payloads use the
//! `AddrParser` format from `github.com/sagernet/sing/common/uot`, not the
//! SOCKS5 serializer used by the V2 request header.
//!
//! AddrParser uses:
//! - 0x00: IPv4 (4 bytes)
//! - 0x01: IPv6 (16 bytes)
//! - 0x02: Domain (1 byte length + domain string)

use crate::address::NetLocation;
use crate::address_codec::{UOT, packet_name};

/// Parse a UoT AddrParser address (ATYP + address + port).
/// Returns Ok(Some((NetLocation, bytes consumed))) on success.
/// Returns Ok(None) if data is truncated (need more data).
/// Returns Err for invalid data (unknown ATYP, invalid UTF-8).
#[inline]
pub fn parse_uot_address(data: &[u8]) -> std::io::Result<Option<(NetLocation, usize)>> {
    UOT.parse(
        data,
        |tag| std::io::Error::other(format!("unknown UoT ATYP: {tag}")),
        packet_name,
    )
}

/// Write a packet address, including hostname reply identities.
#[inline]
pub fn write_uot_address(buf: &mut [u8], addr: &NetLocation) -> std::io::Result<usize> {
    UOT.write_packet(buf, addr)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::address::Address;
    use std::net::{Ipv4Addr, Ipv6Addr};
    const ATYP_IPV4: u8 = UOT.ipv4;
    const ATYP_IPV6: u8 = UOT.ipv6;
    const ATYP_DOMAIN: u8 = UOT.domain;

    #[test]
    fn hostname_replies_round_trip_and_validate_lengths() {
        let location = NetLocation::from_str("unresolvable.invalid:53", None).unwrap();
        let mut bytes = [0; 300];
        let len = write_uot_address(&mut bytes, &location).unwrap();
        assert_eq!(
            parse_uot_address(&bytes[..len]).unwrap(),
            Some((location.clone(), len))
        );
        assert!(write_uot_address(&mut bytes[..len - 1], &location).is_err());
        for name in [String::new(), "x".repeat(256)] {
            assert!(
                write_uot_address(&mut bytes, &NetLocation::new(Address::Hostname(name), 53))
                    .is_err()
            );
        }
    }

    #[test]
    fn test_parse_uot_ipv4_address() {
        // UoT AddrParser: ATYP=0x00 for IPv4, IP=192.168.1.1, Port=8080
        let data = [ATYP_IPV4, 192, 168, 1, 1, 0x1F, 0x90];
        let (location, len) = parse_uot_address(&data).unwrap().unwrap();
        assert_eq!(len, 7);
        assert_eq!(location.port(), 8080);
        match location.address() {
            Address::Ipv4(ip) => assert_eq!(*ip, Ipv4Addr::new(192, 168, 1, 1)),
            _ => panic!("expected IPv4"),
        }
    }

    #[test]
    fn test_parse_uot_ipv6_address() {
        // UoT AddrParser: ATYP=0x01 for IPv6, IP=::1, Port=443
        let mut data = vec![ATYP_IPV6];
        data.extend_from_slice(&Ipv6Addr::LOCALHOST.octets());
        data.extend_from_slice(&443u16.to_be_bytes());

        let (location, len) = parse_uot_address(&data).unwrap().unwrap();
        assert_eq!(len, 19);
        assert_eq!(location.port(), 443);
        match location.address() {
            Address::Ipv6(ip) => assert_eq!(*ip, Ipv6Addr::LOCALHOST),
            _ => panic!("expected IPv6"),
        }
    }

    #[test]
    fn test_parse_uot_domain_address() {
        // UoT AddrParser: ATYP=0x02 for Domain, Domain="example.com", Port=53
        let domain = b"example.com";
        let mut data = vec![ATYP_DOMAIN, domain.len() as u8];
        data.extend_from_slice(domain);
        data.extend_from_slice(&53u16.to_be_bytes());

        let (location, len) = parse_uot_address(&data).unwrap().unwrap();
        assert_eq!(len, 1 + 1 + domain.len() + 2);
        assert_eq!(location.port(), 53);
        match location.address() {
            Address::Hostname(h) => assert_eq!(h, "example.com"),
            _ => panic!("expected hostname"),
        }
    }

    #[test]
    fn test_parse_uot_truncated() {
        // Empty data
        assert!(parse_uot_address(&[]).unwrap().is_none());
        // Truncated IPv4
        assert!(parse_uot_address(&[ATYP_IPV4, 1, 2, 3]).unwrap().is_none());
        // Truncated IPv6
        assert!(
            parse_uot_address(&[ATYP_IPV6, 0, 0, 0, 0])
                .unwrap()
                .is_none()
        );
        // Truncated domain (no length byte)
        assert!(parse_uot_address(&[ATYP_DOMAIN]).unwrap().is_none());
        // Truncated domain (incomplete domain)
        assert!(
            parse_uot_address(&[ATYP_DOMAIN, 10, b'a', b'b'])
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn test_parse_uot_invalid() {
        // Unknown ATYP should error
        assert!(parse_uot_address(&[0xFF, 1, 2, 3, 4, 5, 6, 7]).is_err());
    }

    #[test]
    fn test_write_uot_ipv4_address() {
        let addr = NetLocation::from_str("192.168.1.1:8080", None).unwrap();
        let mut buf = [0u8; 32];
        let len = write_uot_address(&mut buf, &addr).unwrap();
        assert_eq!(len, 7);
        assert_eq!(buf[0], ATYP_IPV4);
        assert_eq!(&buf[1..5], &[192, 168, 1, 1]);
        assert_eq!(&buf[5..7], &0x1F90u16.to_be_bytes());
    }

    #[test]
    fn test_write_uot_ipv6_address() {
        let addr = NetLocation::from_str("[::1]:443", None).unwrap();
        let mut buf = [0u8; 32];
        let len = write_uot_address(&mut buf, &addr).unwrap();
        assert_eq!(len, 19);
        assert_eq!(buf[0], ATYP_IPV6);
        assert_eq!(&buf[1..17], &Ipv6Addr::LOCALHOST.octets());
        assert_eq!(&buf[17..19], &443u16.to_be_bytes());
    }

    #[test]
    fn test_parse_rejects_socks5_atyp_values() {
        for atyp in [0x03_u8, 0x04_u8] {
            assert!(parse_uot_address(&[atyp, 1, 2, 3, 4, 5, 6, 7]).is_err());
        }
    }
}
