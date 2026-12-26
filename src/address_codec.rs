use crate::address::{Address, NetLocation};
use crate::stream_reader::StreamReader;
use bytes::BufMut;
use std::io::{self, Error, ErrorKind};
use tokio::io::AsyncReadExt;

#[derive(Clone, Copy)]
pub(crate) struct Codec {
    pub ipv4: u8,
    pub domain: u8,
    pub ipv6: u8,
    port: Port,
}

#[derive(Clone, Copy)]
enum Port {
    First,
    Last,
}

pub(crate) const TUIC: Codec = Codec {
    ipv4: 1,
    domain: 0,
    ipv6: 2,
    port: Port::Last,
};

pub(crate) const VMESS: Codec = Codec {
    ipv4: 1,
    domain: 2,
    ipv6: 3,
    port: Port::First,
};

pub(crate) fn vmess_type_error(tag: u8) -> Error {
    Error::new(
        ErrorKind::InvalidData,
        format!("Invalid address type: {tag}"),
    )
}

pub(crate) fn put_vmess(out: &mut impl BufMut, location: &NetLocation) -> io::Result<()> {
    if let Address::Hostname(hostname) = location.address()
        && hostname.len() > 255
    {
        return Err(Error::new(
            ErrorKind::InvalidData,
            format!("Hostname is too long: {hostname}"),
        ));
    }
    VMESS.put(out, location);
    Ok(())
}

pub(crate) const SOCKS: Codec = Codec {
    ipv4: 1,
    domain: 3,
    ipv6: 4,
    port: Port::Last,
};
pub(crate) const UOT: Codec = Codec {
    ipv4: 0,
    domain: 2,
    ipv6: 1,
    port: Port::Last,
};

#[derive(Clone, Copy)]
pub(crate) enum Field {
    V4,
    V6,
    Name,
}

impl Field {
    pub fn fixed_len(self) -> Option<usize> {
        match self {
            Self::V4 => Some(4),
            Self::V6 => Some(16),
            Self::Name => None,
        }
    }

    pub fn take(
        self,
        input: &mut &[u8],
        short: fn() -> Error,
        name: fn(&[u8]) -> io::Result<Address>,
    ) -> io::Result<Address> {
        let len = match self.fixed_len() {
            Some(n) => n,
            None => input.split_off_first().ok_or_else(short).copied()? as usize,
        };
        let body = input.split_off(..len).ok_or_else(short)?;
        self.decode(body, name)
    }

    pub fn decode(
        self,
        data: &[u8],
        name: fn(&[u8]) -> io::Result<Address>,
    ) -> io::Result<Address> {
        match self {
            Self::V4 => Ok(Address::Ipv4(<[u8; 4]>::try_from(data).unwrap().into())),
            Self::V6 => Ok(Address::Ipv6(<[u8; 16]>::try_from(data).unwrap().into())),
            Self::Name => name(data),
        }
    }
}

pub(crate) fn location_len(location: &NetLocation) -> usize {
    match location.address() {
        Address::Ipv4(_) => 7,
        Address::Ipv6(_) => 19,
        Address::Hostname(s) => 4 + s.len(),
    }
}

impl Codec {
    pub fn field(self, tag: u8) -> Option<Field> {
        if tag == self.ipv4 {
            Some(Field::V4)
        } else if tag == self.ipv6 {
            Some(Field::V6)
        } else if tag == self.domain {
            Some(Field::Name)
        } else {
            None
        }
    }

    // Callers enforce their own hostname limits before writing any bytes.
    pub fn put_address(self, out: &mut impl BufMut, address: &Address) {
        match address {
            Address::Ipv4(ip) => {
                out.put_u8(self.ipv4);
                out.put_slice(&ip.octets());
            }
            Address::Ipv6(ip) => {
                out.put_u8(self.ipv6);
                out.put_slice(&ip.octets());
            }
            Address::Hostname(s) => {
                out.put_u8(self.domain);
                out.put_u8(s.len() as u8);
                out.put_slice(s.as_bytes());
            }
        }
    }

    pub fn put(self, out: &mut impl BufMut, location: &NetLocation) {
        if matches!(self.port, Port::First) {
            out.put_u16(location.port());
        }
        self.put_address(out, location.address());
        if matches!(self.port, Port::Last) {
            out.put_u16(location.port());
        }
    }

    pub fn parse(
        self,
        data: &[u8],
        unknown: fn(u8) -> Error,
        name: fn(&[u8]) -> io::Result<Address>,
    ) -> io::Result<Option<(NetLocation, usize)>> {
        let start = if matches!(self.port, Port::First) {
            2
        } else {
            0
        };
        let Some(&tag) = data.get(start) else {
            return Ok(None);
        };
        let field = self.field(tag).ok_or_else(|| unknown(tag))?;
        let mut offset = start + 1;
        let len = match field.fixed_len() {
            Some(n) => n,
            None => {
                let Some(&n) = data.get(offset) else {
                    return Ok(None);
                };
                offset += 1;
                n as usize
            }
        };
        let end = offset + len;
        let port_at = match self.port {
            Port::First => 0,
            Port::Last => end,
        };
        let Some(bytes) = data.get(port_at..port_at + 2) else {
            return Ok(None);
        };
        let Some(body) = data.get(offset..end) else {
            return Ok(None);
        };
        let addr = field.decode(body, name)?;
        let port = u16::from_be_bytes(bytes.try_into().unwrap());
        Ok(Some((NetLocation::new(addr, port), end.max(port_at + 2))))
    }

    pub fn write_packet(self, mut buf: &mut [u8], location: &NetLocation) -> io::Result<usize> {
        if let Address::Hostname(name) = location.address()
            && !(1..=255).contains(&name.len())
        {
            return Err(Error::new(
                ErrorKind::InvalidInput,
                "invalid packet hostname length",
            ));
        }
        let len = location_len(location);
        if buf.len() < len {
            return Err(Error::new(
                ErrorKind::InvalidInput,
                "packet address buffer too short",
            ));
        }
        self.put(&mut buf, location);
        Ok(len)
    }
}

/// Keeps the original text of IP literals sent as names.
pub(crate) fn packet_name(data: &[u8]) -> io::Result<Address> {
    let name =
        std::str::from_utf8(data).map_err(|e| Error::other(format!("invalid domain: {e}")))?;
    Ok(Address::Hostname(name.to_owned()))
}

/// Converts IP literals sent as names to IP addresses.
pub(crate) fn parse_name(data: &[u8]) -> io::Result<Address> {
    Address::from(std::str::from_utf8(data).map_err(|e| {
        Error::new(
            ErrorKind::InvalidData,
            format!("Failed to decode address: {e}"),
        )
    })?)
}

impl Codec {
    pub async fn read<R: AsyncReadExt + Unpin>(
        self,
        stream: &mut R,
        mut buffer: Option<&mut StreamReader>,
        unknown: fn(u8) -> Error,
        name: fn(&[u8]) -> io::Result<Address>,
    ) -> io::Result<NetLocation> {
        let mut port = [0; 2];
        if matches!(self.port, Port::First) {
            read_exact(stream, &mut buffer, &mut port).await?;
        }
        let mut tag = [0];
        read_exact(stream, &mut buffer, &mut tag).await?;
        let field = self.field(tag[0]).ok_or_else(|| unknown(tag[0]))?;
        let len = match field.fixed_len() {
            Some(n) => n,
            None => {
                let mut n = [0];
                read_exact(stream, &mut buffer, &mut n).await?;
                n[0] as usize
            }
        };
        let mut body = [0; 257];
        let total = if matches!(self.port, Port::Last) {
            len + 2
        } else {
            len
        };
        read_exact(stream, &mut buffer, &mut body[..total]).await?;
        if matches!(self.port, Port::Last) {
            port.copy_from_slice(&body[len..total]);
        }
        Ok(NetLocation::new(
            field.decode(&body[..len], name)?,
            u16::from_be_bytes(port),
        ))
    }
}

async fn read_exact<R: AsyncReadExt + Unpin>(
    stream: &mut R,
    buffer: &mut Option<&mut StreamReader>,
    out: &mut [u8],
) -> io::Result<()> {
    if let Some(reader) = buffer {
        reader.read_slice_into(stream, out).await?;
    } else {
        stream.read_exact(out).await?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test]
    async fn stream_and_packet_names_keep_distinct_ip_literal_rules() {
        let mut data = &b"\x03\x09127.0.0.1\x00\x35tail"[..];
        let (packet, len) = SOCKS
            .parse(data, |_| unreachable!(), packet_name)
            .unwrap()
            .unwrap();
        assert_eq!(len, 13);
        assert_eq!(packet.address(), &Address::Hostname("127.0.0.1".into()));
        let stream = SOCKS
            .read(&mut data, None, |_| unreachable!(), parse_name)
            .await
            .unwrap();
        assert_eq!(stream, NetLocation::from_str("127.0.0.1:53", None).unwrap());
        assert_eq!(data, b"tail");
    }

    #[tokio::test]
    async fn port_first_and_last_stop_before_payload() {
        for (codec, wire) in [
            (VMESS, &[0x12, 0x34, 2, 1, b'x', 42]),
            (SOCKS, &[3, 1, b'x', 0x12, 0x34, 42]),
        ] {
            for end in 0..5 {
                let mut prefix = &wire[..end];
                assert!(
                    codec
                        .parse(prefix, vmess_type_error, parse_name)
                        .unwrap()
                        .is_none()
                );
                assert_eq!(
                    codec
                        .read(&mut prefix, None, vmess_type_error, parse_name)
                        .await
                        .unwrap_err()
                        .kind(),
                    ErrorKind::UnexpectedEof
                );
            }
            let mut input = &wire[..];
            let target = NetLocation::new(Address::Hostname("x".into()), 0x1234);
            assert_eq!(
                codec
                    .read(&mut input, None, vmess_type_error, parse_name)
                    .await
                    .unwrap(),
                target
            );
            assert_eq!(input, &[42]);
            assert_eq!(
                codec.parse(wire, vmess_type_error, parse_name).unwrap(),
                Some((target, 5))
            );
        }
    }

    #[test]
    fn packet_validation_waits_for_the_port_and_short_writes_are_atomic() {
        for codec in [UOT, SOCKS] {
            let wire = [codec.domain, 1, 255, 0, 53];
            assert!(
                codec
                    .parse(&wire[..4], |_| unreachable!(), packet_name)
                    .unwrap()
                    .is_none()
            );
            assert_eq!(
                codec
                    .parse(&wire, |_| unreachable!(), packet_name)
                    .unwrap_err()
                    .kind(),
                ErrorKind::Other
            );
            let mut buf = [42; 6];
            let target = NetLocation::from_str("127.0.0.1:53", None).unwrap();
            assert_eq!(
                codec.write_packet(&mut buf, &target).unwrap_err().kind(),
                ErrorKind::InvalidInput
            );
            assert_eq!(buf, [42; 6]);
        }
    }
}
