//! RFC 9297 capsule framing and RFC 9484 CONNECT-IP payloads.
use std::{io, net::IpAddr};

use quinn::VarInt;
use quinn_proto::coding::Codec;
use tokio::io::{AsyncRead, AsyncReadExt};

pub(crate) const MAX_CAPSULE: usize = 65535;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Address {
    pub request_id: u64,
    pub ip: IpAddr,
    pub prefix_len: u8,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Route {
    pub start: IpAddr,
    pub end: IpAddr,
    pub protocol: u8,
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Capsule {
    Datagram(Vec<u8>),
    AddressAssign(Vec<Address>),
    AddressRequest(Vec<Address>),
    RouteAdvertisement(Vec<Route>),
}

fn invalid() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "invalid CONNECT-IP capsule")
}

fn put_number(buf: &mut Vec<u8>, number: u64) -> io::Result<()> {
    VarInt::from_u64(number).map_err(|_| invalid())?.encode(buf);
    Ok(())
}

fn number(data: &mut &[u8]) -> io::Result<u64> {
    Ok(VarInt::decode(data).map_err(|_| invalid())?.into_inner())
}

async fn read_number(reader: &mut (impl AsyncRead + Unpin)) -> io::Result<u64> {
    let mut bytes = [0; 8];
    bytes[0] = reader.read_u8().await?;
    let width = 1 << (bytes[0] >> 6);
    reader.read_exact(&mut bytes[1..width]).await?;
    number(&mut &bytes[..width])
}

pub(crate) fn frame(kind: u64, payload: &[u8]) -> io::Result<Vec<u8>> {
    if payload.len() > MAX_CAPSULE {
        return Err(invalid());
    }
    let mut out = Vec::with_capacity(payload.len() + 12);
    put_number(&mut out, kind)?;
    put_number(&mut out, payload.len() as u64)?;
    out.extend_from_slice(payload);
    Ok(out)
}

pub(crate) async fn read_frame(
    reader: &mut (impl AsyncRead + Unpin),
) -> io::Result<(u64, Vec<u8>)> {
    let kind = read_number(reader).await?;
    let len = read_number(reader).await?;
    if len > MAX_CAPSULE as u64 {
        return Err(invalid());
    }
    let mut payload = vec![0; len as usize];
    reader.read_exact(&mut payload).await?;
    Ok((kind, payload))
}

fn put_ip(buf: &mut Vec<u8>, ip: IpAddr) {
    match ip {
        IpAddr::V4(v4) => buf.extend_from_slice(&v4.octets()),
        IpAddr::V6(v6) => buf.extend_from_slice(&v6.octets()),
    }
}

fn take<const N: usize>(data: &mut &[u8]) -> io::Result<[u8; N]> {
    let (head, tail) = data.split_at_checked(N).ok_or_else(invalid)?;
    *data = tail;
    Ok(head.try_into().unwrap())
}

fn ip(data: &mut &[u8], version: u8) -> io::Result<IpAddr> {
    match version {
        4 => Ok(IpAddr::from(take::<4>(data)?)),
        6 => Ok(IpAddr::from(take::<16>(data)?)),
        _ => Err(invalid()),
    }
}

impl Address {
    pub(super) fn host(request_id: u64, ip: IpAddr) -> Self {
        Self {
            request_id,
            ip,
            prefix_len: if ip.is_ipv4() { 32 } else { 128 },
        }
    }

    pub(super) fn contains(&self, ip: IpAddr) -> bool {
        ipnetwork::IpNetwork::new(self.ip, self.prefix_len).is_ok_and(|prefix| prefix.contains(ip))
    }

    fn validate(&self, request: bool) -> io::Result<()> {
        let aligned = match self.ip {
            IpAddr::V4(ip) => {
                ip.to_bits().trailing_zeros() + u32::from(self.prefix_len) >= 32
                    && self.prefix_len <= 32
            }
            IpAddr::V6(ip) => {
                ip.to_bits().trailing_zeros() + u32::from(self.prefix_len) >= 128
                    && self.prefix_len <= 128
            }
        };
        if !aligned || (request && self.request_id == 0) {
            return Err(invalid());
        }
        Ok(())
    }
}

pub(crate) fn datagram(packet: &[u8], include_context_id: bool) -> io::Result<Vec<u8>> {
    let len = packet.len() + usize::from(include_context_id);
    if len > MAX_CAPSULE {
        return Err(invalid());
    }
    let mut out = Vec::with_capacity(len + 5);
    out.push(0);
    put_number(&mut out, len as u64)?;
    if include_context_id {
        out.push(0);
    }
    out.extend_from_slice(packet);
    Ok(out)
}

impl Capsule {
    pub(crate) fn encode(&self, include_context_id: bool) -> io::Result<Vec<u8>> {
        let mut payload = Vec::new();
        let kind = match self {
            Self::Datagram(packet) => return datagram(packet, include_context_id),
            Self::AddressAssign(entries) | Self::AddressRequest(entries) => {
                let request = matches!(self, Self::AddressRequest(_));
                if request && entries.is_empty() {
                    return Err(invalid());
                }
                for entry in entries {
                    entry.validate(request)?;
                    put_number(&mut payload, entry.request_id)?;
                    payload.push(if entry.ip.is_ipv4() { 4 } else { 6 });
                    put_ip(&mut payload, entry.ip);
                    payload.push(entry.prefix_len);
                }
                if request { 2 } else { 1 }
            }
            Self::RouteAdvertisement(routes) => {
                for route in routes {
                    if route.start.is_ipv4() != route.end.is_ipv4() || route.start > route.end {
                        return Err(invalid());
                    }
                    payload.push(if route.start.is_ipv4() { 4 } else { 6 });
                    put_ip(&mut payload, route.start);
                    put_ip(&mut payload, route.end);
                    payload.push(route.protocol);
                }
                3
            }
        };
        frame(kind, &payload)
    }

    pub(crate) fn decode(
        kind: u64,
        payload: Vec<u8>,
        include_context_id: bool,
    ) -> io::Result<Option<Self>> {
        if payload.len() > MAX_CAPSULE {
            return Err(invalid());
        }
        let mut data = payload.as_slice();
        Ok(Some(match kind {
            0 => {
                if !include_context_id {
                    return Ok(Some(Self::Datagram(payload)));
                }
                if number(&mut data)? != 0 {
                    return Ok(None);
                }
                Self::Datagram(data.to_vec())
            }
            1 | 2 => {
                let mut entries = Vec::new();
                while !data.is_empty() {
                    let request_id = number(&mut data)?;
                    let [version] = take(&mut data)?;
                    let ip = ip(&mut data, version)?;
                    let [prefix_len] = take(&mut data)?;
                    let entry = Address {
                        request_id,
                        ip,
                        prefix_len,
                    };
                    entry.validate(kind == 2)?;
                    entries.push(entry);
                }
                match kind {
                    1 => Self::AddressAssign(entries),
                    _ if entries.is_empty() => return Err(invalid()),
                    _ => Self::AddressRequest(entries),
                }
            }
            3 => {
                let mut routes = Vec::new();
                while !data.is_empty() {
                    let [version] = take(&mut data)?;
                    let start = ip(&mut data, version)?;
                    let end = ip(&mut data, version)?;
                    let [protocol] = take(&mut data)?;
                    if start > end {
                        return Err(invalid());
                    }
                    routes.push(Route {
                        start,
                        end,
                        protocol,
                    });
                }
                Self::RouteAdvertisement(routes)
            }
            _ => return Ok(None),
        }))
    }

    pub(crate) async fn read(
        reader: &mut (impl AsyncRead + Unpin),
        include_context_id: bool,
    ) -> io::Result<Self> {
        loop {
            let (kind, payload) = read_frame(reader).await?;
            if let Some(capsule) = Self::decode(kind, payload, include_context_id)? {
                return Ok(capsule);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn round_trip_and_skip_unknown_capsules_and_contexts() {
        let addresses = vec![
            Address {
                request_id: 127,
                ip: "192.0.2.1".parse().unwrap(),
                prefix_len: 32,
            },
            Address {
                request_id: 1 << 31,
                ip: "2001:db8::".parse().unwrap(),
                prefix_len: 64,
            },
        ];
        for include in [false, true] {
            let mut bytes = frame(0x123456, &[1; 70]).unwrap();
            if include {
                bytes.extend(frame(0, &[0x40, 1, 2]).unwrap());
            }
            let expected = [
                Capsule::Datagram(vec![0x45; 1280]),
                Capsule::AddressAssign(addresses.clone()),
                Capsule::AddressRequest(addresses.clone()),
                Capsule::RouteAdvertisement(vec![
                    Route {
                        start: "0.0.0.0".parse().unwrap(),
                        end: "255.255.255.255".parse().unwrap(),
                        protocol: 0,
                    },
                    Route {
                        start: "::".parse().unwrap(),
                        end: "::ff".parse().unwrap(),
                        protocol: 17,
                    },
                ]),
            ];
            for item in &expected {
                bytes.extend(item.encode(include).unwrap());
            }
            let mut reader = bytes.as_slice();
            for item in expected {
                assert_eq!(Capsule::read(&mut reader, include).await.unwrap(), item);
            }
            assert!(reader.is_empty());
        }
        assert_eq!(datagram(&[69], true).unwrap(), [0, 2, 0, 69]);
        assert_eq!(datagram(&[69], false).unwrap(), [0, 1, 69]);
    }

    #[tokio::test]
    async fn rejects_malformed_and_oversized_records() {
        for (kind, payload) in [
            (0, vec![0x40]),
            (1, vec![0, 5]),
            (1, vec![0, 4, 1, 2, 3, 4, 33]),
            (2, vec![]),
            (2, vec![0, 4, 0, 0, 0, 0, 32]),
            (3, vec![6, 0]),
            (3, vec![4, 1, 0, 0, 0, 0, 0, 0, 0, 17]),
        ] {
            assert!(Capsule::decode(kind, payload, true).is_err());
        }
        assert!(frame(1 << 62, &[]).is_err());
        assert!(datagram(&vec![0; MAX_CAPSULE], true).is_err());
        assert!(read_frame(&mut &[0, 0x80, 1, 0, 0][..]).await.is_err());
        assert!(read_frame(&mut &[7, 2, 1][..]).await.is_err());
    }
}
