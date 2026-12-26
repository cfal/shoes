use bytes::Bytes;
use quinn::VarInt;
use quinn_proto::coding::Codec;
use std::io;
use tokio::io::{AsyncRead, AsyncReadExt};

pub(super) const MAX_CAPSULE: usize = 65535;
pub(super) const DATAGRAM: u64 = 0;
#[cfg(unix)]
pub(super) const ADDRESS_ASSIGN: u64 = 1;
#[cfg(unix)]
pub(super) const ADDRESS_REQUEST: u64 = 2;
#[cfg(unix)]
pub(super) const ROUTE_ADVERTISEMENT: u64 = 3;

pub(super) fn invalid() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "invalid MASQUE framing")
}

pub(super) fn put(out: &mut Vec<u8>, n: u64) {
    VarInt::from_u64(n).unwrap().encode(out);
}

pub(super) fn take(data: &mut &[u8]) -> io::Result<u64> {
    Ok(VarInt::decode(data).map_err(|_| invalid())?.into_inner())
}

pub(super) async fn number(
    reader: &mut (impl AsyncRead + Unpin + ?Sized),
) -> io::Result<Option<u64>> {
    let mut buf = [0; 8];
    if reader.read(&mut buf[..1]).await? == 0 {
        return Ok(None);
    }
    let width = 1 << (buf[0] >> 6);
    reader.read_exact(&mut buf[1..width]).await?;
    take(&mut &buf[..width]).map(Some)
}

pub(super) async fn read(
    reader: &mut (impl AsyncRead + Unpin + ?Sized),
) -> io::Result<Option<(u64, Bytes)>> {
    let Some(kind) = number(reader).await? else {
        return Ok(None);
    };
    let len = number(reader).await?.ok_or_else(invalid)?;
    if len > MAX_CAPSULE as u64 {
        return Err(invalid());
    }
    let mut buf = vec![0; len as usize];
    reader.read_exact(&mut buf).await?;
    Ok(Some((kind, buf.into())))
}

pub(super) fn encode(kind: u64, payload: &[u8]) -> io::Result<Bytes> {
    let size = payload.len() + usize::from(kind == DATAGRAM);
    if size > MAX_CAPSULE {
        return Err(invalid());
    }
    let mut out = Vec::with_capacity(size + 8);
    put(&mut out, kind);
    put(&mut out, size as u64);
    if kind == DATAGRAM {
        out.push(0);
    }
    out.extend_from_slice(payload);
    Ok(out.into())
}

#[cfg(unix)]
pub(super) use ip::{assignment, routes};

#[cfg(unix)]
mod ip {
    use super::*;
    use crate::masque_server::ip_pool::IpLease;
    use ipnetwork::IpNetwork;
    use std::{collections::HashSet, net::IpAddr};

    fn address(out: &mut Vec<u8>, ip: IpAddr) {
        match ip {
            IpAddr::V4(v4) => out.extend(v4.octets()),
            IpAddr::V6(v6) => out.extend(v6.octets()),
        }
    }

    fn assigned(out: &mut Vec<u8>, id: u64, ip: IpAddr) {
        put(out, id);
        out.push(if ip.is_ipv4() { 4 } else { 6 });
        address(out, ip);
        out.push(if ip.is_ipv4() { 32 } else { 128 });
    }

    pub(crate) fn assignment(lease: &mut IpLease, request: Option<&[u8]>) -> io::Result<Bytes> {
        let mut body = Vec::new();
        let mut assigned_families = HashSet::new();
        if let Some(mut data) = request {
            if data.is_empty() {
                return Err(invalid());
            }
            let mut ids = HashSet::new();
            while !data.is_empty() {
                let id = take(&mut data)?;
                if id == 0 || !ids.insert(id) {
                    return Err(invalid());
                }
                let (&family, rest) = data.split_first().ok_or_else(invalid)?;
                let ip = match family {
                    4 if rest.len() >= 5 => {
                        data = &rest[4..];
                        IpAddr::from(<[u8; 4]>::try_from(&rest[..4]).unwrap())
                    }
                    6 if rest.len() >= 17 => {
                        data = &rest[16..];
                        IpAddr::from(<[u8; 16]>::try_from(&rest[..16]).unwrap())
                    }
                    _ => return Err(invalid()),
                };
                let network = IpNetwork::new(ip, data[0]).map_err(|_| invalid())?;
                data = &data[1..];
                if network.network() != ip {
                    return Err(invalid());
                }
                let negotiated = if assigned_families.contains(&family) {
                    None
                } else {
                    lease.request(ip)
                };
                let result = match negotiated {
                    Some(ip) => {
                        assigned_families.insert(family);
                        ip
                    }
                    None if family == 4 => IpAddr::from([0; 4]),
                    None => IpAddr::from([0u16; 8]),
                };
                assigned(&mut body, id, result);
            }
        }
        // Each assignment replaces the previous list, even for a single-family request.
        for &ip in &lease.addresses {
            if !assigned_families.contains(&if ip.is_ipv4() { 4 } else { 6 }) {
                assigned(&mut body, 0, ip);
            }
        }
        encode(ADDRESS_ASSIGN, &body)
    }

    pub(crate) fn routes(routes: &[IpNetwork]) -> io::Result<Bytes> {
        let mut body = Vec::new();
        for route in routes {
            body.push(if route.is_ipv4() { 4 } else { 6 });
            address(&mut body, route.network());
            address(&mut body, route.broadcast());
            body.push(0);
        }
        encode(ROUTE_ADVERTISEMENT, &body)
    }
}
