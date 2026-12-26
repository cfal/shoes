use std::{
    future::poll_fn,
    io,
    net::{IpAddr, SocketAddr},
    pin::Pin,
    sync::Mutex,
    time::Duration,
};

use hickory_resolver::proto::{
    op::{Message, MessageType, Query, ResponseCode},
    rr::{Name, RData, RecordType},
};
use lru::LruCache;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt, ReadBuf},
    time::{Instant, timeout},
};

use super::stack::Stack;
use crate::async_stream::{AsyncReadMessage, AsyncWriteMessage};

struct Answer {
    expires: Instant,
    ips: Vec<IpAddr>,
}

pub(super) struct Cache(Mutex<LruCache<(Name, RecordType), Answer>>);

impl Default for Cache {
    fn default() -> Self {
        Self(Mutex::new(LruCache::new(512.try_into().unwrap())))
    }
}

impl Cache {
    pub(super) async fn lookup(
        &self,
        stack: &Stack,
        servers: &[IpAddr],
        assigned: &[IpAddr],
        host: &str,
    ) -> io::Result<Vec<IpAddr>> {
        let mut name = Name::from_utf8(host).map_err(io::Error::other)?;
        name.set_fqdn(true);
        let supported = |v4| assigned.iter().any(|ip| ip.is_ipv4() == v4);
        let name = &name;
        let lookup = |kind: RecordType| async move {
            if !supported(kind == RecordType::A) {
                return Ok(Vec::new());
            }
            let key = (name.clone(), kind);
            if let Some(answer) = self.0.lock().unwrap().get(&key)
                && answer.expires > Instant::now()
            {
                return Ok(answer.ips.clone());
            }
            let mut last = io::Error::other("no reachable MASQUE DNS server");
            for &server in servers.iter().filter(|s| supported(s.is_ipv4())) {
                let query = query(stack, SocketAddr::new(server, 53), name, kind);
                match timeout(Duration::from_secs(2), query)
                    .await
                    .map_err(io::Error::from)
                    .and_then(|r| r)
                {
                    Ok(answer) => {
                        let ips = answer.ips.clone();
                        self.0.lock().unwrap().put(key, answer);
                        return Ok(ips);
                    }
                    Err(e) => {
                        last =
                            io::Error::new(e.kind(), format!("MASQUE DNS via {server} failed: {e}"))
                    }
                }
            }
            Err(last)
        };
        let (a, aaaa) = tokio::join!(lookup(RecordType::A), lookup(RecordType::AAAA));
        let mut ips = Vec::new();
        let mut last = io::Error::other("MASQUE DNS returned no addresses");
        for result in [a, aaaa] {
            match result {
                Ok(found) => ips.extend(found),
                Err(e) => last = e,
            }
        }
        if ips.is_empty() { Err(last) } else { Ok(ips) }
    }
}

async fn query(
    stack: &Stack,
    server: SocketAddr,
    name: &Name,
    kind: RecordType,
) -> io::Result<Answer> {
    let mut request = Message::query();
    request.metadata.id = rand::random();
    request.metadata.recursion_desired = true;
    request.add_query(Query::query(name.clone(), kind));
    let bytes = request.to_vec().map_err(io::Error::other)?;
    let mut udp = stack.connect_udp(server).await?;
    poll_fn(|cx| Pin::new(&mut udp).poll_write_message(cx, &bytes)).await?;
    let mut data = [0; 1280];
    let mut buf = ReadBuf::new(&mut data);
    poll_fn(|cx| Pin::new(&mut udp).poll_read_message(cx, &mut buf)).await?;
    let data = buf.filled();
    // A truncated datagram may end in the middle of a resource record.
    let response = if data.len() >= 12 && data[..2] == bytes[..2] && data[2] & 0x82 == 0x82 {
        let mut tcp = stack.connect_tcp(server).await?;
        tcp.write_u16(bytes.len() as u16).await?;
        tcp.write_all(&bytes).await?;
        tcp.flush().await?;
        let mut data = vec![0; tcp.read_u16().await? as usize];
        tcp.read_exact(&mut data).await?;
        crate::dns::decode_message(&data)?
    } else {
        crate::dns::decode_message(data)?
    };
    if response.metadata.message_type != MessageType::Response
        || response.metadata.id != request.metadata.id
        || response.metadata.op_code != request.metadata.op_code
        || response.metadata.truncation
        || response.queries != request.queries
        || response.metadata.response_code != ResponseCode::NoError
    {
        return Err(io::Error::other(format!(
            "invalid MASQUE DNS response ({})",
            response.metadata.response_code
        )));
    }
    // Accept only answers belonging to the queried name or its CNAME chain.
    let mut owner = name;
    let mut ttl = u32::MAX;
    for _ in 0..16 {
        let Some((alias, age)) = response.answers.iter().find_map(|r| match &r.data {
            RData::CNAME(alias) if r.name == *owner => Some((&alias.0, r.ttl)),
            _ => None,
        }) else {
            break;
        };
        owner = alias;
        ttl = ttl.min(age);
    }
    let mut ips = Vec::new();
    for r in response.answers.iter().filter(|r| r.name == *owner) {
        match r.data {
            RData::A(ip) if kind == RecordType::A => ips.push(ip.0.into()),
            RData::AAAA(ip) if kind == RecordType::AAAA => ips.push(ip.0.into()),
            _ => continue,
        }
        ttl = ttl.min(r.ttl);
    }
    if ips.is_empty() {
        return Err(io::Error::other("no matching DNS answers"));
    }
    Ok(Answer {
        ips,
        expires: Instant::now() + Duration::from_secs(ttl.into()),
    })
}
