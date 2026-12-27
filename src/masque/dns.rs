use std::{
    future::poll_fn,
    io,
    net::{IpAddr, SocketAddr},
    pin::Pin,
    sync::{Arc, Mutex},
    time::Duration,
};

use futures::{
    FutureExt,
    future::{BoxFuture, Shared, WeakShared},
};
use hickory_resolver::proto::{
    op::{Message, MessageType, Query, ResponseCode},
    rr::{DNSClass, Name, RData, RecordType},
};
use lru::LruCache;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt, ReadBuf},
    time::{Instant, timeout},
};

use super::stack::Stack;
use crate::async_stream::{AsyncReadMessage, AsyncWriteMessage};

const FAMILY_GRACE: Duration = Duration::from_millis(50);
const MAX_POSITIVE_TTL: u32 = 86_400;
const MAX_NEGATIVE_TTL: u32 = 3600;

struct Answer {
    expires: Instant,
    ips: Vec<IpAddr>,
}

pub(super) type PendingLookup = tokio::task::JoinHandle<io::Result<Vec<IpAddr>>>;

type DnsQueryKey = (Name, RecordType);
type QueryFuture = BoxFuture<'static, Result<Vec<IpAddr>, Arc<io::Error>>>;

enum Entry {
    Cached(Answer),
    Pending(WeakShared<QueryFuture>),
}

pub(super) struct Cache(Arc<Mutex<LruCache<DnsQueryKey, Entry>>>);

impl Default for Cache {
    fn default() -> Self {
        Self(Arc::new(Mutex::new(LruCache::new(512.try_into().unwrap()))))
    }
}

impl Cache {
    #[cfg(test)]
    pub(super) async fn lookup(
        &self,
        stack: &Arc<Stack>,
        servers: &[IpAddr],
        assigned: &[IpAddr],
        host: &str,
    ) -> io::Result<Vec<IpAddr>> {
        Ok(self
            .lookup_with_fallback(stack, servers, assigned, host)
            .await?
            .0)
    }

    pub(super) async fn lookup_with_fallback(
        &self,
        stack: &Arc<Stack>,
        servers: &[IpAddr],
        assigned: &[IpAddr],
        host: &str,
    ) -> io::Result<(Vec<IpAddr>, Option<PendingLookup>)> {
        let mut name = Name::from_utf8(host).map_err(io::Error::other)?;
        name.set_fqdn(true);
        let mut a = self.lookup_type(stack, servers, assigned, (name.clone(), RecordType::A));
        let mut aaaa = self.lookup_type(stack, servers, assigned, (name, RecordType::AAAA));
        let (v4_first, first, mut other) = tokio::select! {
            result = &mut a => (true, result, aaaa),
            result = &mut aaaa => (false, result, a),
        };
        // A negative reply or error still needs the other family's full lookup.
        let second = if first.as_ref().is_ok_and(|ips| !ips.is_empty()) {
            let Ok(result) = timeout(FAMILY_GRACE, &mut other).await else {
                // Dropping the handle on success still lets the other family warm the cache.
                let pending = tokio::spawn(crate::network_tasks::inherit(other));
                return Ok((first?, Some(pending)));
            };
            result
        } else {
            other.await
        };
        let results = if v4_first {
            [first, second]
        } else {
            [second, first]
        };
        let mut ips = Vec::new();
        let mut last = io::Error::other("MASQUE DNS returned no addresses");
        for result in results {
            match result {
                Ok(found) => ips.extend(found),
                Err(e) => last = e,
            }
        }
        if ips.is_empty() {
            Err(last)
        } else {
            Ok((ips, None))
        }
    }

    fn lookup_type(
        &self,
        stack: &Arc<Stack>,
        servers: &[IpAddr],
        assigned: &[IpAddr],
        key: DnsQueryKey,
    ) -> impl Future<Output = io::Result<Vec<IpAddr>>> + Unpin + use<> {
        let supported = |v4| assigned.iter().any(|ip| ip.is_ipv4() == v4);
        if !supported(key.1 == RecordType::A) {
            return std::future::ready(Ok(Vec::new())).left_future();
        }
        let query = {
            let mut cache = self.0.lock().unwrap();
            let pending = match cache.get(&key) {
                Some(Entry::Cached(answer)) if answer.expires > Instant::now() => {
                    return std::future::ready(Ok(answer.ips.clone())).left_future();
                }
                Some(Entry::Pending(query)) => query.upgrade(),
                _ => None,
            };
            pending.unwrap_or_else(|| {
                let servers = servers
                    .iter()
                    .copied()
                    .filter(|s| supported(s.is_ipv4()))
                    .collect();
                let query = self.resolve(stack.clone(), servers, key.clone());
                // Only waiters keep the query alive. Cancelling one leaves the rest polling.
                cache.put(key, Entry::Pending(query.downgrade().unwrap()));
                query
            })
        };
        query
            .map(|result| result.map_err(|e| io::Error::new(e.kind(), e)))
            .right_future()
    }

    fn resolve(
        &self,
        stack: Arc<Stack>,
        servers: Vec<IpAddr>,
        key: DnsQueryKey,
    ) -> Shared<QueryFuture> {
        let cache = self.0.clone();
        async move {
            let mut last = io::Error::other("no reachable MASQUE DNS server");
            for server in servers {
                let query = query(&stack, SocketAddr::new(server, 53), &key.0, key.1);
                match timeout(Duration::from_secs(2), query)
                    .await
                    .map_err(io::Error::from)
                    .and_then(|r| r)
                {
                    Ok(answer) => {
                        let ips = answer.ips.clone();
                        if answer.expires > Instant::now() {
                            cache.lock().unwrap().put(key, Entry::Cached(answer));
                        }
                        return Ok(ips);
                    }
                    Err(e) => {
                        last =
                            io::Error::new(e.kind(), format!("MASQUE DNS via {server} failed: {e}"))
                    }
                }
            }
            Err(Arc::new(last))
        }
        .boxed()
        .shared()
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
    let mut data = [0; 4096];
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
        || !matches!(
            response.metadata.response_code,
            ResponseCode::NoError | ResponseCode::NXDomain
        )
    {
        return Err(io::Error::other(format!(
            "invalid MASQUE DNS response ({})",
            response.metadata.response_code
        )));
    }
    answer(&response, name, kind)
}

fn answer(response: &Message, name: &Name, kind: RecordType) -> io::Result<Answer> {
    // Accept only answers belonging to the queried name or its CNAME chain.
    let mut owner = name;
    let mut ttl = MAX_POSITIVE_TTL;
    for depth in 0..=16 {
        let Some((alias, age)) = response.answers.iter().find_map(|r| match &r.data {
            RData::CNAME(alias) if r.name == *owner && r.dns_class == DNSClass::IN => {
                Some((&alias.0, r.ttl))
            }
            _ => None,
        }) else {
            break;
        };
        if depth == 16 {
            return Err(io::Error::other("invalid MASQUE DNS CNAME chain"));
        }
        owner = alias;
        ttl = ttl.min(age);
    }
    let mut ips = Vec::new();
    for r in response
        .answers
        .iter()
        .filter(|r| r.name == *owner && r.dns_class == DNSClass::IN)
    {
        match r.data {
            RData::A(ip) if kind == RecordType::A => ips.push(ip.0.into()),
            RData::AAAA(ip) if kind == RecordType::AAAA => ips.push(ip.0.into()),
            _ => continue,
        }
        ttl = ttl.min(r.ttl);
    }
    if ips.is_empty() {
        // RFC 2308 §5. Without an SOA the negative reply ends this lookup only.
        let negative_ttl = response.authorities.iter().find_map(|r| match &r.data {
            RData::SOA(soa) if r.dns_class == DNSClass::IN && r.name.zone_of(owner) => {
                Some(r.ttl.min(soa.minimum))
            }
            _ => None,
        });
        ttl = ttl.min(negative_ttl.unwrap_or(0)).min(MAX_NEGATIVE_TTL);
    } else if response.metadata.response_code == ResponseCode::NXDomain {
        return Err(io::Error::other(
            "MASQUE DNS NXDOMAIN with matching addresses",
        ));
    }
    Ok(Answer {
        ips,
        expires: Instant::now() + Duration::from_secs(ttl.into()),
    })
}
