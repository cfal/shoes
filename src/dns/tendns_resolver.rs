use std::borrow::Cow;
use std::fmt;
use std::io;
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use tendns::hickory_proto::{
    op::{Message, MessageType, ResponseCode},
    rr::Name,
};
use tokio::time::Instant;

use crate::address::{Address, NetLocation};
use crate::resolver::{DnsExchangeFuture, ResolveFuture, Resolver};

struct RawExchange(Arc<dyn Resolver>);

impl RawExchange {
    fn response(request: &Message, bytes: &[u8]) -> anyhow::Result<Message> {
        let response = super::message::decode(bytes)?;
        anyhow::ensure!(
            response.metadata.message_type == MessageType::Response
                && response.metadata.id == request.metadata.id
                && response.metadata.op_code == request.metadata.op_code
                && response.queries == request.queries,
            "unassociated tendns upstream response"
        );
        // Shoes can retain TC after exhausting its configured reliable transports.
        anyhow::ensure!(
            !response.metadata.truncation,
            "truncated tendns upstream response"
        );
        Ok(response)
    }
}

#[async_trait]
impl tendns::Exchange for RawExchange {
    async fn exchange(&self, request: Message) -> anyhow::Result<Message> {
        let bytes = self.0.exchange(request.to_vec()?).await?;
        Self::response(&request, &bytes)
    }

    async fn exchange_with_deadline(
        &self,
        request: Message,
        deadline: Instant,
    ) -> anyhow::Result<Message> {
        check_deadline(deadline)?;
        let bytes = self
            .0
            .exchange_with_deadline(request.to_vec()?, deadline)
            .await?;
        Self::response(&request, &bytes)
    }
}

const LOOKUP_TIMEOUT: Duration = Duration::from_secs(10);

struct CorrectedClock;
impl tendns::resolver::Clock for CorrectedClock {
    fn now(&self) -> anyhow::Result<u64> {
        Ok(crate::clock::unix_seconds()?)
    }
}

#[derive(Default)]
struct Warnings(std::sync::Mutex<Option<Instant>>);
impl Warnings {
    fn warn(&self, policy: &tendns::Policy, name: &Name, reason: impl fmt::Display) {
        let mut last = self.0.lock().unwrap();
        if last.is_some_and(|t| t.elapsed() < Duration::from_secs(30)) {
            return;
        }
        *last = Some(Instant::now());
        drop(last);
        if let Some(domain) = policy
            .discovery_for(name)
            .map(|d| &d.domain)
            .or_else(|| policy.hex_zones().iter().find(|z| z.zone_of(name)))
        {
            log::warn!("tendns lookup for {domain} failed: {reason}");
        }
    }
}

pub(super) struct TendnsResolver {
    private: Arc<tendns::Resolver>,
    warnings: Arc<Warnings>,
    raw: Arc<dyn Resolver>,
    strategy: Option<super::IpStrategy>,
}

impl fmt::Debug for TendnsResolver {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TendnsResolver")
            .field("strategy", &self.strategy)
            .finish_non_exhaustive()
    }
}

impl TendnsResolver {
    pub(super) fn new(
        policy: Arc<tendns::Policy>,
        raw: Arc<dyn Resolver>,
        strategy: Option<super::IpStrategy>,
    ) -> Self {
        Self {
            warnings: Default::default(),
            private: Arc::new(tendns::Resolver::with_clock(
                policy,
                Arc::new(RawExchange(raw.clone())),
                Arc::new(CorrectedClock),
            )),
            raw,
            strategy,
        }
    }

    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn is_private_name(&self, host: &str) -> io::Result<bool> {
        classify(self.private.policy(), host).map(|name| name.is_some())
    }

    fn exchange_inner(&self, bytes: Vec<u8>, deadline: Option<Instant>) -> DnsExchangeFuture {
        let private = self.private.clone();
        let raw = self.raw.clone();
        let warnings = self.warnings.clone();
        let private_deadline = Instant::now() + LOOKUP_TIMEOUT;
        Box::pin(async move {
            let request = super::message::decode(&bytes)?;
            if !request
                .queries
                .iter()
                .any(|query| private.policy().claims(query.name()))
            {
                return match deadline {
                    Some(deadline) => raw.exchange_with_deadline(bytes, deadline).await,
                    None => raw.exchange(bytes).await,
                };
            }
            let deadline = deadline.map_or(private_deadline, |caller| caller.min(private_deadline));
            check_deadline(deadline)?;
            let invalid = if request.metadata.message_type != MessageType::Query {
                Some(ResponseCode::FormErr)
            } else if super::message::is_signed(&request) {
                Some(ResponseCode::Refused)
            } else {
                tendns::resolver::validate_request(&request)
            };
            let response = match invalid {
                Some(code) => tendns::resolver::local_response(&request, code),
                None => {
                    let name = request.queries[0].name().clone();
                    let answer = private.answer_with_deadline(request, deadline).await;
                    match &answer {
                        Err(error) => warnings.warn(private.policy(), &name, error),
                        Ok(reply) if reply.metadata.response_code == ResponseCode::ServFail => {
                            warnings.warn(private.policy(), &name, "SERVFAIL")
                        }
                        _ => {}
                    }
                    answer.map_err(map_error)?
                }
            };
            response.to_vec().map_err(io::Error::other)
        })
    }
}

impl Resolver for TendnsResolver {
    fn resolve_location(&self, location: &NetLocation) -> ResolveFuture {
        let Address::Hostname(host) = location.address() else {
            return self.raw.resolve_location(location);
        };
        let name = match classify(self.private.policy(), host) {
            Ok(None) => return self.raw.resolve_location(location),
            Err(e) => return Box::pin(async move { Err(e) }),
            Ok(Some(PrivateName::Parsed(name))) => name,
            Ok(Some(PrivateName::Ascii(host))) => match Name::from_str_relaxed(host.as_ref()) {
                Ok(name) if self.private.policy().claims(&name) => name,
                _ => {
                    return Box::pin(async {
                        Err(io::Error::new(
                            io::ErrorKind::InvalidInput,
                            "invalid private hostname",
                        ))
                    });
                }
            },
        };
        let private = self.private.clone();
        let raw = self.raw.clone();
        let strategy = self.strategy;
        let port = location.port();
        let deadline = Instant::now() + LOOKUP_TIMEOUT;
        Box::pin(async move {
            let mut external = None;
            let native_addresses = &mut external;
            let addresses = private
                .lookup_ip(
                    name,
                    tendns::IpStrategy::Ipv4AndIpv6,
                    deadline,
                    |target, deadline| async move {
                        check_deadline(deadline)?;
                        let location = NetLocation::new(Address::Hostname(target.to_ascii()), port);
                        // lookup_ip bounds this fallback with the same deadline.
                        let addresses = raw.resolve_location(&location).await?;
                        let ips = addresses.iter().map(SocketAddr::ip).collect();
                        *native_addresses = Some(addresses);
                        Ok(ips)
                    },
                )
                .await
                .map_err(map_error)?;
            // Retains native IPv6 scope/flow information after private CNAME traversal.
            let mut sockets = external.unwrap_or_else(|| {
                addresses
                    .into_iter()
                    .map(|ip| SocketAddr::new(ip, port))
                    .collect()
            });
            select(&mut sockets, strategy)?;
            Ok(sockets)
        })
    }

    fn exchange(&self, bytes: Vec<u8>) -> DnsExchangeFuture {
        self.exchange_inner(bytes, None)
    }

    fn exchange_with_deadline(&self, bytes: Vec<u8>, deadline: Instant) -> DnsExchangeFuture {
        self.exchange_inner(bytes, Some(deadline))
    }
}

fn is_ip_literal(host: &str) -> bool {
    if host.parse::<IpAddr>().is_ok() {
        return true;
    }
    let host = host
        .strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
        .unwrap_or(host);
    let ip = match host.split_once('%') {
        Some((ip, scope))
            if scope.bytes().all(|b| b.is_ascii_digit()) && scope.parse::<u32>().is_ok() =>
        {
            ip
        }
        _ => host,
    };
    ip.parse::<Ipv6Addr>().is_ok()
}

fn check_deadline(deadline: Instant) -> io::Result<()> {
    if Instant::now() >= deadline {
        Err(io::Error::new(
            io::ErrorKind::TimedOut,
            tendns::TimeoutError,
        ))
    } else {
        Ok(())
    }
}

fn map_error(error: anyhow::Error) -> io::Error {
    if error.is::<tendns::TimeoutError>() {
        return io::Error::new(io::ErrorKind::TimedOut, tendns::TimeoutError);
    }
    if let Some(error) = error.downcast_ref::<tendns::LookupError>() {
        return io::Error::new(io::ErrorKind::NotFound, *error);
    }
    match error.downcast::<io::Error>() {
        Ok(error) => error,
        Err(error) => io::Error::other(error.into_boxed_dyn_error()),
    }
}

pub(crate) enum PrivateName<'a> {
    Ascii(Cow<'a, str>),
    Parsed(Name),
}

pub(crate) fn classify<'a>(
    policy: &tendns::Policy,
    host: &'a str,
) -> io::Result<Option<PrivateName<'a>>> {
    if is_ip_literal(host) {
        return Ok(None);
    }
    let normalized = if host.is_ascii() {
        Cow::Borrowed(host)
    } else {
        Cow::Owned(host.replace(['。', '．', '｡'], "."))
    };
    let host = normalized.strip_suffix('.').unwrap_or(&normalized);
    let invalid = || io::Error::new(io::ErrorKind::InvalidInput, "invalid hostname");
    if host.contains('\\') || host.split('.').any(str::is_empty) {
        return Err(invalid());
    }
    if host
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        // Native resolvers accept labels outside the DNS parser's grammar.
        let private = policy
            .discovery()
            .iter()
            .map(|d| &d.domain)
            .chain(policy.hex_zones())
            .any(|zone| {
                let mut labels = host.rsplit('.');
                zone.iter().rev().all(|label| {
                    labels
                        .next()
                        .is_some_and(|s| s.as_bytes().eq_ignore_ascii_case(label))
                })
            });
        return Ok(private.then_some(PrivateName::Ascii(normalized)));
    }
    let name = Name::from_utf8(host).map_err(|_| invalid())?;
    if name.iter().any(|l| l.contains(&b'.')) || name.iter().count() != host.split('.').count() {
        return Err(invalid());
    }
    Ok(policy.claims(&name).then_some(PrivateName::Parsed(name)))
}

fn select(sockets: &mut Vec<SocketAddr>, strategy: Option<super::IpStrategy>) -> io::Result<()> {
    use super::IpStrategy::*;
    sockets.retain(|s| !s.ip().to_canonical().is_unspecified());
    let v4 = sockets.iter().any(SocketAddr::is_ipv4);
    let v6 = sockets.iter().any(SocketAddr::is_ipv6);
    sockets.retain(|s| match strategy.unwrap_or(Ipv4AndIpv6) {
        Ipv4Only => s.is_ipv4(),
        Ipv6Only => s.is_ipv6(),
        Ipv4ThenIpv6 => !v4 || s.is_ipv4(),
        Ipv6ThenIpv4 => !v6 || s.is_ipv6(),
        Ipv4AndIpv6 => true,
    });
    if sockets.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            tendns::LookupError::NoData,
        ));
    }
    if strategy.is_none() {
        sockets.sort_by_key(SocketAddr::is_ipv6);
    }
    Ok(())
}

#[cfg(test)]
mod tests;
