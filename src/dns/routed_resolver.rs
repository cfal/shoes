//! Split-horizon per-domain routing resolver.
//!
//! Evaluates ordered [`CompiledDnsRoute`] entries against normalized hostnames
//! (for both `resolve_location` and raw DNS `exchange` queries) and dispatches
//! matching requests to the configured target [`Resolver`], falling back to the
//! default resolver when no rule matches.

use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use tokio::time::Instant;

use crate::address::NetLocation;
use crate::resolver::Resolver;
use crate::rules::domain::{self, DomainKind, Names};

use super::message;

/// A single compiled per-domain DNS routing rule referencing a target resolver.
#[derive(Debug)]
pub(super) struct CompiledDnsRoute {
    /// Exact hostname matches (canonical lowercase, no trailing dot).
    pub(super) domain: Option<Names>,
    /// Domain suffix matches (matches the apex domain and all subdomains).
    pub(super) domain_suffix: Option<Names>,
    /// Strict subdomain matches (matches subdomains only, excluding the apex).
    pub(super) subdomains: Option<Names>,
    /// Target resolver for queries matching this route.
    pub(super) resolver: Arc<dyn Resolver>,
}

impl CompiledDnsRoute {
    /// Build a compiled route from validated domain lists.
    pub(super) fn new(
        domain: Vec<String>,
        domain_suffix: Vec<String>,
        subdomains: Vec<String>,
        resolver: Arc<dyn Resolver>,
    ) -> std::io::Result<Self> {
        Ok(Self {
            domain: (!domain.is_empty())
                .then(|| Names::new(domain))
                .transpose()?,
            domain_suffix: (!domain_suffix.is_empty())
                .then(|| Names::new(domain_suffix))
                .transpose()?,
            subdomains: (!subdomains.is_empty())
                .then(|| Names::new(subdomains))
                .transpose()?,
            resolver,
        })
    }

    /// Return `true` if `canonical` (already normalized via [`domain::normalize`]) matches this route.
    fn matches(&self, canonical: &str) -> bool {
        self.domain
            .as_ref()
            .is_some_and(|names| names.matches(canonical, DomainKind::Exact))
            || self
                .domain_suffix
                .as_ref()
                .is_some_and(|names| names.matches(canonical, DomainKind::Suffix))
            || self
                .subdomains
                .as_ref()
                .is_some_and(|names| names.matches(canonical, DomainKind::Subdomains))
    }
}

/// Dispatches DNS lookups and raw DNS wire exchanges to per-domain target resolvers.
#[derive(Debug)]
pub(super) struct RoutedResolver {
    default: Arc<dyn Resolver>,
    routes: Box<[CompiledDnsRoute]>,
}

impl RoutedResolver {
    /// Wrap `default` with an ordered list of split-horizon `routes` (first match wins).
    pub(super) fn new(default: Arc<dyn Resolver>, routes: Vec<CompiledDnsRoute>) -> Self {
        Self {
            default,
            routes: routes.into_boxed_slice(),
        }
    }

    /// Select the target resolver for a raw hostname, or fall back to `self.default`.
    fn select_for_hostname(&self, hostname: &str) -> &Arc<dyn Resolver> {
        let Ok(canonical) = domain::normalize(hostname) else {
            return &self.default;
        };
        for route in &self.routes {
            if route.matches(&canonical) {
                return &route.resolver;
            }
        }
        &self.default
    }

    /// Select the target resolver for a raw wire DNS query message by its single question QNAME.
    fn select_for_message(&self, query: &[u8]) -> &Arc<dyn Resolver> {
        let Ok(parsed) = message::decode(query) else {
            return &self.default;
        };
        if parsed.queries.len() != 1 {
            return &self.default;
        }
        let qname = parsed.queries[0].name.to_ascii();
        self.select_for_hostname(&qname)
    }
}

impl Resolver for RoutedResolver {
    fn resolve_location(
        &self,
        location: &NetLocation,
    ) -> Pin<Box<dyn Future<Output = std::io::Result<Vec<SocketAddr>>> + Send>> {
        if let Some(addr) = location.to_socket_addr_nonblocking() {
            return Box::pin(async move { Ok(vec![addr]) });
        }
        let target = match location.address().hostname() {
            Some(hostname) => self.select_for_hostname(hostname),
            None => &self.default,
        };
        target.resolve_location(location)
    }

    fn exchange(
        &self,
        query: Vec<u8>,
    ) -> Pin<Box<dyn Future<Output = std::io::Result<Vec<u8>>> + Send>> {
        let target = self.select_for_message(&query);
        target.exchange(query)
    }

    fn exchange_with_deadline(
        &self,
        query: Vec<u8>,
        deadline: Instant,
    ) -> Pin<Box<dyn Future<Output = std::io::Result<Vec<u8>>> + Send>> {
        let target = self.select_for_message(&query);
        target.exchange_with_deadline(query, deadline)
    }

    fn request_timeout(&self) -> Option<Duration> {
        self.default.request_timeout()
    }

    fn retire(&self) {
        // Only retire the group's own default resolver; routed targets are shared across the registry.
        self.default.retire();
    }
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};
    use std::str::FromStr;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::*;
    use crate::address::{Address, NetLocation};
    use hickory_resolver::proto::op::{Message, Query, ResponseCode};
    use hickory_resolver::proto::rr::{DNSClass, Name, RData, Record, RecordType};

    #[derive(Debug)]
    struct StubResolver {
        answer_ip: Ipv4Addr,
        lookups: Arc<AtomicUsize>,
        exchanges: Arc<AtomicUsize>,
        retires: Arc<AtomicUsize>,
    }

    impl StubResolver {
        fn new(
            answer_ip: Ipv4Addr,
        ) -> (
            Arc<Self>,
            Arc<AtomicUsize>,
            Arc<AtomicUsize>,
            Arc<AtomicUsize>,
        ) {
            let lookups = Arc::new(AtomicUsize::new(0));
            let exchanges = Arc::new(AtomicUsize::new(0));
            let retires = Arc::new(AtomicUsize::new(0));
            (
                Arc::new(Self {
                    answer_ip,
                    lookups: lookups.clone(),
                    exchanges: exchanges.clone(),
                    retires: retires.clone(),
                }),
                lookups,
                exchanges,
                retires,
            )
        }
    }

    impl Resolver for StubResolver {
        fn resolve_location(
            &self,
            location: &NetLocation,
        ) -> Pin<Box<dyn Future<Output = std::io::Result<Vec<SocketAddr>>> + Send>> {
            self.lookups.fetch_add(1, Ordering::SeqCst);
            let addr = SocketAddr::new(IpAddr::V4(self.answer_ip), location.port());
            Box::pin(async move { Ok(vec![addr]) })
        }

        fn exchange(
            &self,
            query: Vec<u8>,
        ) -> Pin<Box<dyn Future<Output = std::io::Result<Vec<u8>>> + Send>> {
            self.exchanges.fetch_add(1, Ordering::SeqCst);
            let ip = self.answer_ip;
            Box::pin(async move {
                let req = message::decode(&query)?;
                let mut resp = Message::response(req.id, req.op_code);
                resp.metadata.response_code = ResponseCode::NoError;
                resp.queries = req.queries.clone();
                if let Some(q) = req.queries.first() {
                    resp.answers
                        .push(Record::from_rdata(q.name.clone(), 60, RData::A(ip.into())));
                }
                resp.to_vec().map_err(std::io::Error::other)
            })
        }

        fn retire(&self) {
            self.retires.fetch_add(1, Ordering::SeqCst);
        }
    }

    fn encode_query(qname: &str, rtype: RecordType) -> Vec<u8> {
        let mut msg = Message::query();
        msg.metadata.id = 0x1234;
        msg.metadata.recursion_desired = true;
        msg.add_query(Query::query(Name::from_str(qname).unwrap(), rtype));
        msg.to_vec().unwrap()
    }

    #[tokio::test]
    async fn routes_exact_suffix_subdomains_underscore_qnames_and_multi_question() {
        let (default_res, default_lookups, default_exchanges, default_retires) =
            StubResolver::new(Ipv4Addr::new(203, 0, 113, 53));
        let (corp_res, corp_lookups, corp_exchanges, corp_retires) =
            StubResolver::new(Ipv4Addr::new(192, 0, 2, 10));
        let (sub_res, sub_lookups, sub_exchanges, sub_retires) =
            StubResolver::new(Ipv4Addr::new(198, 51, 100, 20));

        let routed = RoutedResolver::new(
            default_res,
            vec![
                CompiledDnsRoute::new(
                    vec!["exact.internal.example".to_string()],
                    vec!["corp.example".to_string()],
                    vec![],
                    corp_res,
                )
                .unwrap(),
                CompiledDnsRoute::new(vec![], vec![], vec!["site.test".to_string()], sub_res)
                    .unwrap(),
            ],
        );

        let apex = routed
            .resolve_location(&NetLocation::new(
                Address::Hostname("corp.example".into()),
                443,
            ))
            .await
            .unwrap();
        assert_eq!(apex, vec![SocketAddr::from(([192, 0, 2, 10], 443))]);

        let sub = routed
            .resolve_location(&NetLocation::new(
                Address::Hostname("GitLab.Corp.Example.".into()),
                443,
            ))
            .await
            .unwrap();
        assert_eq!(sub, vec![SocketAddr::from(([192, 0, 2, 10], 443))]);

        let non_match = routed
            .resolve_location(&NetLocation::new(
                Address::Hostname("notcorp.example".into()),
                443,
            ))
            .await
            .unwrap();
        assert_eq!(non_match, vec![SocketAddr::from(([203, 0, 113, 53], 443))]);

        let site_apex = routed
            .resolve_location(&NetLocation::new(
                Address::Hostname("site.test".into()),
                443,
            ))
            .await
            .unwrap();
        assert_eq!(site_apex, vec![SocketAddr::from(([203, 0, 113, 53], 443))]);

        let site_child = routed
            .resolve_location(&NetLocation::new(
                Address::Hostname("api.site.test".into()),
                443,
            ))
            .await
            .unwrap();
        assert_eq!(
            site_child,
            vec![SocketAddr::from(([198, 51, 100, 20], 443))]
        );

        let ip_loc = routed
            .resolve_location(&NetLocation::new(
                Address::Ipv4(Ipv4Addr::new(192, 0, 2, 99)),
                443,
            ))
            .await
            .unwrap();
        assert_eq!(ip_loc, vec![SocketAddr::from(([192, 0, 2, 99], 443))]);

        for (qname, rtype, expected) in [
            (
                "gitlab.corp.example.",
                RecordType::A,
                Ipv4Addr::new(192, 0, 2, 10),
            ),
            (
                "_kerberos._tcp.corp.example.",
                RecordType::SRV,
                Ipv4Addr::new(192, 0, 2, 10),
            ),
            (
                "_dmarc.corp.example.",
                RecordType::TXT,
                Ipv4Addr::new(192, 0, 2, 10),
            ),
            (
                "_8443._https.api.site.test.",
                RecordType::HTTPS,
                Ipv4Addr::new(198, 51, 100, 20),
            ),
            (
                "www.public.example.",
                RecordType::A,
                Ipv4Addr::new(203, 0, 113, 53),
            ),
        ] {
            let raw_resp = routed.exchange(encode_query(qname, rtype)).await.unwrap();
            let decoded = message::decode(&raw_resp).unwrap();
            assert_eq!(
                decoded.answers[0].data,
                RData::A(expected.into()),
                "qname={qname}"
            );
        }

        let mut multi = Message::query();
        multi.metadata.id = 0x5678;
        multi.metadata.recursion_desired = true;
        let mut q0 = Query::query(
            Name::from_str("gitlab.corp.example.").unwrap(),
            RecordType::A,
        );
        q0.set_query_class(DNSClass::IN);
        multi.add_query(q0);
        multi.add_query(Query::query(
            Name::from_str("public.example.").unwrap(),
            RecordType::A,
        ));
        let multi_resp = routed.exchange(multi.to_vec().unwrap()).await.unwrap();
        let multi_decoded = message::decode(&multi_resp).unwrap();
        assert_eq!(
            multi_decoded.answers[0].data,
            RData::A(Ipv4Addr::new(203, 0, 113, 53).into())
        );

        assert_eq!(corp_lookups.load(Ordering::SeqCst), 2);
        assert_eq!(sub_lookups.load(Ordering::SeqCst), 1);
        assert_eq!(default_lookups.load(Ordering::SeqCst), 2);
        assert_eq!(corp_exchanges.load(Ordering::SeqCst), 3);
        assert_eq!(sub_exchanges.load(Ordering::SeqCst), 1);
        assert_eq!(default_exchanges.load(Ordering::SeqCst), 2);

        routed.retire();
        assert_eq!(default_retires.load(Ordering::SeqCst), 1);
        assert_eq!(corp_retires.load(Ordering::SeqCst), 0);
        assert_eq!(sub_retires.load(Ordering::SeqCst), 0);
    }
}
