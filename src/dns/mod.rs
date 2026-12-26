//! DNS resolver module with configurable DNS servers.
//!
//! Supports:
//! - System resolver (NativeResolver)
//! - UDP DNS
//! - TCP DNS
//! - DNS-over-TLS (DoT)
//! - DNS-over-HTTPS (DoH)
//!
//! TCP-based protocols (tcp://, tls://, https://) support routing through
//! proxy chains via the ProxyRuntimeProvider.

#[cfg(target_os = "linux")]
mod bootstrap;
mod builder;
pub(crate) use builder::direct_system_resolver;
mod composite_resolver;
mod context;
mod exchange;
pub mod fake_ip;
mod guard;
mod hickory_resolver;
mod hosts;
mod message;
#[cfg(unix)]
pub(crate) use message::decode as decode_message;
mod network;
mod parsed;
mod proxy_runtime;
#[cfg(test)]
mod recovery_tests;
mod stream;
mod system;
pub(crate) mod tendns_resolver;

#[cfg(target_os = "linux")]
pub(crate) use bootstrap::controlled as controlled_bootstrap;
pub(crate) use builder::check_interception;
pub use context::{DnsContext, FakeDnsResolver};
pub use hosts::StaticHosts;

pub(crate) fn canonical_hostname(name: &str) -> Option<String> {
    let name = name.strip_suffix('.').unwrap_or(name);
    if name.is_empty() || name.len() > 253 || name.parse::<std::net::IpAddr>().is_ok() {
        return None;
    }
    if !name.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && label.as_bytes()[0].is_ascii_alphanumeric()
            && label.as_bytes()[label.len() - 1].is_ascii_alphanumeric()
            && label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
    }) {
        return None;
    }
    Some(name.to_ascii_lowercase())
}

pub(crate) use guard::{SyntheticDnsAnswer, real_only};

/// Binds a TCP listener and a UDP socket on one loopback port, as DNS servers listen. A
/// free TCP port does not imply a free UDP port, so retry with new ports. Windows reserves port
/// ranges per protocol and reports such a port as a permission error.
#[cfg(test)]
pub(crate) async fn bind_tcp_and_udp() -> (tokio::net::TcpListener, tokio::net::UdpSocket) {
    let ip = std::net::Ipv4Addr::LOCALHOST;
    for _ in 0..64 {
        let tcp = tokio::net::TcpListener::bind((ip, 0)).await.unwrap();
        let port = tcp.local_addr().unwrap().port();
        match tokio::net::UdpSocket::bind((ip, port)).await {
            Ok(udp) => return (tcp, udp),
            Err(error)
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::AddrInUse | std::io::ErrorKind::PermissionDenied
                ) => {}
            Err(error) => panic!("binding UDP port {port}: {error}"),
        }
    }
    panic!("no port was free for both TCP and UDP");
}

#[allow(unused_imports)]
pub use builder::{
    DnsRegistry, DnsSnapshotTask, build_dns_registry, build_dns_registry_for_runtime,
};
pub use parsed::{IpStrategy, ParsedDnsUrl};
#[cfg(all(test, unix))]
pub(crate) use proxy_runtime::ProxyRuntimeProvider;

#[cfg(test)]
mod wrapper_tests {
    use super::*;
    use crate::address::NetLocation;
    use crate::control::connection_notes::Phase;
    use crate::control::flows::FlowRegistry;
    use crate::resolver::{ResolveFuture, Resolver};
    use std::sync::Arc;

    #[derive(Debug)]
    struct Classifier;

    impl Resolver for Classifier {
        fn resolve_location(&self, _: &NetLocation) -> ResolveFuture {
            unreachable!()
        }

        fn is_private_name(&self, host: &str) -> std::io::Result<bool> {
            match host {
                "private.test" => Ok(true),
                "refused.test" => Err(std::io::ErrorKind::PermissionDenied.into()),
                _ => Ok(false),
            }
        }
    }

    #[tokio::test]
    async fn outer_resolver_wrappers_forward_private_name_classification() {
        let network = crate::network_tasks::NetworkLifetime::default();
        network
            .scope(async {
                let inner: Arc<dyn Resolver> = Arc::new(Classifier);
                let hosts = Arc::new(
                    serde_yaml::from_str::<StaticHosts>("private.test: 192.0.2.1").unwrap(),
                );
                let context = Arc::new(DnsContext::new(Default::default(), inner.clone()).unwrap());
                let notes = FlowRegistry::new(true).start_notes().unwrap();
                let wrappers: [(&str, Arc<dyn Resolver>); 6] = [
                    ("hosts", hosts::HostsResolver::wrap(hosts, inner.clone())),
                    (
                        "synthetic-address guard",
                        real_only(inner.clone(), Arc::from(["198.18.0.0/15".parse().unwrap()])),
                    ),
                    (
                        "fake DNS",
                        Arc::new(FakeDnsResolver::new(inner.clone(), context)),
                    ),
                    ("network", network::scoped(inner.clone())),
                    (
                        "connection notes",
                        crate::control::connection_notes::resolver(
                            &inner,
                            Some(&notes),
                            Phase::Dial,
                        ),
                    ),
                    (
                        "probe",
                        crate::control::probes::private_name_test_wrapper(inner.clone()),
                    ),
                ];
                for (name, resolver) in wrappers {
                    assert!(resolver.is_private_name("private.test").unwrap(), "{name}");
                    assert!(
                        !resolver.is_private_name("ordinary.test").unwrap(),
                        "{name}"
                    );
                    assert_eq!(
                        resolver.is_private_name("refused.test").unwrap_err().kind(),
                        std::io::ErrorKind::PermissionDenied,
                        "{name}"
                    );
                }
            })
            .await;
    }
}
