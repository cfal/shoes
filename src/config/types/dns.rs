//! DNS configuration types.

use serde::{Deserialize, Serialize};

use crate::config::types::rules::ClientChain;
use crate::dns::IpStrategy;
use crate::option_util::NoneOrSome;

const MAX_CACHE_MIN_TTL_SECS: u32 = 3600;

/// Default timeout for DNS resolution in seconds.
fn default_timeout_secs() -> u32 {
    5
}

/// Default connect timeout for DNS upstream connections in seconds.
fn default_connect_timeout_secs() -> u32 {
    5
}

/// Default number of retry attempts for custom DNS groups.
/// Lower than hickory's default to avoid turning transient failures into slow successes.
fn default_attempts() -> usize {
    1
}

/// Rejects explicit null; Serde defaults an omitted field to None.
fn deserialize_optional_u32<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<u32>, D::Error> {
    u32::deserialize(deserializer).map(Some)
}

/// A DNS server specification in config.
#[derive(Debug, Clone, Serialize)]
#[serde(untagged)]
#[allow(clippy::large_enum_variant)]
pub enum DnsServerSpec {
    /// Simple URL string: "system", "udp://8.8.8.8", etc.
    /// Must be IP-based (no hostnames). Cannot have bootstrap_url.
    Simple(String),
    /// Object with URL and optional client_chain, bootstrap_url, server_name, ip_strategy.
    WithOptions {
        url: String,
        client_chain: NoneOrSome<ClientChain>,
        /// Bootstrap resolver for hostname resolution.
        /// Can be a URL string (e.g., "udp://8.8.8.8") or a dns_group name.
        bootstrap_url: Option<String>,
        /// SNI server name override for TLS/HTTPS. Defaults to hostname from URL.
        server_name: Option<String>,
        /// IP lookup strategy for DNS resolution. Defaults to ipv4_then_ipv6.
        ip_strategy: IpStrategy,
        /// Timeout for DNS resolution in seconds. Defaults to 5. Set to 0 to disable.
        timeout_secs: u32,
        /// Timeout for establishing connections to DNS upstreams in seconds.
        /// Defaults to 5. Separate from timeout_secs which covers the full request.
        /// For plain `tcp://` upstreams, hickory also passes the request timeout
        /// into `connect_tcp`, so the runtime uses the shorter of that value and
        /// this connect timeout.
        connect_timeout_secs: u32,
        /// Number of retry attempts for failed queries. Defaults to 1.
        attempts: usize,
        /// Fixed OS/NSS lookup memoization window. System only; omitted or 0 disables it.
        #[serde(skip_serializing_if = "Option::is_none")]
        native_cache_secs: Option<u32>,
        /// Minimum lifetime for successful upstream answers. Upstream only; omitted or 0 disables it.
        #[serde(skip_serializing_if = "Option::is_none")]
        cache_min_ttl_secs: Option<u32>,
    },
}

impl<'de> Deserialize<'de> for DnsServerSpec {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Options {
            url: String,
            #[serde(default, alias = "client_chains")]
            client_chain: NoneOrSome<ClientChain>,
            #[serde(default)]
            bootstrap_url: Option<String>,
            #[serde(default)]
            server_name: Option<String>,
            #[serde(default)]
            ip_strategy: IpStrategy,
            #[serde(default = "default_timeout_secs")]
            timeout_secs: u32,
            #[serde(default = "default_connect_timeout_secs")]
            connect_timeout_secs: u32,
            #[serde(default = "default_attempts")]
            attempts: usize,
            #[serde(default, deserialize_with = "deserialize_optional_u32")]
            native_cache_secs: Option<u32>,
            #[serde(default, deserialize_with = "deserialize_optional_u32")]
            cache_min_ttl_secs: Option<u32>,
        }
        let value = serde_yaml::Value::deserialize(deserializer)?;
        if let serde_yaml::Value::String(url) = value {
            return Ok(Self::Simple(url));
        }
        let Options {
            url,
            client_chain,
            bootstrap_url,
            server_name,
            ip_strategy,
            timeout_secs,
            connect_timeout_secs,
            attempts,
            native_cache_secs,
            cache_min_ttl_secs,
        } = Options::deserialize(value).map_err(serde::de::Error::custom)?;
        Ok(Self::WithOptions {
            url,
            client_chain,
            bootstrap_url,
            server_name,
            ip_strategy,
            timeout_secs,
            connect_timeout_secs,
            attempts,
            native_cache_secs,
            cache_min_ttl_secs,
        })
    }
}

impl DnsServerSpec {
    /// Keeps omission distinct from an explicit zero for upstream-only validation.
    pub fn cache_min_ttl_secs(&self) -> Option<u32> {
        match self {
            Self::WithOptions {
                cache_min_ttl_secs, ..
            } => *cache_min_ttl_secs,
            Self::Simple(_) => None,
        }
    }

    /// Check if a string looks like a DNS URL (has known scheme) vs a group reference.
    fn is_url_string(s: &str) -> bool {
        s == "system" || s.contains("://")
    }

    /// Get the group name if this is a group reference.
    pub fn as_group_ref(&self) -> Option<&str> {
        if let Self::Simple(s) = self
            && !Self::is_url_string(s)
        {
            return Some(s);
        }
        None
    }

    /// Get the URL string from this spec.
    /// Panics if called on a group reference - use as_group_ref() to check first.
    pub fn url(&self) -> &str {
        match self {
            Self::Simple(s) => {
                debug_assert!(Self::is_url_string(s), "called url() on group reference");
                s
            }
            Self::WithOptions { url, .. } => url,
        }
    }

    /// Get the client_chain.
    pub fn client_chains(&self) -> &NoneOrSome<ClientChain> {
        static NONE: NoneOrSome<ClientChain> = NoneOrSome::None;
        if let Self::WithOptions { client_chain, .. } = self {
            client_chain
        } else {
            &NONE
        }
    }

    /// Get the bootstrap_url if present.
    pub fn bootstrap_url(&self) -> Option<&str> {
        if let Self::WithOptions { bootstrap_url, .. } = self {
            bootstrap_url.as_deref()
        } else {
            None
        }
    }

    /// Get the server_name override if present.
    pub fn server_name(&self) -> Option<&str> {
        if let Self::WithOptions { server_name, .. } = self {
            server_name.as_deref()
        } else {
            None
        }
    }

    /// Get the ip_strategy (defaults to Ipv4ThenIpv6 for Simple variant).
    pub fn ip_strategy(&self) -> IpStrategy {
        if let Self::WithOptions { ip_strategy, .. } = self {
            *ip_strategy
        } else {
            IpStrategy::default()
        }
    }

    /// Get the timeout in seconds (defaults to 5 for Simple variant).
    /// Returns 0 if timeout is disabled.
    pub fn timeout_secs(&self) -> u32 {
        if let Self::WithOptions { timeout_secs, .. } = self {
            *timeout_secs
        } else {
            default_timeout_secs()
        }
    }

    /// Get the connect timeout in seconds (defaults to 5 for Simple variant).
    pub fn connect_timeout_secs(&self) -> u32 {
        if let Self::WithOptions {
            connect_timeout_secs,
            ..
        } = self
        {
            *connect_timeout_secs
        } else {
            default_connect_timeout_secs()
        }
    }

    /// Get the number of retry attempts (defaults to 1 for Simple variant).
    pub fn attempts(&self) -> usize {
        if let Self::WithOptions { attempts, .. } = self {
            *attempts
        } else {
            default_attempts()
        }
    }

    /// Keeps omission distinct from an explicit zero for system-only validation.
    pub fn native_cache_secs(&self) -> Option<u32> {
        if let Self::WithOptions {
            native_cache_secs, ..
        } = self
        {
            *native_cache_secs
        } else {
            None
        }
    }
}

/// DNS group configuration.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct DnsConfigGroup {
    pub dns_group: String,
    #[serde(default, skip_serializing_if = "crate::dns::StaticHosts::is_empty")]
    pub hosts: crate::dns::StaticHosts,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fake_ip: Option<crate::dns::fake_ip::FakeIpConfig>,
    #[serde(alias = "dns_server")]
    pub dns_servers: NoneOrSome<DnsServerSpec>,
}

/// DNS configuration for servers.
/// The `servers` field can be a group name, inline specs, or None (underlying system resolver).
/// After validation, `servers` is mutated to a single group name reference.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct DnsConfig {
    #[serde(default, skip_serializing_if = "crate::dns::StaticHosts::is_empty")]
    pub hosts: crate::dns::StaticHosts,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fake_ip: Option<crate::dns::fake_ip::FakeIpConfig>,
    #[serde(default, alias = "server")]
    pub servers: NoneOrSome<DnsServerSpec>,
}

impl DnsConfig {
    /// Get the resolved group name after validation.
    /// Returns None if servers was None/Unspecified (use default system resolver).
    /// Panics if called before validation or if servers wasn't resolved properly.
    pub fn resolved_group(&self) -> Option<&str> {
        match &self.servers {
            NoneOrSome::Unspecified | NoneOrSome::None => None,
            NoneOrSome::One(spec) => Some(
                spec.as_group_ref()
                    .expect("DnsConfig.servers should be a single group name after validation"),
            ),
            NoneOrSome::Some(_) => {
                panic!("DnsConfig.servers should be a single group name after validation")
            }
        }
    }
}

/// A DNS server spec with all group references expanded.
/// Client chains contain actual ClientConfig objects, not group names.
#[derive(Debug, Clone)]
pub struct ExpandedDnsSpec {
    pub url: String,
    pub server_name: Option<String>,
    /// Client chains with all group refs resolved to configs.
    pub client_chains: Vec<crate::config::resolved::ResolvedClientChain>,
    /// Bootstrap resolver URL or group name. Groups are resolved at runtime.
    pub bootstrap_url: Option<String>,
    pub ip_strategy: IpStrategy,
    /// Timeout for DNS resolution in seconds. 0 means no timeout.
    pub timeout_secs: u32,
    /// Timeout for establishing connections to DNS upstreams in seconds.
    pub connect_timeout_secs: u32,
    /// Number of retry attempts for failed queries.
    pub attempts: usize,
    /// Fixed system lookup memoization window in seconds. 0 disables it.
    pub native_cache_secs: u32,
    /// Minimum lifetime for successful upstream answers in seconds. 0 disables it.
    pub cache_min_ttl_secs: u32,
}

impl ExpandedDnsSpec {
    pub(crate) fn validate_cache_min_ttl_secs(seconds: u32) -> std::io::Result<()> {
        if seconds > MAX_CACHE_MIN_TTL_SECS {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("cache_min_ttl_secs must not exceed {MAX_CACHE_MIN_TTL_SECS} seconds"),
            ));
        }
        Ok(())
    }
}

/// A DNS group with all specs expanded.
#[derive(Debug, Clone)]
pub struct ExpandedDnsGroup {
    pub name: String,
    pub hosts: crate::dns::StaticHosts,
    pub specs: Vec<ExpandedDnsSpec>,
    pub fake_ip: Option<crate::dns::fake_ip::FakeIpOptions>,
    pub use_default_resolver: bool,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn native_cache_defaults_and_explicit_values_round_trip() {
        for (yaml, expected) in [
            ("system", None),
            ("url: system", None),
            ("url: system\nnative_cache_secs: 0", Some(0)),
            ("url: system\nnative_cache_secs: 7", Some(7)),
            ("url: system\nnative_cache_secs: 4294967295", Some(u32::MAX)),
        ] {
            let spec: DnsServerSpec = serde_yaml::from_str(yaml).unwrap();
            assert_eq!(spec.native_cache_secs(), expected);
            let yaml = serde_yaml::to_string(&spec).unwrap();
            let json = serde_json::to_string(&spec).unwrap();
            assert_eq!(
                serde_yaml::from_str::<DnsServerSpec>(&yaml)
                    .unwrap()
                    .native_cache_secs(),
                expected
            );
            assert_eq!(
                serde_json::from_str::<DnsServerSpec>(&json)
                    .unwrap()
                    .native_cache_secs(),
                expected
            );
        }
    }

    #[test]
    fn native_cache_rejects_invalid_values_and_unknown_fields() {
        for value in [
            "-1",
            "1.5",
            "4294967296",
            "null",
            "true",
            "[]",
            "{}",
            "'60'",
        ] {
            let yaml = format!("url: system\nnative_cache_secs: {value}");
            assert!(
                serde_yaml::from_str::<DnsServerSpec>(&yaml).is_err(),
                "accepted {yaml}"
            );
        }
        for yaml in [
            "url: system\nnative_cache_sec: 0",
            "url: system\nnative_cache_secs: 0\nextra: true",
            "url: udp://192.0.2.1\nextra: true",
        ] {
            assert!(
                serde_yaml::from_str::<DnsServerSpec>(yaml).is_err(),
                "accepted {yaml}"
            );
        }
        assert!(
            serde_yaml::from_str::<DnsConfig>("servers: system\nnative_cache_secs: 0").is_err()
        );
    }

    #[test]
    fn cache_min_ttl_defaults_and_explicit_values_round_trip() {
        for (yaml, expected) in [
            ("udp://192.0.2.1", None),
            ("url: udp://192.0.2.1", None),
            ("url: udp://192.0.2.1\ncache_min_ttl_secs: 0", Some(0)),
            ("url: udp://192.0.2.1\ncache_min_ttl_secs: 3600", Some(3600)),
        ] {
            let spec: DnsServerSpec = serde_yaml::from_str(yaml).unwrap();
            assert_eq!(spec.cache_min_ttl_secs(), expected);
            let yaml = serde_yaml::to_string(&spec).unwrap();
            let json = serde_json::to_string(&spec).unwrap();
            assert_eq!(
                serde_yaml::from_str::<DnsServerSpec>(&yaml)
                    .unwrap()
                    .cache_min_ttl_secs(),
                expected
            );
            assert_eq!(
                serde_json::from_str::<DnsServerSpec>(&json)
                    .unwrap()
                    .cache_min_ttl_secs(),
                expected
            );
        }
    }

    #[test]
    fn test_dns_server_spec_simple() {
        let yaml = r#"system"#;
        let spec: DnsServerSpec = serde_yaml::from_str(yaml).unwrap();
        assert!(matches!(spec, DnsServerSpec::Simple(ref s) if s == "system"));
        assert_eq!(spec.url(), "system");
        assert!(spec.client_chains().is_empty());
    }

    #[test]
    fn test_dns_server_spec_url() {
        let yaml = r#"udp://8.8.8.8"#;
        let spec: DnsServerSpec = serde_yaml::from_str(yaml).unwrap();
        assert_eq!(spec.url(), "udp://8.8.8.8");
    }

    #[test]
    fn test_dns_server_spec_with_chain() {
        let yaml = r#"
url: https://1.1.1.1/dns-query
client_chain: my-proxy
"#;
        let spec: DnsServerSpec = serde_yaml::from_str(yaml).unwrap();
        assert_eq!(spec.url(), "https://1.1.1.1/dns-query");
        assert!(!spec.client_chains().is_empty());
        assert!(spec.bootstrap_url().is_none());
        assert!(spec.server_name().is_none());
    }

    #[test]
    fn test_dns_server_spec_with_bootstrap() {
        let yaml = r#"
url: tls://dns.google
bootstrap_url: udp://8.8.8.8
server_name: dns.google
"#;
        let spec: DnsServerSpec = serde_yaml::from_str(yaml).unwrap();
        assert_eq!(spec.url(), "tls://dns.google");
        assert!(spec.client_chains().is_empty());
        assert_eq!(spec.bootstrap_url(), Some("udp://8.8.8.8"));
        assert_eq!(spec.server_name(), Some("dns.google"));
    }

    #[test]
    fn test_dns_server_spec_with_bootstrap_group_ref() {
        let yaml = r#"
url: https://cloudflare-dns.com/dns-query
client_chain: privacy-proxy
bootstrap_url: fast-dns
"#;
        let spec: DnsServerSpec = serde_yaml::from_str(yaml).unwrap();
        assert_eq!(spec.url(), "https://cloudflare-dns.com/dns-query");
        assert!(!spec.client_chains().is_empty());
        assert_eq!(spec.bootstrap_url(), Some("fast-dns"));
    }

    #[test]
    fn test_dns_config_group() {
        let yaml = r#"
dns_group: my-dns
dns_servers:
  - system
  - udp://8.8.8.8
  - url: https://1.1.1.1/dns-query
    client_chain: proxy-group
"#;
        let group: DnsConfigGroup = serde_yaml::from_str(yaml).unwrap();
        assert_eq!(group.dns_group, "my-dns");
        let servers = group.dns_servers.into_vec();
        assert_eq!(servers.len(), 3);
    }

    #[test]
    fn test_dns_config_bare_group_name_rejected() {
        // Bare group names are not allowed - must use servers field
        let yaml = r#"my-dns-group"#;
        let result: Result<DnsConfig, _> = serde_yaml::from_str(yaml);
        assert!(result.is_err(), "bare group name should be rejected");
    }

    #[test]
    fn test_dns_config_with_servers() {
        let yaml = r#"
servers:
  - system
  - udp://8.8.8.8
"#;
        let config: DnsConfig = serde_yaml::from_str(yaml).unwrap();
        let servers = config.servers.into_vec();
        assert_eq!(servers.len(), 2);
    }

    #[test]
    fn test_dns_config_with_servers_group_ref() {
        // Group reference inside servers field is allowed
        let yaml = r#"
servers: my-dns-group
"#;
        let config: DnsConfig = serde_yaml::from_str(yaml).unwrap();
        let servers = config.servers.into_vec();
        assert_eq!(servers.len(), 1);
        assert!(servers[0].as_group_ref().is_some());
        assert_eq!(servers[0].as_group_ref(), Some("my-dns-group"));
    }

    #[test]
    fn test_dns_config_resolved_group() {
        // After validation, servers should be a single group name
        let config = DnsConfig {
            hosts: Default::default(),
            fake_ip: None,
            servers: NoneOrSome::One(DnsServerSpec::Simple("my-resolved-group".to_string())),
        };
        assert_eq!(config.resolved_group(), Some("my-resolved-group"));
    }

    #[test]
    fn test_dns_server_spec_group_ref() {
        // Group reference (no URL scheme)
        let yaml = r#"base-dns"#;
        let spec: DnsServerSpec = serde_yaml::from_str(yaml).unwrap();
        assert!(spec.as_group_ref().is_some());
        assert_eq!(spec.as_group_ref(), Some("base-dns"));
    }

    #[test]
    fn test_dns_server_spec_url_not_group_ref() {
        // URLs should not be detected as group refs
        for url in [
            "system",
            "udp://8.8.8.8",
            "tcp://1.1.1.1",
            "tls://dns.google",
            "https://cloudflare.com/dns-query",
            "h3://cloudflare.com/dns-query",
        ] {
            let spec = DnsServerSpec::Simple(url.to_string());
            assert!(
                !spec.as_group_ref().is_some(),
                "{} should not be a group ref",
                url
            );
            assert!(spec.as_group_ref().is_none());
        }
    }

    #[test]
    fn test_dns_server_spec_with_options_not_group_ref() {
        // WithOptions is never a group ref
        let spec = DnsServerSpec::WithOptions {
            url: "tls://dns.google".to_string(),
            client_chain: NoneOrSome::None,
            bootstrap_url: None,
            server_name: None,
            ip_strategy: IpStrategy::default(),
            timeout_secs: default_timeout_secs(),
            connect_timeout_secs: default_connect_timeout_secs(),
            attempts: default_attempts(),
            native_cache_secs: None,
            cache_min_ttl_secs: None,
        };
        assert!(!spec.as_group_ref().is_some());
        assert!(spec.as_group_ref().is_none());
    }

    #[test]
    fn test_dns_group_with_composition() {
        let yaml = r#"
dns_group: full-dns
dns_servers:
  - base-dns
  - fast-dns
  - tls://1.1.1.1
"#;
        let group: DnsConfigGroup = serde_yaml::from_str(yaml).unwrap();
        assert_eq!(group.dns_group, "full-dns");
        let servers = group.dns_servers.into_vec();
        assert_eq!(servers.len(), 3);
        assert!(servers[0].as_group_ref().is_some());
        assert_eq!(servers[0].as_group_ref(), Some("base-dns"));
        assert!(servers[1].as_group_ref().is_some());
        assert_eq!(servers[1].as_group_ref(), Some("fast-dns"));
        assert!(!servers[2].as_group_ref().is_some());
    }

    #[test]
    fn test_dns_server_spec_attempts_default() {
        let yaml = r#"udp://8.8.8.8"#;
        let spec: DnsServerSpec = serde_yaml::from_str(yaml).unwrap();
        assert_eq!(spec.attempts(), 1);
    }

    #[test]
    fn test_dns_server_spec_attempts_custom() {
        let yaml = r#"
url: tls://8.8.8.8
server_name: dns.google
attempts: 3
"#;
        let spec: DnsServerSpec = serde_yaml::from_str(yaml).unwrap();
        assert_eq!(spec.attempts(), 3);
    }

    #[test]
    fn test_dns_server_spec_connect_timeout_default() {
        let yaml = r#"udp://8.8.8.8"#;
        let spec: DnsServerSpec = serde_yaml::from_str(yaml).unwrap();
        assert_eq!(spec.connect_timeout_secs(), 5);
    }

    #[test]
    fn test_dns_server_spec_connect_timeout_custom() {
        let yaml = r#"
url: tls://8.8.8.8
connect_timeout_secs: 2
"#;
        let spec: DnsServerSpec = serde_yaml::from_str(yaml).unwrap();
        assert_eq!(spec.connect_timeout_secs(), 2);
    }

    #[test]
    fn test_dns_server_spec_timeout_secs_default() {
        let yaml = r#"udp://8.8.8.8"#;
        let spec: DnsServerSpec = serde_yaml::from_str(yaml).unwrap();
        assert_eq!(spec.timeout_secs(), 5);
    }

    #[test]
    fn test_dns_server_spec_full_options() {
        let yaml = r#"
url: https://1.1.1.1/dns-query
server_name: cloudflare-dns.com
timeout_secs: 3
connect_timeout_secs: 1
attempts: 1
ip_strategy: ipv4_only
"#;
        let spec: DnsServerSpec = serde_yaml::from_str(yaml).unwrap();
        assert_eq!(spec.timeout_secs(), 3);
        assert_eq!(spec.connect_timeout_secs(), 1);
        assert_eq!(spec.attempts(), 1);
        assert_eq!(spec.ip_strategy(), IpStrategy::Ipv4Only);
        assert_eq!(spec.server_name(), Some("cloudflare-dns.com"));
    }
}
