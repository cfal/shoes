//! Server configuration types.

use std::{collections::HashMap, net::SocketAddr};

use serde::{Deserialize, Serialize};

use crate::address::NetLocation;
use crate::option_util::{NoneOrSome, OneOrSome};

use super::common::{
    default_reality_server_short_ids, default_reality_time_diff, default_true, is_false,
};
use super::dns::DnsConfig;
use super::path_permissions::{PathPermissions, Principal};
use super::rules::{ClientChainHop, RuleConfig};
use super::selection::ConfigSelection;
use super::shadowsocks::ShadowsocksConfig;
use super::transport::{BindLocation, ServerQuicConfig, TcpConfig, Transport};

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct MasqueUserConfig {
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub name: String,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::option_util::deserialize_credential"
    )]
    pub username: Option<String>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::option_util::deserialize_credential"
    )]
    pub password: Option<String>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::option_util::deserialize_credential"
    )]
    pub bearer_token: Option<String>,
}

impl std::fmt::Debug for MasqueUserConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MasqueUserConfig")
            .field("name", &self.name)
            .field("username", &self.username)
            .field("password", &"<redacted>")
            .field("bearer_token", &"<redacted>")
            .finish()
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct MasqueServerConfig {
    #[serde(default, skip_serializing_if = "NoneOrSome::is_unspecified")]
    pub users: NoneOrSome<MasqueUserConfig>,
    #[serde(default = "default_true")]
    pub connect_udp: bool,
    #[serde(default = "default_true")]
    pub connect_tcp: bool,
    #[serde(default)]
    pub connect_ip: bool,
    #[serde(default, skip_serializing_if = "NoneOrSome::is_unspecified")]
    pub ip_pool: NoneOrSome<String>,
    #[serde(default, skip_serializing_if = "NoneOrSome::is_unspecified")]
    pub routes: NoneOrSome<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mtu: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resource_limits: Option<crate::config::tun::TunResourceLimits>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub udp_path_prefix: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tcp_path_prefix: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ip_path_prefix: Option<String>,
}

/// AnyTLS user configuration
#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AnyTlsUserConfig {
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub name: String,
    #[serde(deserialize_with = "crate::option_util::deserialize_credential")]
    pub password: String,
}

impl std::fmt::Debug for AnyTlsUserConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AnyTlsUserConfig")
            .field("name", &self.name)
            .field("password", &"<redacted>")
            .finish_non_exhaustive()
    }
}

fn deserialize_users<'de, D, T>(deserializer: D) -> Result<OneOrSome<T>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de>,
{
    use serde::de::Error;
    let value = serde_yaml::Value::deserialize(deserializer)?;
    // A misplaced password must not appear in a struct type error.
    if !value.is_mapping()
        && !value
            .as_sequence()
            .is_some_and(|users| users.iter().all(serde_yaml::Value::is_mapping))
    {
        return Err(D::Error::custom(
            "expected a mapping or a list of mappings for users",
        ));
    }
    OneOrSome::deserialize(value).map_err(D::Error::custom)
}

/// NaiveProxy user configuration
#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct NaiveUserConfig {
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub name: String,
    #[serde(deserialize_with = "crate::option_util::deserialize_credential")]
    pub username: String,
    #[serde(deserialize_with = "crate::option_util::deserialize_credential")]
    pub password: String,
}

impl std::fmt::Debug for NaiveUserConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NaiveUserConfig")
            .field("name", &self.name)
            .field("username", &self.username)
            .field("password", &"<redacted>")
            .finish_non_exhaustive()
    }
}

/// NaiveProxy fallback configuration for probe resistance
///
/// Must be an absolute path to a directory to serve static files from.
/// External server fallback (http/https URLs) is no longer supported.
#[derive(Debug, Clone)]
pub struct NaiveFallbackConfig(pub std::path::PathBuf);

impl<'de> serde::Deserialize<'de> for NaiveFallbackConfig {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        use serde::de::Error;

        let s = String::deserialize(deserializer)?;
        if s.starts_with('/') {
            Ok(NaiveFallbackConfig(std::path::PathBuf::from(s)))
        } else {
            Err(Error::custom(
                "Fallback must be an absolute path (starting with '/')",
            ))
        }
    }
}

impl serde::Serialize for NaiveFallbackConfig {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        serializer.serialize_str(&self.0.display().to_string())
    }
}

/// Custom serializer for ServerProxyConfig::Shadowsocks - flattens config fields
fn serialize_shadowsocks_server<S>(
    config: &ShadowsocksConfig,
    udp_enabled: &bool,
    serializer: S,
) -> Result<S::Ok, S::Error>
where
    S: serde::Serializer,
{
    use serde::ser::SerializeStruct;

    let mut state = serializer.serialize_struct("Shadowsocks", 3)?;
    config.serialize_fields(&mut state)?;
    state.serialize_field("udp_enabled", udp_enabled)?;
    state.end()
}

pub fn direct_allow_rule() -> NoneOrSome<ConfigSelection<RuleConfig>> {
    NoneOrSome::One(ConfigSelection::Config(RuleConfig::default()))
}

#[derive(Debug, Clone, Serialize)]
pub struct ServerRecord<P, R, D, I = Principal> {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub sniff: bool,
    #[serde(flatten)]
    pub bind_location: BindLocation,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub path_permissions: Option<PathPermissions<I>>,
    pub protocol: P,
    #[serde(
        alias = "transport",
        default,
        skip_serializing_if = "Transport::is_default"
    )]
    pub transport: Transport,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tcp_settings: Option<TcpConfig>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quic_settings: Option<ServerQuicConfig>,
    #[serde(
        alias = "rule",
        default = "direct_allow_rule",
        skip_serializing_if = "NoneOrSome::is_unspecified"
    )]
    pub rules: NoneOrSome<R>,
    /// DNS configuration for this server (optional).
    /// Can reference a dns_group by name or specify inline DNS servers.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dns: Option<D>,
}

pub type ServerConfig = ServerRecord<ServerProxyConfig, ConfigSelection<RuleConfig>, DnsConfig>;

impl ServerConfig {
    pub(crate) fn check_permission_context(
        bind: &BindLocation,
        transport: &Transport,
        protocol: &ServerProxyConfig,
    ) -> std::io::Result<()> {
        if cfg!(unix)
            && *transport == Transport::Tcp
            && !matches!(protocol, ServerProxyConfig::Wireguard(_))
            && let BindLocation::Path(path) = bind
            && path.file_name().is_some()
            && !path.as_os_str().as_encoded_bytes().contains(&0)
        {
            return Ok(());
        }
        Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "path_permissions requires a Unix stream server path",
        ))
    }
}

impl<'de> serde::de::Deserialize<'de> for ServerConfig {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::de::Deserializer<'de>,
    {
        use serde::de::Error;

        let value = serde_yaml::Value::deserialize(deserializer)?;
        let map = value
            .as_mapping()
            .ok_or_else(|| Error::custom("ServerConfig must be a YAML mapping"))?;

        const VALID_FIELDS: &[&str] = &[
            "name",
            "address",
            "addresses",
            "path", // BindLocation (flattened)
            "path_permissions",
            "protocol",
            "transport",
            "tcp_settings",
            "quic_settings",
            "rules",
            "rule",
            "dns",
            "sniff",
        ];

        // Check for unknown fields
        for key in map.keys() {
            // `as_str` would accept a tagged key, which the lookups below do not find.
            let serde_yaml::Value::String(key_str) = key else {
                return Err(Error::custom("expected a string server field"));
            };
            if !VALID_FIELDS.contains(&key_str.as_str()) {
                return Err(Error::custom(format!(
                    "unknown field `{}` in server config. Expected one of: {}",
                    key_str,
                    VALID_FIELDS.join(", ")
                )));
            }
        }

        let protocol: ServerProxyConfig = map
            .get("protocol")
            .ok_or_else(|| Error::custom("missing 'protocol' field in server config"))
            .and_then(|v| {
                serde_yaml::from_value(v.clone())
                    .map_err(|e| Error::custom(format!("invalid protocol: {e}")))
            })?;
        let is_wireguard = matches!(protocol, ServerProxyConfig::Wireguard(_));
        if is_wireguard
            && ["address", "addresses", "path"]
                .into_iter()
                .filter(|field| map.contains_key(*field))
                .count()
                > 1
        {
            return Err(Error::custom(
                "WireGuard server must specify only one of address, addresses, or path",
            ));
        }

        // Parse bind_location (flattened - either address or path)
        let bind_location = if let Some(v) = map.get("address").or_else(|| map.get("addresses")) {
            if is_wireguard {
                // Checks literal syntax before range parsing can collapse duplicate ports.
                let _: OneOrSome<SocketAddr> = serde_yaml::from_value(v.clone()).map_err(|_| {
                    Error::custom("WireGuard server requires one literal UDP socket address")
                })?;
            }
            serde_yaml::from_value(v.clone())
                .map(BindLocation::Address)
                .map_err(|e| Error::custom(format!("invalid address: {e}")))?
        } else if let Some(v) = map.get("path") {
            serde_yaml::from_value(v.clone())
                .map(BindLocation::Path)
                .map_err(|e| Error::custom(format!("invalid path: {e}")))?
        } else if is_wireguard {
            BindLocation::Unspecified {}
        } else {
            return Err(Error::custom(
                "server config must have 'address', 'addresses', or 'path' field",
            ));
        };

        // Parse transport (optional, default)
        let transport: Transport = map
            .get("transport")
            .map(|v| serde_yaml::from_value(v.clone()))
            .transpose()
            .map_err(|e| Error::custom(format!("invalid transport: {e}")))?
            .unwrap_or_else(|| {
                if is_wireguard {
                    Transport::Udp
                } else {
                    Transport::default()
                }
            });

        let path_permissions = if let Some(value) = map.get("path_permissions") {
            Self::check_permission_context(&bind_location, &transport, &protocol)
                .map_err(Error::custom)?;
            match value.as_mapping() {
                None => return Err(Error::custom("path_permissions must be a mapping")),
                Some(fields) if fields.is_empty() => None,
                Some(_) => Some(
                    serde_yaml::from_value(value.clone())
                        .map_err(|e| Error::custom(format!("invalid path_permissions: {e}")))?,
                ),
            }
        } else {
            None
        };

        // Parse tcp_settings (optional, skip if null)
        let tcp_settings: Option<TcpConfig> = map
            .get("tcp_settings")
            .filter(|v| !v.is_null())
            .map(|v| serde_yaml::from_value(v.clone()))
            .transpose()
            .map_err(|e| Error::custom(format!("invalid tcp_settings: {e}")))?;

        // Parse quic_settings (optional, skip if null)
        let quic_settings: Option<ServerQuicConfig> = map
            .get("quic_settings")
            .filter(|v| !v.is_null())
            .map(|v| serde_yaml::from_value(v.clone()))
            .transpose()
            .map_err(|e| Error::custom(format!("invalid quic_settings: {e}")))?;

        // Parse rules (optional, with alias "rule", default to direct_allow_rule, skip if null)
        let rules: NoneOrSome<ConfigSelection<RuleConfig>> = map
            .get("rules")
            .or_else(|| map.get("rule"))
            .filter(|v| !v.is_null())
            .map(|v| serde_yaml::from_value(v.clone()))
            .transpose()
            .map_err(|e| Error::custom(format!("invalid rules: {e}")))?
            .unwrap_or_else(|| {
                if is_wireguard {
                    NoneOrSome::None
                } else {
                    direct_allow_rule()
                }
            });

        // Parse dns (optional)
        let dns: Option<DnsConfig> = map
            .get("dns")
            .filter(|v| !v.is_null())
            .map(|v| serde_yaml::from_value(v.clone()))
            .transpose()
            .map_err(|e| Error::custom(format!("invalid dns: {e}")))?;

        let sniff = map
            .get("sniff")
            .map(|v| serde_yaml::from_value(v.clone()))
            .transpose()
            .map_err(|e| Error::custom(format!("invalid sniff: {e}")))?
            .unwrap_or(false);

        Ok(ServerConfig {
            name: map
                .get("name")
                .map(|v| serde_yaml::from_value(v.clone()))
                .transpose()
                .map_err(Error::custom)?,
            sniff,
            bind_location,
            path_permissions,
            protocol,
            transport,
            tcp_settings,
            quic_settings,
            rules,
            dns,
        })
    }
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RealityServerConfig {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "crate::option_util::deserialize_credential")]
    pub mldsa65_seed: Option<String>,
    /// X25519 private key (32 bytes, base64url encoded)
    #[serde(deserialize_with = "crate::option_util::deserialize_credential")]
    pub private_key: String,

    /// List of valid short IDs (hex strings, 0-16 chars each)
    #[serde(alias = "short_id", default = "default_reality_server_short_ids")]
    #[serde(deserialize_with = "crate::option_util::deserialize_credential")]
    pub short_ids: OneOrSome<String>,

    /// Fallback destination (e.g., "example.com:443")
    pub dest: NetLocation,

    /// Maximum timestamp difference in milliseconds (optional)
    #[serde(default = "default_reality_time_diff")]
    pub max_time_diff: Option<u64>,

    /// Minimum client version [major, minor, patch] (optional)
    #[serde(default)]
    pub min_client_version: Option<[u8; 3]>,

    /// Maximum client version [major, minor, patch] (optional)
    #[serde(default)]
    pub max_client_version: Option<[u8; 3]>,

    /// TLS 1.3 cipher suites to support (optional)
    /// Valid values: "TLS_AES_128_GCM_SHA256", "TLS_AES_256_GCM_SHA384", "TLS_CHACHA20_POLY1305_SHA256"
    /// If empty or not specified, the default set is used.
    #[serde(alias = "cipher_suite", default)]
    pub cipher_suites: NoneOrSome<crate::reality::CipherSuite>,

    /// Enable XTLS-Vision protocol for TLS-in-TLS optimization.
    /// When enabled, the inner protocol MUST be VLESS.
    /// Vision detects TLS-in-TLS scenarios and switches to Direct mode for zero-copy performance.
    /// Reality provides censorship resistance while Vision provides performance optimization.
    #[serde(default)]
    pub vision: bool,
    /// Inner protocol (VLESS, Trojan, etc.)
    pub protocol: ServerProxyConfig,

    /// Client chain for connecting to dest server (for fallback connections).
    /// If not specified, connects directly to dest.
    #[serde(default)]
    pub dest_client_chain: NoneOrSome<ClientChainHop>,

    /// Override rules
    #[serde(alias = "override_rule", default)]
    pub override_rules: NoneOrSome<ConfigSelection<RuleConfig>>,
}

impl std::fmt::Debug for RealityServerConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RealityServerConfig")
            .field("dest", &self.dest)
            .field("vision", &self.vision)
            .field("mldsa65_seed", &"<redacted>")
            .field("private_key", &"<redacted>")
            .field("short_ids", &"<redacted>")
            .finish_non_exhaustive()
    }
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(bound(deserialize = "P: Deserialize<'de>, R: Deserialize<'de>"))]
#[serde(deny_unknown_fields)]
pub struct TlsServerRecord<P, R> {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub certificate_source: Option<String>,
    #[serde(skip)]
    pub certificate_binding: Option<std::sync::Arc<crate::certificates::Source>>,
    #[serde(
        default,
        skip_serializing_if = "super::tls::TlsKeyExchangeGroups::is_default"
    )]
    pub key_exchange_groups: super::tls::TlsKeyExchangeGroups,
    #[serde(default)]
    #[serde(deserialize_with = "crate::option_util::deserialize_credential")]
    pub cert: String,
    #[serde(default)]
    #[serde(deserialize_with = "crate::option_util::deserialize_credential")]
    pub key: String,
    #[serde(alias = "alpn_protocol", default)]
    pub alpn_protocols: NoneOrSome<String>,

    // trusted CA certs that client certs must chain to.
    // note that if a client cert chains back to a cert in this field,
    // it is validated even if the leaf certificate is not in `client_fingerprints`
    // below.
    #[serde(alias = "client_ca_cert", default)]
    #[serde(deserialize_with = "crate::option_util::deserialize_credential")]
    pub client_ca_certs: NoneOrSome<String>,

    // sha256 fingerprint of allowed client certificates
    //
    // To generate a new ECDSA client certificate:
    // 1. Generate private key with P-256 curve:
    //    openssl ecparam -genkey -name prime256v1 -out client.key
    // 2. Create self-signed certificate:
    //    openssl req -new -x509 -nodes -key client.key -out client.crt -days 365 -subj "/CN=Client"
    //
    // Get the certificate's SHA256 fingerprint:
    //    openssl x509 -in client.crt -noout -fingerprint -sha256
    //
    // Each generated key pair will be unique. Multiple fingerprints can be specified
    // to allow multiple client certificates.
    #[serde(alias = "client_fingerprint", default)]
    #[serde(deserialize_with = "crate::option_util::deserialize_credential")]
    pub client_fingerprints: NoneOrSome<String>,

    /// Enable XTLS-Vision protocol for TLS-in-TLS optimization.
    /// When enabled, the inner protocol MUST be VLESS.
    /// Vision detects TLS-in-TLS scenarios and switches to Direct mode for zero-copy performance.
    /// Requires TLS 1.3.
    #[serde(default)]
    pub vision: bool,
    pub protocol: P,

    #[serde(alias = "override_rule", default)]
    pub override_rules: NoneOrSome<R>,
}

impl<P, R> std::fmt::Debug for TlsServerRecord<P, R> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TlsServerRecord")
            .field("vision", &self.vision)
            .field("alpn_protocols", &self.alpn_protocols)
            .field("key", &"<redacted>")
            .field("cert", &"<redacted>")
            .finish_non_exhaustive()
    }
}

pub type TlsServerConfig = TlsServerRecord<ServerProxyConfig, ConfigSelection<RuleConfig>>;

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
#[serde(bound(deserialize = "P: Deserialize<'de>, R: Deserialize<'de>, H: Deserialize<'de>"))]
pub struct ShadowTlsServerRecord<P, R, H> {
    #[serde(deserialize_with = "crate::option_util::deserialize_credential")]
    pub password: String,
    pub handshake: H,
    pub protocol: P,
    #[serde(alias = "override_rule", default)]
    pub override_rules: NoneOrSome<R>,
}

impl<P, R, H> std::fmt::Debug for ShadowTlsServerRecord<P, R, H> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ShadowTlsServerRecord")
            .field("password", &"<redacted>")
            .finish_non_exhaustive()
    }
}

pub type ShadowTlsServerConfig = ShadowTlsServerRecord<
    ServerProxyConfig,
    ConfigSelection<RuleConfig>,
    ShadowTlsServerHandshakeConfig,
>;

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ShadowTlsLocalHandshake {
    #[serde(deserialize_with = "crate::option_util::deserialize_credential")]
    pub cert: String,
    #[serde(deserialize_with = "crate::option_util::deserialize_credential")]
    pub key: String,
    #[serde(
        alias = "alpn_protocol",
        default,
        skip_serializing_if = "NoneOrSome::is_unspecified"
    )]
    pub alpn_protocols: NoneOrSome<String>,
    #[serde(
        alias = "client_ca_cert",
        default,
        skip_serializing_if = "NoneOrSome::is_unspecified"
    )]
    #[serde(deserialize_with = "crate::option_util::deserialize_credential")]
    pub client_ca_certs: NoneOrSome<String>,
    #[serde(
        alias = "client_fingerprint",
        default,
        skip_serializing_if = "NoneOrSome::is_unspecified"
    )]
    #[serde(deserialize_with = "crate::option_util::deserialize_credential")]
    pub client_fingerprints: NoneOrSome<String>,
}

impl std::fmt::Debug for ShadowTlsLocalHandshake {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ShadowTlsLocalHandshake")
            .field("alpn_protocols", &self.alpn_protocols)
            .field("key", &"<redacted>")
            .field("cert", &"<redacted>")
            .finish_non_exhaustive()
    }
}

#[derive(Debug, Clone)]
pub struct ShadowTlsRemoteHandshakeRecord<H> {
    pub address: NetLocation,
    /// Ordered chain of proxy hops for reaching the remote handshake server.
    /// Guaranteed to be non-empty - if not specified, defaults to a single direct hop.
    pub client_chain: OneOrSome<H>,
}

pub type ShadowTlsRemoteHandshake = ShadowTlsRemoteHandshakeRecord<ClientChainHop>;

impl<'de> Deserialize<'de> for ShadowTlsRemoteHandshake {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct ShadowTlsRemoteHandshakeTemp {
            address: NetLocation,
            #[serde(default)]
            client_chain: NoneOrSome<ClientChainHop>,
        }

        let temp = ShadowTlsRemoteHandshakeTemp::deserialize(deserializer)?;

        let client_chain = match temp.client_chain {
            NoneOrSome::One(hop) => OneOrSome::One(hop),
            NoneOrSome::Some(hops) if !hops.is_empty() => {
                OneOrSome::try_from(hops).map_err(serde::de::Error::custom)?
            }
            _ => super::rules::ClientChain::default().hops,
        };

        Ok(ShadowTlsRemoteHandshake {
            address: temp.address,
            client_chain,
        })
    }
}

impl<H: Serialize> Serialize for ShadowTlsRemoteHandshakeRecord<H> {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        use serde::ser::SerializeMap;

        let mut map = serializer.serialize_map(Some(2))?;
        map.serialize_entry("address", &self.address)?;
        map.serialize_entry("client_chain", &self.client_chain)?;
        map.end()
    }
}

#[derive(Debug, Clone)]
#[allow(clippy::large_enum_variant)]
pub enum ShadowTlsServerHandshakeConfig {
    // Do the handshake locally with the provided TLS config.
    // This does not require a remote server, but for most clients,
    // the provided certificate must be signed by a trusted CA.
    Local(ShadowTlsLocalHandshake),
    Remote(ShadowTlsRemoteHandshake),
}

impl<'de> serde::de::Deserialize<'de> for ShadowTlsServerHandshakeConfig {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::de::Deserializer<'de>,
    {
        use serde::de::Error;
        use serde_yaml::Value;

        // First deserialize to a generic Value to inspect the structure
        let value = Value::deserialize(deserializer)?;

        // Check if it's a mapping (as it should be)
        let map = value.as_mapping().ok_or_else(|| {
            Error::custom("Expected a YAML mapping for ShadowTLS handshake config")
        })?;

        // Look for discriminating fields
        let has_cert = map.contains_key(Value::String("cert".to_string()));
        let has_key = map.contains_key(Value::String("key".to_string()));
        let has_address = map.contains_key(Value::String("address".to_string()));

        if has_cert || has_key {
            // This is a Local handshake config
            let handshake: ShadowTlsLocalHandshake =
                serde_yaml::from_value(value).map_err(|e| {
                    Error::custom(format!(
                        "Failed to parse local ShadowTLS handshake config: {e}. \
                    Local handshake requires 'cert' and 'key' fields, with optional \
                    'alpn_protocols', 'client_ca_certs', and 'client_fingerprints'"
                    ))
                })?;

            Ok(ShadowTlsServerHandshakeConfig::Local(handshake))
        } else if has_address {
            // This is a Remote handshake config
            let handshake: ShadowTlsRemoteHandshake =
                serde_yaml::from_value(value).map_err(|e| {
                    Error::custom(format!(
                        "Failed to parse remote ShadowTLS handshake config: {e}. \
                    Remote handshake requires 'address' field, with optional 'client_chain'"
                    ))
                })?;

            Ok(ShadowTlsServerHandshakeConfig::Remote(handshake))
        } else {
            // Provide a helpful error message
            let found_fields: Vec<String> = map
                .keys()
                .filter_map(|k| k.as_str().map(|s| s.to_string()))
                .collect();

            Err(Error::custom(format!(
                "Unable to determine ShadowTLS handshake type. Found fields: {found_fields:?}. Expected one of:\n\
                - Local handshake: must have 'cert' and 'key' fields\n\
                - Remote handshake: must have 'address' field"
            )))
        }
    }
}

impl serde::ser::Serialize for ShadowTlsServerHandshakeConfig {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::ser::Serializer,
    {
        match self {
            ShadowTlsServerHandshakeConfig::Local(handshake) => handshake.serialize(serializer),
            ShadowTlsServerHandshakeConfig::Remote(handshake) => handshake.serialize(serializer),
        }
    }
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(bound(deserialize = "P: Deserialize<'de>, R: Deserialize<'de>"))]
#[serde(deny_unknown_fields)]
pub struct WebsocketServerRecord<P, R> {
    #[serde(default)]
    pub matching_path: Option<String>,
    #[serde(default)]
    #[serde(deserialize_with = "crate::option_util::deserialize_credential")]
    pub matching_headers: Option<HashMap<String, String>>,
    #[serde(default, skip_serializing_if = "crate::websocket::is_zero")]
    pub max_early_data: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub early_data_header_name: Option<String>,
    pub protocol: P,
    #[serde(default)]
    pub ping_type: WebsocketPingType,

    #[serde(alias = "override_rule", default)]
    pub override_rules: NoneOrSome<R>,
}

impl<P, R> std::fmt::Debug for WebsocketServerRecord<P, R> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WebsocketServerRecord")
            .field("matching_path", &self.matching_path)
            .field("ping_type", &self.ping_type)
            .field("matching_headers", &"<redacted>")
            .finish_non_exhaustive()
    }
}

pub type WebsocketServerConfig =
    WebsocketServerRecord<ServerProxyConfig, ConfigSelection<RuleConfig>>;

#[derive(Default, Debug, Clone, Deserialize, Serialize, PartialEq)]
#[serde(rename_all = "lowercase")]
pub enum WebsocketPingType {
    Disabled,
    // Ping frames are better if the websocket (or a proxy) requires it to stop from timing
    // out because it causes the remote end to write a pong, which could prevent the connection
    // from timing out.
    // However, some clients (e.g. Quantumult-X) can't handle ping frames and disconnects when
    // one is received, so empty frames can be better for compatibility.
    #[serde(alias = "ping", alias = "ping-frame")]
    #[default]
    PingFrame,
    #[serde(alias = "empty", alias = "empty-frame")]
    EmptyFrame,
}

impl WebsocketPingType {
    pub fn is_default(&self) -> bool {
        matches!(self, WebsocketPingType::PingFrame)
    }
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(tag = "type", rename_all = "lowercase", deny_unknown_fields)]
pub enum ServerProxyConfig {
    #[serde(rename = "sudoku_mask")]
    SudokuMask(crate::sudoku_mask::SudokuMaskConfig<ServerProxyConfig>),
    Masque(Box<MasqueServerConfig>),
    Wireguard(Box<super::wireguard::WireguardServerConfig>),
    #[serde(alias = "splithttp")]
    Xhttp(super::xhttp::XhttpServerConfig),
    Http {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        #[serde(deserialize_with = "crate::option_util::deserialize_credential")]
        username: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        #[serde(deserialize_with = "crate::option_util::deserialize_credential")]
        password: Option<String>,
    },
    #[serde(alias = "socks5")]
    Socks {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        #[serde(deserialize_with = "crate::option_util::deserialize_credential")]
        username: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        #[serde(deserialize_with = "crate::option_util::deserialize_credential")]
        password: Option<String>,
        /// Enable UDP functionality (UDP ASSOCIATE and UDP-over-TCP).
        /// When false (default), UDP ASSOCIATE returns "command not supported".
        #[serde(default = "default_true")]
        udp_enabled: bool,
    },
    #[serde(
        alias = "ss",
        deserialize_with = "super::shadowsocks::deserialize_shared",
        serialize_with = "serialize_shadowsocks_server"
    )]
    Shadowsocks {
        config: ShadowsocksConfig,
        #[serde(default = "default_true")]
        udp_enabled: bool,
    },
    Snell {
        cipher: String,
        #[serde(deserialize_with = "crate::option_util::deserialize_credential")]
        password: String,
        #[serde(default = "default_true")]
        udp_enabled: bool,
    },
    Vless {
        #[serde(deserialize_with = "crate::option_util::deserialize_credential")]
        user_id: String,
        #[serde(
            default,
            skip_serializing_if = "super::vless::VlessEncryptionSetting::is_disabled"
        )]
        decryption: super::vless::VlessEncryptionSetting,
        #[serde(
            default,
            rename = "encryption",
            skip_serializing,
            deserialize_with = "super::vless::reject_server_encryption"
        )]
        _invalid_encryption: (),
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        vision: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        encryption_limits: Option<super::vless::VlessEncryptionLimits>,
        #[serde(default = "default_true")]
        udp_enabled: bool,
        /// Fallback destination for failed authentication (optional)
        /// When set, failed auth attempts are proxied here instead of rejected
        #[serde(default, skip_serializing_if = "Option::is_none")]
        fallback: Option<NetLocation>,
    },
    Trojan {
        #[serde(deserialize_with = "crate::option_util::deserialize_credential")]
        password: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        shadowsocks: Option<ShadowsocksConfig>,
    },
    Tls {
        #[serde(default)]
        tls_targets: HashMap<String, TlsServerConfig>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        default_tls_target: Option<Box<TlsServerConfig>>,
        #[serde(default)]
        shadowtls_targets: HashMap<String, ShadowTlsServerConfig>,
        #[serde(default)]
        reality_targets: HashMap<String, RealityServerConfig>,

        #[serde(default, skip_serializing_if = "Option::is_none")]
        tls_buffer_size: Option<usize>,
    },
    Vmess {
        cipher: String,
        #[serde(deserialize_with = "crate::option_util::deserialize_credential")]
        user_id: String,
        #[serde(default = "default_true")]
        udp_enabled: bool,
    },
    /// AnyTLS inner protocol handler
    /// Used as inner protocol within TLS/Reality/etc.
    Anytls {
        #[serde(alias = "user", deserialize_with = "deserialize_users")]
        users: OneOrSome<AnyTlsUserConfig>,
        #[serde(alias = "padding")]
        padding_scheme: Option<Vec<String>>,
        #[serde(default = "default_true")]
        udp_enabled: bool,
        /// Fallback destination for failed authentication (optional)
        /// When set, failed auth attempts are proxied here instead of rejected
        #[serde(default, skip_serializing_if = "Option::is_none")]
        fallback: Option<NetLocation>,
    },
    #[serde(alias = "ws")]
    Websocket {
        #[serde(alias = "target")]
        targets: Box<OneOrSome<WebsocketServerConfig>>,
    },
    #[serde(alias = "forward")]
    PortForward {
        #[serde(alias = "target")]
        targets: OneOrSome<NetLocation>,
    },
    Hysteria2 {
        #[serde(deserialize_with = "crate::option_util::deserialize_credential")]
        password: String,
        #[serde(default = "default_true")]
        udp_enabled: bool,
    },
    #[serde(alias = "tuic")]
    TuicV5 {
        #[serde(deserialize_with = "crate::option_util::deserialize_credential")]
        uuid: String,
        #[serde(deserialize_with = "crate::option_util::deserialize_credential")]
        password: String,
        /// Enable 0-RTT (0.5-RTT for server) handshake for faster connection establishment.
        /// Default is false for security - 0-RTT data is vulnerable to replay attacks.
        /// See: https://blog.cloudflare.com/even-faster-connection-establishment-with-quic-0-rtt-resumption/
        #[serde(default)]
        zero_rtt_handshake: bool,
    },
    /// Mixed HTTP+SOCKS5 server (auto-detects protocol from first byte)
    /// Similar to mihomo's mixed-port feature.
    #[serde(alias = "http+socks", alias = "socks+http")]
    Mixed {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        #[serde(deserialize_with = "crate::option_util::deserialize_credential")]
        username: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        #[serde(deserialize_with = "crate::option_util::deserialize_credential")]
        password: Option<String>,
        /// Enable UDP functionality for SOCKS5 (UDP ASSOCIATE and UDP-over-TCP)
        #[serde(default = "default_true")]
        udp_enabled: bool,
    },
    /// NaiveProxy server (HTTP/2 CONNECT with padding)
    /// Should be used within TLS for proper camouflage
    #[serde(alias = "naive")]
    Naiveproxy {
        /// List of authorized users
        #[serde(alias = "user", deserialize_with = "deserialize_users")]
        users: OneOrSome<NaiveUserConfig>,
        /// Enable padding protocol (default: true)
        #[serde(default = "default_true")]
        padding: bool,
        /// Fallback for probe resistance (optional)
        /// Can be either a URL (http:// or https://) to reverse proxy, or an absolute path to serve files from
        #[serde(default, skip_serializing_if = "Option::is_none")]
        fallback: Option<NaiveFallbackConfig>,
        /// Enable UDP-over-TCP (UoT) support (default: true)
        #[serde(default = "default_true")]
        udp_enabled: bool,
    },
}

impl std::fmt::Debug for ServerProxyConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "ServerProxyConfig({} <redacted>)", self)
    }
}

impl std::fmt::Display for ServerProxyConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::SudokuMask(config) => write!(f, "Sudoku mask ({})", config.protocol),
            Self::Wireguard(_) => write!(f, "WireGuard"),
            Self::Http { .. } => write!(f, "HTTP"),
            Self::Socks { .. } => write!(f, "SOCKS"),
            Self::Shadowsocks { .. } => write!(f, "Shadowsocks"),
            Self::Snell { .. } => write!(f, "Snell"),
            Self::Vless { .. } => write!(f, "Vless"),
            Self::Trojan { .. } => write!(f, "Trojan"),
            Self::Tls {
                tls_targets,
                default_tls_target,
                shadowtls_targets,
                reality_targets,
                ..
            } => {
                let mut parts = vec![];

                if !tls_targets.is_empty() {
                    parts.push("TLS");
                }

                if !reality_targets.is_empty() {
                    parts.push("REALITY");
                }
                if !shadowtls_targets.is_empty() {
                    parts.push("ShadowTLSv3");
                }
                if tls_targets.values().any(|cfg| cfg.vision)
                    || default_tls_target.as_ref().is_some_and(|cfg| cfg.vision)
                    || reality_targets.values().any(|cfg| cfg.vision)
                {
                    parts.push("Vision");
                }

                write!(f, "{}", parts.join("+"))
            }
            Self::Vmess { .. } => write!(f, "Vmess"),
            Self::Websocket { .. } => write!(f, "Websocket"),
            Self::Masque(..) => write!(f, "MASQUE"),
            Self::Xhttp(..) => write!(f, "XHTTP"),
            Self::PortForward { .. } => write!(f, "Portforward"),
            Self::Hysteria2 { .. } => write!(f, "Hysteria2"),
            Self::TuicV5 { .. } => write!(f, "TuicV5"),
            Self::Mixed { .. } => write!(f, "Mixed (HTTP+SOCKS5)"),
            Self::Anytls { .. } => write!(f, "AnyTLS"),
            Self::Naiveproxy { .. } => write!(f, "NaiveProxy"),
        }
    }
}

#[derive(Clone, Serialize)]
#[serde(tag = "type", rename_all = "lowercase")]
pub enum ResolvedServerProxyConfig {
    #[serde(rename = "sudoku_mask")]
    SudokuMask(crate::sudoku_mask::SudokuMaskConfig<ResolvedServerProxyConfig>),
    Masque(Box<MasqueServerConfig>),
    Wireguard(Box<crate::config::resolved::ResolvedWireguardServerConfig>),
    Xhttp(crate::config::resolved::ResolvedXhttpServerConfig),
    Http {
        #[serde(skip_serializing_if = "Option::is_none")]
        username: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        password: Option<String>,
    },
    Socks {
        #[serde(skip_serializing_if = "Option::is_none")]
        username: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        password: Option<String>,
        udp_enabled: bool,
    },
    #[serde(serialize_with = "serialize_shadowsocks_server")]
    Shadowsocks {
        config: ShadowsocksConfig,
        udp_enabled: bool,
    },
    Snell {
        cipher: crate::config::Compiled<crate::shadowsocks::ShadowsocksCipher>,
        password: String,
        udp_enabled: bool,
    },
    Vless {
        user_id: crate::config::Compiled<[u8; 16]>,
        #[serde(skip_serializing_if = "super::vless::VlessEncryptionSetting::is_disabled")]
        decryption: super::vless::VlessEncryptionSetting,
        #[serde(skip_serializing_if = "std::ops::Not::not")]
        vision: bool,
        #[serde(skip_serializing_if = "Option::is_none")]
        encryption_limits: Option<super::vless::VlessEncryptionLimits>,
        udp_enabled: bool,
        #[serde(skip_serializing_if = "Option::is_none")]
        fallback: Option<NetLocation>,
    },
    Trojan {
        password: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        shadowsocks: Option<ShadowsocksConfig>,
    },
    Tls {
        tls_targets: HashMap<String, crate::config::resolved::ResolvedTlsServerConfig>,
        #[serde(skip_serializing_if = "Option::is_none")]
        default_tls_target: Option<Box<crate::config::resolved::ResolvedTlsServerConfig>>,
        shadowtls_targets: HashMap<String, crate::config::resolved::ResolvedShadowTlsServerConfig>,
        reality_targets: HashMap<String, crate::config::resolved::ResolvedRealityServerConfig>,

        #[serde(skip_serializing_if = "Option::is_none")]
        tls_buffer_size: Option<usize>,
    },
    Vmess {
        cipher: crate::config::VmessCipher,
        user_id: crate::config::Compiled<[u8; 16]>,
        udp_enabled: bool,
    },
    Anytls {
        users: OneOrSome<AnyTlsUserConfig>,
        padding_scheme: Option<Vec<String>>,
        udp_enabled: bool,
        #[serde(skip_serializing_if = "Option::is_none")]
        fallback: Option<NetLocation>,
    },
    Websocket {
        targets: Box<OneOrSome<crate::config::resolved::ResolvedWebsocketServerConfig>>,
    },
    PortForward {
        targets: OneOrSome<NetLocation>,
    },
    Hysteria2 {
        password: String,
        udp_enabled: bool,
    },
    TuicV5 {
        uuid: crate::config::Compiled<[u8; 16]>,
        password: String,
        zero_rtt_handshake: bool,
    },
    Mixed {
        #[serde(skip_serializing_if = "Option::is_none")]
        username: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        password: Option<String>,
        udp_enabled: bool,
    },
    Naiveproxy {
        users: OneOrSome<NaiveUserConfig>,
        padding: bool,
        #[serde(skip_serializing_if = "Option::is_none")]
        fallback: Option<NaiveFallbackConfig>,
        udp_enabled: bool,
    },
}

impl std::fmt::Debug for ResolvedServerProxyConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "ResolvedServerProxyConfig({} <redacted>)", self)
    }
}

impl std::fmt::Display for ResolvedServerProxyConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::SudokuMask(config) => write!(f, "Sudoku mask ({})", config.protocol),
            Self::Wireguard(_) => write!(f, "WireGuard"),
            Self::Http { .. } => write!(f, "HTTP"),
            Self::Socks { .. } => write!(f, "SOCKS"),
            Self::Shadowsocks { .. } => write!(f, "Shadowsocks"),
            Self::Snell { .. } => write!(f, "Snell"),
            Self::Vless { .. } => write!(f, "Vless"),
            Self::Trojan { .. } => write!(f, "Trojan"),
            Self::Tls {
                tls_targets,
                default_tls_target,
                shadowtls_targets,
                reality_targets,
                ..
            } => {
                let mut parts = vec![];

                if !tls_targets.is_empty() {
                    parts.push("TLS");
                }

                if !reality_targets.is_empty() {
                    parts.push("REALITY");
                }
                if !shadowtls_targets.is_empty() {
                    parts.push("ShadowTLSv3");
                }
                if tls_targets.values().any(|cfg| cfg.vision)
                    || default_tls_target.as_ref().is_some_and(|cfg| cfg.vision)
                    || reality_targets.values().any(|cfg| cfg.vision)
                {
                    parts.push("Vision");
                }

                write!(f, "{}", parts.join("+"))
            }
            Self::Vmess { .. } => write!(f, "Vmess"),
            Self::Websocket { .. } => write!(f, "Websocket"),
            Self::Masque(..) => write!(f, "MASQUE"),
            Self::Xhttp(..) => write!(f, "XHTTP"),
            Self::PortForward { .. } => write!(f, "Portforward"),
            Self::Hysteria2 { .. } => write!(f, "Hysteria2"),
            Self::TuicV5 { .. } => write!(f, "TuicV5"),
            Self::Mixed { .. } => write!(f, "Mixed (HTTP+SOCKS5)"),
            Self::Anytls { .. } => write!(f, "AnyTLS"),
            Self::Naiveproxy { .. } => write!(f, "NaiveProxy"),
        }
    }
}

#[cfg(test)]
mod tests;
