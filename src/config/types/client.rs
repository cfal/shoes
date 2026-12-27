//! Client configuration types.

use std::collections::HashMap;

use serde::{Deserialize, Serialize};

use crate::address::NetLocation;
use crate::h2mux::{H2MuxOptions, ReuseLimits};
use crate::option_util::{NoneOrOne, NoneOrSome};

use super::common::{
    default_reality_client_short_id, default_true, is_false, is_true, unspecified_address,
};
use super::server::WebsocketPingType;
use super::shadowsocks::ShadowsocksConfig;
use super::transport::{ClientQuicConfig, TcpConfig, Transport};

#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize, PartialEq)]
#[serde(rename_all = "kebab-case")]
pub enum MasqueNetwork {
    #[default]
    H3,
    H2,
    #[serde(rename = "h3-l4proxy")]
    H3L4Proxy,
    ConnectUdp,
    H2ConnectUdp,
    ConnectTcp,
    H2ConnectTcp,
    H3Proxy,
    H2Proxy,
}

impl MasqueNetwork {
    pub(crate) fn transport(self) -> Transport {
        match self {
            Self::H3 | Self::H3L4Proxy | Self::ConnectUdp | Self::ConnectTcp | Self::H3Proxy => {
                Transport::Udp
            }
            Self::H2 | Self::H2ConnectUdp | Self::H2ConnectTcp | Self::H2Proxy => Transport::Tcp,
        }
    }

    pub(crate) fn is_ip_tunnel(self) -> bool {
        matches!(self, Self::H3 | Self::H2)
    }

    pub(crate) fn supports_udp(self) -> bool {
        !matches!(
            self,
            Self::H3L4Proxy | Self::ConnectTcp | Self::H2ConnectTcp
        )
    }

    pub(crate) fn is_dual_proxy(self) -> bool {
        matches!(self, Self::H3Proxy | Self::H2Proxy)
    }
}

#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize, PartialEq)]
#[serde(rename_all = "snake_case")]
pub enum MasqueCongestionController {
    #[default]
    Cubic,
    NewReno,
    Bbr,
}

#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum MasqueConnectProtocol {
    // Only IP tunnels accept an explicit mode, including "auto".
    #[default]
    #[serde(skip)]
    Unspecified,
    Auto,
    CfConnectIp,
    ConnectIp,
}

impl MasqueConnectProtocol {
    pub(crate) fn is_unspecified(&self) -> bool {
        *self == Self::Unspecified
    }
}

#[derive(Clone, Deserialize, Serialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct MasqueClientConfig<C = super::ClientChain> {
    #[serde(default)]
    pub network: MasqueNetwork,
    #[serde(default = "masque_handshake_timeout")]
    pub handshake_timeout_secs: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub uri: Option<String>,
    #[serde(
        default,
        alias = "connect_protocol",
        skip_serializing_if = "MasqueConnectProtocol::is_unspecified"
    )]
    pub protocol_mode: MasqueConnectProtocol,
    #[serde(default = "default_true", skip_serializing_if = "is_true")]
    pub verify: bool,
    #[serde(
        default,
        skip_serializing_if = "super::tls::TlsKeyExchangeGroups::is_default"
    )]
    pub key_exchange_groups: super::tls::TlsKeyExchangeGroups,
    #[serde(default, skip_serializing_if = "NoneOrSome::is_unspecified")]
    pub ca_certs: NoneOrSome<String>,
    #[serde(default, skip_serializing_if = "NoneOrSome::is_unspecified")]
    pub server_fingerprints: NoneOrSome<String>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::option_util::deserialize_credential"
    )]
    pub private_key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub peer_public_key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cert: Option<String>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::option_util::deserialize_credential"
    )]
    pub key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub disable_capsule_context_id: Option<bool>,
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
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        serialize_with = "serialize_headers",
        deserialize_with = "crate::option_util::deserialize_credential"
    )]
    pub headers: Option<HashMap<String, String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub keepalive_secs: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub idle_timeout_secs: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub connection_rotation_secs: Option<u32>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub sni: Option<String>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub addresses: Option<Vec<std::net::IpAddr>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dns: Option<Vec<std::net::IpAddr>>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub mtu: Option<usize>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub resource_limits: Option<crate::config::tun::TunResourceLimits>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub congestion_controller: Option<MasqueCongestionController>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cwnd: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub peer_client_chain: Option<C>,
}

impl<C> std::fmt::Debug for MasqueClientConfig<C> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MasqueClientConfig")
            .field("network", &self.network)
            .field("private_key", &"<redacted>")
            .field("key", &"<redacted>")
            .field("password", &"<redacted>")
            .field("bearer_token", &"<redacted>")
            .finish_non_exhaustive()
    }
}

fn masque_handshake_timeout() -> u32 {
    15
}

// An omitted option may depend on the network. Explicit null is still invalid.
fn present<'de, D: serde::Deserializer<'de>, T: Deserialize<'de>>(
    d: D,
) -> Result<Option<T>, D::Error> {
    T::deserialize(d).map(Some)
}

pub(crate) fn parse_masque_uri(raw: &str) -> std::io::Result<http::Uri> {
    let invalid = || {
        crate::config::composition::invalid(
            "MASQUE uri requires an absolute HTTPS URI without credentials, unresolved templates or fragments",
        )
    };
    let uri: http::Uri = raw.parse().map_err(|_| invalid())?;
    let authority = uri.authority().ok_or_else(invalid)?.as_str();
    let host =
        crate::address::NetLocation::from_authority(authority, Some(443)).map_err(|_| invalid())?;
    if uri.scheme_str() != Some("https")
        || raw.contains(['#', '{', '}'])
        || authority.contains('@')
        || host.port() == 0
        || host
            .address()
            .hostname()
            .is_some_and(|h| crate::dns::canonical_hostname(h).is_none())
    {
        return Err(invalid());
    }
    Ok(uri)
}

impl<C> MasqueClientConfig<C> {
    pub(crate) fn is_warp(&self) -> bool {
        match self.protocol_mode {
            MasqueConnectProtocol::CfConnectIp => true,
            MasqueConnectProtocol::ConnectIp => false,
            // Legacy WARP configs can use custom CONNECT origins and paths.
            MasqueConnectProtocol::Unspecified | MasqueConnectProtocol::Auto => {
                self.private_key.is_some()
                    && self.peer_public_key.is_some()
                    && !self.uri.as_deref().is_some_and(|uri| {
                        uri.contains("/.well-known/masque/ip/")
                            || uri.contains("{target}")
                            || uri.contains("{ipproto}")
                    })
            }
        }
    }

    pub(crate) fn include_context_id(&self) -> bool {
        !self
            .disable_capsule_context_id
            .unwrap_or_else(|| self.network == MasqueNetwork::H2 && self.is_warp())
    }

    pub(crate) fn keepalive(&self) -> Option<std::time::Duration> {
        let secs = self.keepalive_secs.unwrap_or(15);
        (secs != 0).then(|| std::time::Duration::from_secs(secs.into()))
    }

    pub(crate) fn sni_authority(&self) -> String {
        let host = self.sni();
        if host.contains(':') {
            format!("[{host}]")
        } else {
            host.to_owned()
        }
    }

    pub(crate) fn connect_uri(&self) -> std::io::Result<http::Uri> {
        let raw = match (&self.uri, self.is_warp()) {
            (Some(uri), false) => uri.replace("{target}", "*").replace("{ipproto}", "*"),
            (Some(uri), true) => uri.clone(),
            (None, true) => "https://cloudflareaccess.com/".into(),
            (None, false) => format!(
                "https://{}/.well-known/masque/ip/*/*/",
                self.sni_authority()
            ),
        };
        let uri = parse_masque_uri(&raw)?;
        if self.is_warp()
            && self.network == MasqueNetwork::H2
            && (uri.path() != "/" || uri.query().is_some())
        {
            return Err(crate::config::composition::invalid(
                "HTTP/2 CONNECT only accepts an HTTPS origin without a path or query",
            ));
        }
        Ok(uri)
    }

    pub fn sni(&self) -> &str {
        self.sni.as_deref().unwrap_or(match self.network {
            MasqueNetwork::H3L4Proxy => "consumer-masque-proxy.cloudflareclient.com",
            _ if self.is_warp() => "consumer-masque.cloudflareclient.com",
            _ => "",
        })
    }

    pub fn mtu(&self) -> usize {
        self.mtu.unwrap_or(1280)
    }

    pub fn addresses(&self) -> &[std::net::IpAddr] {
        self.addresses.as_deref().unwrap_or_default()
    }
}

/// Configuration for h2mux (HTTP/2 multiplexing) on protocols that support it.
#[derive(PartialEq, Debug, Default, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct H2MuxConfig {
    /// Maximum number of connections (default: 4)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_connections: Option<u32>,

    /// Minimum number of streams per connection before opening another one (default: 4)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_streams: Option<u32>,

    /// Maximum number of streams per connection before opening another one (0 = unset).
    /// Replaces the two limits above.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_streams: Option<u32>,

    /// Enable padding for traffic obfuscation
    #[serde(default, skip_serializing_if = "is_false")]
    pub padding: bool,
}

impl H2MuxConfig {
    /// Converts this config to H2MuxOptions for the client handler.
    pub fn to_options(&self) -> H2MuxOptions {
        H2MuxOptions {
            padding: self.padding,
        }
    }

    /// Validates the connection limits and applies their defaults.
    pub(crate) fn reuse_limits(&self) -> std::io::Result<ReuseLimits> {
        let invalid = |message| std::io::Error::new(std::io::ErrorKind::InvalidInput, message);
        match (self.max_connections, self.min_streams, self.max_streams) {
            (Some(0), _, _) => Err(invalid("h2mux max_connections must be at least 1")),
            (max, min_streams, None | Some(0)) => Ok(ReuseLimits::Connections {
                max: max.unwrap_or(4) as usize,
                min_streams: min_streams.unwrap_or(4) as usize,
            }),
            (None, None, Some(max)) => Ok(ReuseLimits::Streams { max: max as usize }),
            _ => Err(invalid(
                "h2mux max_streams cannot be combined with max_connections or min_streams",
            )),
        }
    }
}

/// Accepts `true` for the default settings and `false` or null for no H2MUX, besides a settings map.
fn deserialize_h2mux<'de, D>(deserializer: D) -> Result<Option<H2MuxConfig>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    use serde::de::Error;
    use serde_yaml::Value;

    match Value::deserialize(deserializer)? {
        Value::Null | Value::Bool(false) => Ok(None),
        Value::Bool(true) => Ok(Some(H2MuxConfig::default())),
        settings @ Value::Mapping(_) => serde_yaml::from_value(settings)
            .map(Some)
            .map_err(Error::custom),
        _ => Err(Error::custom(
            "h2mux must be true, false or a map of settings",
        )),
    }
}

/// Custom serializer for ClientProxyConfig::Shadowsocks - flattens config fields
fn serialize_shadowsocks_client<S>(
    config: &ShadowsocksConfig,
    udp_enabled: &bool,
    serializer: S,
) -> Result<S::Ok, S::Error>
where
    S: serde::Serializer,
{
    use serde::ser::SerializeStruct;

    // Only serialize udp_enabled if it's not the default (true)
    let field_count = if *udp_enabled { 2 } else { 3 };
    let mut state = serializer.serialize_struct("Shadowsocks", field_count)?;
    config.serialize_fields(&mut state)?;
    if !*udp_enabled {
        state.serialize_field("udp_enabled", udp_enabled)?;
    }
    state.end()
}

/// Custom serializer for ClientProxyConfig::Snell - flattens config fields
fn serialize_snell_client<S>(
    config: &ShadowsocksConfig,
    udp_enabled: &bool,
    serializer: S,
) -> Result<S::Ok, S::Error>
where
    S: serde::Serializer,
{
    use serde::ser::SerializeStruct;

    // Only serialize udp_enabled if it's not the default (true)
    let field_count = if *udp_enabled { 2 } else { 3 };
    let mut state = serializer.serialize_struct("Snell", field_count)?;
    config.serialize_fields(&mut state)?;
    if !*udp_enabled {
        state.serialize_field("udp_enabled", udp_enabled)?;
    }
    state.end()
}

#[derive(Debug, Clone, Serialize)]
pub struct ClientRecord<P> {
    #[serde(skip)]
    pub name: Option<String>,
    #[serde(skip)]
    pub control: Option<crate::control::catalog::MemberOrigin>,
    #[serde(default, skip_serializing_if = "NoneOrOne::is_unspecified")]
    pub bind_interface: NoneOrOne<String>,
    #[serde(
        default = "unspecified_address",
        skip_serializing_if = "NetLocation::is_unspecified"
    )]
    pub address: NetLocation,
    pub protocol: P,
    #[serde(default, skip_serializing_if = "Transport::is_default")]
    pub transport: Transport,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tcp_settings: Option<TcpConfig>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quic_settings: Option<ClientQuicConfig>,
}

pub type ClientConfig = ClientRecord<ClientProxyConfig>;

impl<'de> Deserialize<'de> for ClientConfig {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        fn explicit_transport<'de, D: serde::Deserializer<'de>>(
            deserializer: D,
        ) -> Result<Option<Transport>, D::Error> {
            Transport::deserialize(deserializer).map(Some)
        }
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Fields {
            #[serde(default)]
            name: Option<String>,
            #[serde(default)]
            bind_interface: NoneOrOne<String>,
            #[serde(default = "unspecified_address")]
            address: NetLocation,
            protocol: ClientProxyConfig,
            #[serde(default, deserialize_with = "explicit_transport")]
            transport: Option<Transport>,
            tcp_settings: Option<TcpConfig>,
            quic_settings: Option<ClientQuicConfig>,
        }
        let fields = Fields::deserialize(deserializer)?;
        let transport = fields.transport.unwrap_or_else(|| {
            if let ClientProxyConfig::Masque(config) = &fields.protocol {
                config.network.transport()
            } else if fields.protocol.is_wireguard() {
                Transport::Udp
            } else if fields.protocol.is_native_quic() {
                Transport::Quic
            } else {
                Transport::Tcp
            }
        });
        Ok(Self {
            name: fields.name,
            control: None,
            bind_interface: fields.bind_interface,
            address: fields.address,
            protocol: fields.protocol,
            transport,
            tcp_settings: fields.tcp_settings,
            quic_settings: fields.quic_settings,
        })
    }
}

impl Default for ClientConfig {
    fn default() -> Self {
        Self {
            name: None,
            control: None,
            bind_interface: NoneOrOne::None,
            address: unspecified_address(),
            protocol: ClientProxyConfig::Direct {},
            transport: Transport::default(),
            tcp_settings: None,
            quic_settings: None,
        }
    }
}

impl ClientConfig {
    pub fn validate_quic_key_exchange(&self, initial_hop: bool) -> std::io::Result<()> {
        self.validate_quic_key_exchange_settings(initial_hop, self.protocol.is_direct())
    }
}

impl crate::config::resolved::ResolvedClientConfig {
    pub fn validate_quic_key_exchange(&self, initial_hop: bool) -> std::io::Result<()> {
        self.validate_quic_key_exchange_settings(initial_hop, self.protocol.is_direct())
    }
}

impl<P> ClientRecord<P> {
    fn validate_quic_key_exchange_settings(
        &self,
        initial_hop: bool,
        direct: bool,
    ) -> std::io::Result<()> {
        let explicit_groups = self
            .quic_settings
            .as_ref()
            .is_some_and(|settings| !settings.key_exchange_groups.is_default());
        if explicit_groups && (!initial_hop || direct || self.transport != Transport::Quic) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "QUIC key_exchange_groups requires a non-direct client at chain hop 0 with transport: quic",
            ));
        }
        Ok(())
    }
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum HttpVersion {
    #[default]
    H1,
    H2,
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(tag = "type", rename_all = "lowercase", deny_unknown_fields)]
pub enum ClientProxyConfig {
    #[serde(rename = "sudoku_mask")]
    SudokuMask(crate::sudoku_mask::SudokuMaskConfig<ClientProxyConfig>),
    Direct {},
    Masque(Box<MasqueClientConfig>),
    Wireguard(Box<super::wireguard::WireguardClientConfig>),
    #[serde(alias = "hy2")]
    Hysteria2(super::quic_client::Hysteria2ClientConfig),
    #[serde(alias = "tuicv5")]
    Tuic(super::quic_client::TuicClientConfig),
    Http {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        #[serde(deserialize_with = "crate::option_util::deserialize_credential")]
        username: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        #[serde(deserialize_with = "crate::option_util::deserialize_credential")]
        password: Option<String>,
        /// When true, resolve hostnames to IP addresses before passing to HTTP CONNECT.
        /// Used when the upstream proxy blocks by hostname.
        #[serde(default, skip_serializing_if = "is_false")]
        resolve_hostname: bool,
        #[serde(default)]
        http_version: HttpVersion,
    },
    #[serde(alias = "socks5")]
    Socks {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        #[serde(deserialize_with = "crate::option_util::deserialize_credential")]
        username: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        #[serde(deserialize_with = "crate::option_util::deserialize_credential")]
        password: Option<String>,
    },
    #[serde(
        alias = "ss",
        deserialize_with = "super::shadowsocks::deserialize_shadowsocks_client",
        serialize_with = "serialize_shadowsocks_client"
    )]
    Shadowsocks {
        config: ShadowsocksConfig,
        udp_enabled: bool,
    },
    #[serde(
        deserialize_with = "super::shadowsocks::deserialize_shared",
        serialize_with = "serialize_snell_client"
    )]
    Snell {
        config: ShadowsocksConfig,
        udp_enabled: bool,
    },
    Vless {
        #[serde(deserialize_with = "crate::option_util::deserialize_credential")]
        user_id: String,
        #[serde(
            default,
            skip_serializing_if = "super::vless::VlessEncryptionSetting::is_disabled"
        )]
        encryption: super::vless::VlessEncryptionSetting,
        #[serde(
            default,
            rename = "decryption",
            skip_serializing,
            deserialize_with = "super::vless::reject_client_decryption"
        )]
        _invalid_decryption: (),
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        vision: bool,
        #[serde(default = "default_true", skip_serializing_if = "is_true")]
        udp_enabled: bool,
        /// H2MUX multiplexing configuration
        #[serde(
            default,
            deserialize_with = "deserialize_h2mux",
            skip_serializing_if = "Option::is_none"
        )]
        h2mux: Option<H2MuxConfig>,
    },
    Trojan {
        #[serde(deserialize_with = "crate::option_util::deserialize_credential")]
        password: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        shadowsocks: Option<ShadowsocksConfig>,
        /// H2MUX multiplexing configuration
        #[serde(
            default,
            deserialize_with = "deserialize_h2mux",
            skip_serializing_if = "Option::is_none"
        )]
        h2mux: Option<H2MuxConfig>,
    },
    Reality {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        #[serde(deserialize_with = "crate::option_util::deserialize_credential")]
        mldsa65_verify: Option<String>,
        #[serde(deserialize_with = "crate::option_util::deserialize_credential")]
        public_key: String,
        #[serde(default = "default_reality_client_short_id")]
        #[serde(deserialize_with = "crate::option_util::deserialize_credential")]
        short_id: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        sni_hostname: Option<String>,

        /// TLS 1.3 cipher suites to use (optional)
        /// Valid values: "TLS_AES_128_GCM_SHA256", "TLS_AES_256_GCM_SHA384", "TLS_CHACHA20_POLY1305_SHA256"
        /// If empty or not specified, all three cipher suites are offered.
        #[serde(
            alias = "cipher_suite",
            default,
            skip_serializing_if = "NoneOrSome::is_unspecified"
        )]
        cipher_suites: NoneOrSome<crate::reality::CipherSuite>,

        /// Enable XTLS-Vision protocol for TLS-in-TLS optimization.
        /// When enabled, the inner protocol MUST be VLESS.
        #[serde(default, skip_serializing_if = "is_false")]
        vision: bool,

        protocol: Box<ClientProxyConfig>,
    },
    ShadowTls {
        /// ShadowTLS password for authentication
        #[serde(deserialize_with = "crate::option_util::deserialize_credential")]
        password: String,

        /// Optional SNI hostname override
        #[serde(default, skip_serializing_if = "Option::is_none")]
        sni_hostname: Option<String>,

        /// Inner protocol (typically VLESS, Trojan, etc.)
        protocol: Box<ClientProxyConfig>,
    },
    Tls(TlsClientConfig),
    Vmess {
        cipher: String,
        #[serde(deserialize_with = "crate::option_util::deserialize_credential")]
        user_id: String,
        #[serde(default = "default_true", skip_serializing_if = "is_true")]
        udp_enabled: bool,
        /// H2MUX multiplexing configuration
        #[serde(
            default,
            deserialize_with = "deserialize_h2mux",
            skip_serializing_if = "Option::is_none"
        )]
        h2mux: Option<H2MuxConfig>,
    },
    #[serde(alias = "ws")]
    Websocket(WebsocketClientConfig),
    #[serde(alias = "splithttp")]
    Xhttp(Box<super::xhttp::XhttpClientConfig>),
    #[serde(alias = "noop")]
    PortForward {},
    /// AnyTLS outbound protocol
    Anytls {
        /// Authentication password
        #[serde(deserialize_with = "crate::option_util::deserialize_credential")]
        password: String,
        /// UDP over TCP support (default: true)
        #[serde(default = "default_true", skip_serializing_if = "is_true")]
        udp_enabled: bool,
        /// Custom padding scheme (optional, uses default if not specified)
        /// Each line is a key=value pair like "stop=8" or "0=30-30"
        #[serde(default, skip_serializing_if = "Option::is_none")]
        padding_scheme: Option<Vec<String>>,
        /// Values <= 5 use the reference default of 30 seconds.
        #[serde(default = "default_anytls_idle_secs")]
        idle_session_check_interval_secs: u32,
        #[serde(default = "default_anytls_idle_secs")]
        idle_session_timeout_secs: u32,
        /// Retention floor, not proactive dialing or a connection limit.
        #[serde(default)]
        min_idle_session: usize,
        #[serde(default, skip_serializing_if = "is_false")]
        disable_reuse: bool,
    },
    /// NaiveProxy client protocol (HTTP/2 CONNECT with padding)
    #[serde(alias = "naive")]
    Naiveproxy {
        /// Username for Basic Auth
        #[serde(deserialize_with = "crate::option_util::deserialize_credential")]
        username: String,
        /// Password for Basic Auth
        #[serde(deserialize_with = "crate::option_util::deserialize_credential")]
        password: String,
        /// Enable padding protocol (default: true)
        #[serde(default = "default_true", skip_serializing_if = "is_true")]
        padding: bool,
    },
}

impl std::fmt::Debug for ClientProxyConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "ClientProxyConfig({} <redacted>)", self.protocol_name())
    }
}

fn default_anytls_idle_secs() -> u32 {
    30
}

impl ClientProxyConfig {
    pub(crate) fn peer_chain(&self) -> Option<&super::ClientChain> {
        match self {
            Self::Masque(config) => config.peer_client_chain.as_ref(),
            Self::Wireguard(config) => config.peer_client_chain.as_ref(),
            _ => None,
        }
    }

    pub(crate) fn peer_chain_mut(&mut self) -> Option<&mut super::ClientChain> {
        match self {
            Self::Masque(config) => config.peer_client_chain.as_mut(),
            Self::Wireguard(config) => config.peer_client_chain.as_mut(),
            _ => None,
        }
    }

    pub fn is_native_quic(&self) -> bool {
        matches!(self, Self::Hysteria2(_) | Self::Tuic(_))
    }

    pub fn is_masque(&self) -> bool {
        matches!(self, Self::Masque(_))
    }

    pub fn is_wireguard(&self) -> bool {
        matches!(self, Self::Wireguard(_))
    }

    pub fn is_direct(&self) -> bool {
        matches!(self, ClientProxyConfig::Direct {})
    }

    /// Returns the protocol name for display/error messages
    pub fn protocol_name(&self) -> &str {
        match self {
            ClientProxyConfig::SudokuMask(_) => "Sudoku mask",
            ClientProxyConfig::Direct {} => "Direct",
            ClientProxyConfig::Masque(_) => "MASQUE",
            ClientProxyConfig::Wireguard(_) => "WireGuard",
            ClientProxyConfig::Hysteria2(_) => "Hysteria2",
            ClientProxyConfig::Tuic(_) => "TUIC",
            ClientProxyConfig::Http { .. } => "HTTP",
            ClientProxyConfig::Socks { .. } => "SOCKS5",
            ClientProxyConfig::Shadowsocks { .. } => "Shadowsocks",
            ClientProxyConfig::Snell { .. } => "Snell",
            ClientProxyConfig::Vless { .. } => "VLESS",
            ClientProxyConfig::Trojan { .. } => "Trojan",
            ClientProxyConfig::Reality { .. } => "Reality",
            ClientProxyConfig::Tls(..) => "TLS",
            ClientProxyConfig::ShadowTls { .. } => "ShadowTLS",
            ClientProxyConfig::Vmess { .. } => "VMess",
            ClientProxyConfig::Websocket(..) => "WebSocket",
            ClientProxyConfig::Xhttp(..) => "XHTTP",
            ClientProxyConfig::PortForward {} => "PortForward",
            ClientProxyConfig::Anytls { .. } => "AnyTLS",
            ClientProxyConfig::Naiveproxy { .. } => "NaiveProxy",
        }
    }
}

#[derive(Clone, Deserialize, Serialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct TlsClientRecord<P> {
    #[serde(
        default,
        skip_serializing_if = "super::tls::TlsKeyExchangeGroups::is_default"
    )]
    pub key_exchange_groups: super::tls::TlsKeyExchangeGroups,
    #[serde(default = "default_true", skip_serializing_if = "is_true")]
    pub verify: bool,
    #[serde(
        alias = "server_fingerprint",
        default,
        skip_serializing_if = "NoneOrSome::is_unspecified"
    )]
    #[serde(deserialize_with = "crate::option_util::deserialize_credential")]
    pub server_fingerprints: NoneOrSome<String>,
    #[serde(default, skip_serializing_if = "NoneOrOne::is_unspecified")]
    pub sni_hostname: NoneOrOne<String>,
    #[serde(
        alias = "alpn_protocol",
        default,
        skip_serializing_if = "NoneOrSome::is_unspecified"
    )]
    pub alpn_protocols: NoneOrSome<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls_buffer_size: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "crate::option_util::deserialize_credential")]
    pub key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "crate::option_util::deserialize_credential")]
    pub cert: Option<String>,

    /// Enable XTLS-Vision protocol for TLS-in-TLS optimization.
    /// When enabled, the inner protocol MUST be VLESS.
    /// Requires TLS 1.3.
    #[serde(default, skip_serializing_if = "is_false")]
    pub vision: bool,

    pub protocol: Box<P>,
}

impl<P> std::fmt::Debug for TlsClientRecord<P> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TlsClientRecord")
            .field("verify", &self.verify)
            .field("vision", &self.vision)
            .field("key", &"<redacted>")
            .field("cert", &"<redacted>")
            .finish_non_exhaustive()
    }
}

pub type TlsClientConfig = TlsClientRecord<ClientProxyConfig>;

#[derive(Clone, Deserialize, Serialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct WebsocketClientRecord<P> {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub matching_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(serialize_with = "serialize_headers")]
    #[serde(deserialize_with = "crate::option_util::deserialize_credential")]
    pub matching_headers: Option<HashMap<String, String>>,
    #[serde(default, skip_serializing_if = "crate::websocket::is_zero")]
    pub max_early_data: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub early_data_header_name: Option<String>,
    #[serde(default, skip_serializing_if = "WebsocketPingType::is_default")]
    pub ping_type: WebsocketPingType,
    pub protocol: Box<P>,
}

impl<P> std::fmt::Debug for WebsocketClientRecord<P> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WebsocketClientRecord")
            .field("matching_path", &self.matching_path)
            .field("ping_type", &self.ping_type)
            .field("matching_headers", &"<redacted>")
            .finish_non_exhaustive()
    }
}

// Keeps exported header maps deterministic.
fn serialize_headers<S: serde::Serializer>(
    headers: &Option<HashMap<String, String>>,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    headers
        .as_ref()
        .map(|map| map.iter().collect::<std::collections::BTreeMap<_, _>>())
        .serialize(serializer)
}

pub type WebsocketClientConfig = WebsocketClientRecord<ClientProxyConfig>;

#[derive(Clone, Serialize, PartialEq)]
#[serde(tag = "type", rename_all = "lowercase")]
pub enum ResolvedClientProxyConfig {
    #[serde(rename = "sudoku_mask")]
    SudokuMask(crate::sudoku_mask::SudokuMaskConfig<ResolvedClientProxyConfig>),
    Direct,
    Masque(Box<crate::config::resolved::ResolvedMasqueClientConfig>),
    Wireguard(Box<crate::config::resolved::ResolvedWireguardClientConfig>),
    Hysteria2(super::quic_client::Hysteria2ClientConfig),
    Tuic(super::quic_client::ResolvedTuicClientConfig),
    Http {
        #[serde(skip_serializing_if = "Option::is_none")]
        username: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        password: Option<String>,
        #[serde(skip_serializing_if = "is_false")]
        resolve_hostname: bool,
        http_version: HttpVersion,
    },
    Socks {
        #[serde(skip_serializing_if = "Option::is_none")]
        username: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        password: Option<String>,
    },
    #[serde(serialize_with = "serialize_shadowsocks_client")]
    Shadowsocks {
        config: ShadowsocksConfig,
        udp_enabled: bool,
    },
    #[serde(serialize_with = "serialize_snell_client")]
    Snell {
        config: ShadowsocksConfig,
        udp_enabled: bool,
    },
    Vless {
        user_id: crate::config::Compiled<[u8; 16]>,
        #[serde(skip_serializing_if = "super::vless::VlessEncryptionSetting::is_disabled")]
        encryption: super::vless::VlessEncryptionSetting,
        #[serde(skip_serializing_if = "std::ops::Not::not")]
        vision: bool,
        #[serde(skip_serializing_if = "is_true")]
        udp_enabled: bool,
        #[serde(skip_serializing_if = "Option::is_none")]
        h2mux: Option<H2MuxConfig>,
    },
    Trojan {
        password: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        shadowsocks: Option<ShadowsocksConfig>,
        #[serde(skip_serializing_if = "Option::is_none")]
        h2mux: Option<H2MuxConfig>,
    },
    Reality {
        #[serde(skip_serializing_if = "Option::is_none")]
        mldsa65_verify: Option<crate::config::Compiled<crate::reality::Mldsa65VerifyKey>>,
        public_key: crate::config::Compiled<[u8; 32]>,
        short_id: crate::config::Compiled<[u8; 8]>,
        #[serde(skip_serializing_if = "Option::is_none")]
        sni_hostname: Option<String>,

        #[serde(skip_serializing_if = "NoneOrSome::is_unspecified")]
        cipher_suites: NoneOrSome<crate::reality::CipherSuite>,

        #[serde(skip_serializing_if = "is_false")]
        vision: bool,

        protocol: Box<ResolvedClientProxyConfig>,
    },
    ShadowTls {
        password: String,

        #[serde(skip_serializing_if = "Option::is_none")]
        sni_hostname: Option<String>,

        protocol: Box<ResolvedClientProxyConfig>,
    },
    Tls(crate::config::resolved::ResolvedTlsClientConfig),
    Vmess {
        cipher: crate::config::VmessCipher,
        user_id: crate::config::Compiled<[u8; 16]>,
        #[serde(skip_serializing_if = "is_true")]
        udp_enabled: bool,
        #[serde(skip_serializing_if = "Option::is_none")]
        h2mux: Option<H2MuxConfig>,
    },
    Websocket(crate::config::resolved::ResolvedWebsocketClientConfig),
    Xhttp(Box<crate::config::resolved::ResolvedXhttpClientConfig>),
    PortForward,
    Anytls {
        password: String,
        #[serde(skip_serializing_if = "is_true")]
        udp_enabled: bool,
        #[serde(skip_serializing_if = "Option::is_none")]
        padding_scheme: Option<Vec<String>>,
        idle_session_check_interval_secs: u32,
        idle_session_timeout_secs: u32,
        min_idle_session: usize,
        #[serde(skip_serializing_if = "is_false")]
        disable_reuse: bool,
    },
    Naiveproxy {
        username: String,
        password: String,
        #[serde(skip_serializing_if = "is_true")]
        padding: bool,
    },
}

impl std::fmt::Debug for ResolvedClientProxyConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "ResolvedClientProxyConfig({} <redacted>)",
            self.protocol_name()
        )
    }
}

impl ResolvedClientProxyConfig {
    pub(crate) fn peer_chain(&self) -> Option<&crate::config::ResolvedClientChain> {
        match self {
            Self::Masque(config) => config.peer_client_chain.as_ref(),
            Self::Wireguard(config) => config.peer_client_chain.as_ref(),
            _ => None,
        }
    }

    pub(crate) fn peer_chain_mut(&mut self) -> Option<&mut crate::config::ResolvedClientChain> {
        match self {
            Self::Masque(config) => config.peer_client_chain.as_mut(),
            Self::Wireguard(config) => config.peer_client_chain.as_mut(),
            _ => None,
        }
    }

    pub fn is_native_quic(&self) -> bool {
        matches!(self, Self::Hysteria2(_) | Self::Tuic(_))
    }

    pub fn is_masque(&self) -> bool {
        matches!(self, Self::Masque(_))
    }

    pub fn is_wireguard(&self) -> bool {
        matches!(self, Self::Wireguard(_))
    }

    pub fn is_direct(&self) -> bool {
        matches!(self, ResolvedClientProxyConfig::Direct)
    }

    /// Returns the protocol name for display/error messages
    pub fn protocol_name(&self) -> &str {
        match self {
            ResolvedClientProxyConfig::SudokuMask(_) => "Sudoku mask",
            ResolvedClientProxyConfig::Direct => "Direct",
            ResolvedClientProxyConfig::Masque(_) => "MASQUE",
            ResolvedClientProxyConfig::Wireguard(_) => "WireGuard",
            ResolvedClientProxyConfig::Hysteria2(_) => "Hysteria2",
            ResolvedClientProxyConfig::Tuic(_) => "TUIC",
            ResolvedClientProxyConfig::Http { .. } => "HTTP",
            ResolvedClientProxyConfig::Socks { .. } => "SOCKS5",
            ResolvedClientProxyConfig::Shadowsocks { .. } => "Shadowsocks",
            ResolvedClientProxyConfig::Snell { .. } => "Snell",
            ResolvedClientProxyConfig::Vless { .. } => "VLESS",
            ResolvedClientProxyConfig::Trojan { .. } => "Trojan",
            ResolvedClientProxyConfig::Reality { .. } => "Reality",
            ResolvedClientProxyConfig::Tls(..) => "TLS",
            ResolvedClientProxyConfig::ShadowTls { .. } => "ShadowTLS",
            ResolvedClientProxyConfig::Vmess { .. } => "VMess",
            ResolvedClientProxyConfig::Websocket(..) => "WebSocket",
            ResolvedClientProxyConfig::Xhttp(..) => "XHTTP",
            ResolvedClientProxyConfig::PortForward => "PortForward",
            ResolvedClientProxyConfig::Anytls { .. } => "AnyTLS",
            ResolvedClientProxyConfig::Naiveproxy { .. } => "NaiveProxy",
        }
    }
}

impl<P: PartialEq> PartialEq for ClientRecord<P> {
    fn eq(&self, other: &Self) -> bool {
        // Selection paths are compared separately from dialing settings.
        let Self {
            name: _,
            control: _,
            address,
            bind_interface,
            transport,
            tcp_settings,
            quic_settings,
            protocol,
        } = self;
        address == &other.address
            && bind_interface == &other.bind_interface
            && transport == &other.transport
            && tcp_settings == &other.tcp_settings
            && quic_settings == &other.quic_settings
            && protocol == &other.protocol
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr};

    fn create_test_client_config() -> ClientConfig {
        ClientConfig {
            name: None,
            control: None,
            bind_interface: NoneOrOne::One("eth0".to_string()),
            address: NetLocation::from_ip_addr(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 1080),
            protocol: ClientProxyConfig::Socks {
                username: Some("client_user".to_string()),
                password: Some("client_pass".to_string()),
            },
            transport: Transport::Tcp,
            tcp_settings: None,
            quic_settings: None,
        }
    }

    #[test]
    fn test_client_config_serialization() {
        let original = create_test_client_config();
        let yaml_str = serde_yaml::to_string(&original).expect("Failed to serialize");
        println!("Client config YAML:\n{yaml_str}");
        let deserialized: ClientConfig =
            serde_yaml::from_str(&yaml_str).expect("Failed to deserialize");
        assert!(matches!(
            deserialized.protocol,
            ClientProxyConfig::Socks { .. }
        ));
    }

    #[test]
    fn test_rejects_unknown_field_in_vmess_client() {
        // Test ClientProxyConfig::Vmess directly
        let yaml = r#"
type: vmess
cipher: aes-128-gcm
user_id: "b0e80a62-8a51-47f0-91f1-f0f7faf8d9d4"
unknown_option: true
"#;
        let result: Result<ClientProxyConfig, _> = serde_yaml::from_str(yaml);
        assert!(result.is_err());
        let err = result.unwrap_err().to_string();
        assert!(
            err.contains("unknown field `unknown_option`"),
            "Error should mention unknown field: {err}"
        );
    }

    #[test]
    fn test_rejects_unknown_field_in_tls_client_config() {
        // Test ClientProxyConfig::Tls directly
        let yaml = r#"
type: tls
verify: true
wrong_field: "oops"
protocol:
  type: socks
"#;
        let result: Result<ClientProxyConfig, _> = serde_yaml::from_str(yaml);
        assert!(result.is_err());
        let err = result.unwrap_err().to_string();
        assert!(
            err.contains("unknown field `wrong_field`"),
            "Error should mention unknown field: {err}"
        );
    }

    #[test]
    fn test_rejects_unknown_field_in_client_config() {
        // Test ClientConfig directly
        let yaml = r#"
address: "127.0.0.1:9090"
protocol:
  type: socks
invalid_client_field: "bad"
"#;
        let result: Result<ClientConfig, _> = serde_yaml::from_str(yaml);
        assert!(result.is_err());
        let err = result.unwrap_err().to_string();
        assert!(
            err.contains("unknown field `invalid_client_field`"),
            "Error should mention unknown field: {err}"
        );
    }

    #[test]
    fn test_client_proxy_config_direct() {
        let yaml = r#"
type: direct
"#;
        let result: Result<ClientProxyConfig, _> = serde_yaml::from_str(yaml);
        assert!(result.is_ok());
        assert!(result.unwrap().is_direct());
    }

    #[test]
    fn test_client_proxy_config_socks() {
        let yaml = r#"
type: socks
username: "user"
password: "pass"
"#;
        let result: Result<ClientProxyConfig, _> = serde_yaml::from_str(yaml);
        assert!(result.is_ok());
        assert!(matches!(result.unwrap(), ClientProxyConfig::Socks { .. }));
    }

    #[test]
    fn test_client_proxy_config_http() {
        let yaml = r#"
type: http
"#;
        let result: Result<ClientProxyConfig, _> = serde_yaml::from_str(yaml);
        assert!(result.is_ok());
        assert!(matches!(result.unwrap(), ClientProxyConfig::Http { .. }));
    }

    #[test]
    fn test_websocket_client_config() {
        let yaml = r#"
type: websocket
matching_path: "/ws"
protocol:
  type: direct
"#;
        let result: Result<ClientProxyConfig, _> = serde_yaml::from_str(yaml);
        assert!(result.is_ok());
        assert!(matches!(result.unwrap(), ClientProxyConfig::Websocket(_)));
    }

    fn protocol_with_h2mux(protocol: &str, h2mux: &str) -> String {
        let credentials = match protocol {
            "vless" => "user_id: b0e80a62-8a51-47f0-91f1-f0f7faf8d9d4",
            "vmess" => "cipher: aes-128-gcm\nuser_id: b0e80a62-8a51-47f0-91f1-f0f7faf8d9d4",
            "trojan" => "password: secret",
            _ => unreachable!(),
        };
        format!("type: {protocol}\n{credentials}\nh2mux: {h2mux}")
    }

    fn h2mux(config: &ClientProxyConfig) -> &Option<H2MuxConfig> {
        match config {
            ClientProxyConfig::Vless { h2mux, .. }
            | ClientProxyConfig::Vmess { h2mux, .. }
            | ClientProxyConfig::Trojan { h2mux, .. } => h2mux,
            _ => panic!("expected an H2MUX-capable client"),
        }
    }

    #[test]
    fn h2mux_accepts_a_flag_or_a_map() {
        for protocol in ["vless", "vmess", "trojan"] {
            let parse = |value| {
                serde_yaml::from_str::<ClientProxyConfig>(&protocol_with_h2mux(protocol, value))
            };
            for value in ["true", "{}"] {
                let config = parse(value).unwrap();
                assert_eq!(h2mux(&config), &Some(H2MuxConfig::default()), "{value}");
                let saved = serde_yaml::to_string(&config).unwrap();
                assert!(saved.contains("h2mux: {}"), "{value}: {saved}");
            }
            for value in ["false", "", "null"] {
                assert_eq!(h2mux(&parse(value).unwrap()), &None, "{value}");
            }
            for (value, message) in [
                ("{max_stream: 8}", "unknown field `max_stream`"),
                ("4", "h2mux must be true, false or a map of settings"),
            ] {
                let error = parse(value).unwrap_err().to_string();
                assert!(error.contains(message), "{value}: {error}");
            }
        }
    }

    #[test]
    fn h2mux_connection_limits() {
        let connections = |max, min_streams| Ok(ReuseLimits::Connections { max, min_streams });
        let conflict = "h2mux max_streams cannot be combined with max_connections or min_streams";
        for (value, expected) in [
            ("{}", connections(4, 4)),
            ("{max_connections: 1}", connections(1, 4)),
            ("{min_streams: 8}", connections(4, 8)),
            (
                "{max_connections: 2, min_streams: 0, max_streams: 0}",
                connections(2, 0),
            ),
            ("{max_streams: 8}", Ok(ReuseLimits::Streams { max: 8 })),
            ("{max_connections: 4, max_streams: 8}", Err(conflict)),
            ("{min_streams: 4, max_streams: 8}", Err(conflict)),
            (
                "{max_connections: 0}",
                Err("h2mux max_connections must be at least 1"),
            ),
        ] {
            for protocol in ["vless", "vmess", "trojan"] {
                let protocol: serde_yaml::Value =
                    serde_yaml::from_str(&protocol_with_h2mux(protocol, value)).unwrap();
                let config = serde_yaml::from_value(protocol.clone()).unwrap();
                let limits = h2mux(&config).as_ref().unwrap().reuse_limits();
                assert_eq!(
                    limits.map_err(|error| error.to_string()),
                    expected.map_err(str::to_owned),
                    "{value}"
                );

                let configs = serde_json::from_value(serde_json::json!([{
                    "client_group": "exit",
                    "client_chains": [{"address": "127.0.0.1:443", "protocol": protocol}],
                }]))
                .unwrap();
                assert_eq!(
                    crate::config::create_server_configs(configs)
                        .err()
                        .map(|error| error.to_string()),
                    expected.err().map(str::to_owned),
                    "{value}"
                );
            }
        }
    }
}
