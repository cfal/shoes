use crate::config::resolved::{
    ResolvedClientChain, ResolvedDnsConfig, ResolvedRuleConfig, ResolvedServerConfig,
    ResolvedWireguardClientConfig, ResolvedWireguardServerConfig,
};
#[cfg(unix)]
use std::collections::HashSet;
use std::{fmt, io, net::SocketAddr};

use base64::{Engine, engine::general_purpose::STANDARD};
use serde::{Deserialize, Serialize};

use super::{AmneziaSettings, ClientChain, PhobosSettings, tun::TunResourceLimits};
use crate::option_util::NoneOrSome;

#[derive(Clone, PartialEq, Eq)]
pub struct WireguardKey(pub [u8; 32]);

impl fmt::Debug for WireguardKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[redacted]")
    }
}

impl Serialize for WireguardKey {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&STANDARD.encode(self.0))
    }
}

impl<'de> Deserialize<'de> for WireguardKey {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        // Parses through Value to keep rejected key material out of deserialization errors.
        let value = serde_yaml::Value::deserialize(deserializer)?;
        let bytes = value.as_str().and_then(|text| STANDARD.decode(text).ok());
        bytes
            .and_then(|bytes| bytes.try_into().ok())
            .map(Self)
            .ok_or_else(|| {
                serde::de::Error::custom("WireGuard key must be a base64-encoded 32-byte value")
            })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct WireguardPeer {
    pub public_key: WireguardKey,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pre_shared_key: Option<WireguardKey>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub endpoint: Option<String>,
    pub allowed_ips: Vec<String>,
    #[serde(default)]
    pub persistent_keepalive: u16,
}

#[derive(Debug, Clone, Serialize)]
pub struct WireguardInbound {
    #[serde(skip)]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "super::common::is_false")]
    pub sniff: bool,
    pub rules: NoneOrSome<ResolvedRuleConfig>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dns: Option<ResolvedDnsConfig>,
}

/// A validated device, private to one configuration generation.
#[derive(Debug, Clone, Serialize)]
pub struct WireguardDeviceConfig {
    pub id: String,
    pub private_key: WireguardKey,
    pub addresses: Vec<String>,
    pub peers: Vec<WireguardPeer>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub listen: Option<SocketAddr>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bind_interface: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub peer_client_chain: Option<ResolvedClientChain>,
    /// The effective MTU, after deriving the default from the obfuscation overhead.
    pub mtu: u16,
    /// True when the MTU was derived, not written, and the overhead pushed it to the floor.
    #[serde(skip)]
    pub(crate) mtu_clamped: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub amnezia: Option<AmneziaSettings>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub phobos: Option<PhobosSettings>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inbound: Option<WireguardInbound>,
    #[serde(default)]
    pub resource_limits: TunResourceLimits,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct WireguardClientRecord<C> {
    pub private_key: WireguardKey,
    pub public_key: WireguardKey,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pre_shared_key: Option<WireguardKey>,
    pub addresses: Vec<String>,
    #[serde(default = "default_allowed_ips")]
    pub allowed_ips: Vec<String>,
    #[serde(default)]
    pub persistent_keepalive: u16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mtu: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub amnezia: Option<AmneziaSettings>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub phobos: Option<PhobosSettings>,
    #[serde(
        default = "default_resource_limits",
        deserialize_with = "deserialize_resource_limits"
    )]
    pub resource_limits: TunResourceLimits,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub peer_client_chain: Option<C>,
}

pub type WireguardClientConfig = WireguardClientRecord<ClientChain>;

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct WireguardServerRecord<C> {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wireguard_name: Option<String>,
    pub private_key: WireguardKey,
    pub addresses: Vec<String>,
    pub peers: Vec<WireguardPeer>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mtu: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub amnezia: Option<AmneziaSettings>,
    /// Accepted only to report that Phobos is client-only. The content is discarded, so a
    /// pasted Phobos key never reaches `Debug`.
    #[serde(default, skip_serializing)]
    pub phobos: Option<serde::de::IgnoredAny>,
    #[serde(
        default = "default_resource_limits",
        deserialize_with = "deserialize_resource_limits"
    )]
    pub resource_limits: TunResourceLimits,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bind_interface: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub peer_client_chain: Option<C>,
}

pub type WireguardServerConfig = WireguardServerRecord<ClientChain>;

fn default_allowed_ips() -> Vec<String> {
    vec!["0.0.0.0/0".into(), "::/0".into()]
}

#[cfg(target_os = "ios")]
const DEFAULT_TCP_BUFFER_SIZE: usize = 32 * 1024;
#[cfg(not(target_os = "ios"))]
const DEFAULT_TCP_BUFFER_SIZE: usize = 128 * 1024;

#[cfg(target_os = "ios")]
const DEFAULT_TCP_MEMORY_BYTES: usize = 32 * 1024 * 1024;
#[cfg(not(target_os = "ios"))]
const DEFAULT_TCP_MEMORY_BYTES: usize = 128 * 1024 * 1024;

fn default_resource_limits() -> TunResourceLimits {
    TunResourceLimits {
        tcp_buffer_size: DEFAULT_TCP_BUFFER_SIZE,
        ..Default::default()
    }
}

fn deserialize_resource_limits<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<TunResourceLimits, D::Error> {
    // Preserves WireGuard's buffer default when only other limits are specified.
    let mut limits = serde_yaml::Mapping::deserialize(deserializer)?;
    limits
        .entry("tcp_buffer_size".into())
        .or_insert_with(|| default_resource_limits().tcp_buffer_size.into());
    TunResourceLimits::deserialize(serde_yaml::Value::Mapping(limits))
        .map_err(serde::de::Error::custom)
}

impl ResolvedWireguardClientConfig {
    pub(crate) fn device(
        &self,
        address: &crate::address::NetLocation,
        bind_interface: Option<String>,
    ) -> WireguardDeviceConfig {
        WireguardDeviceConfig {
            id: self.endpoint_id.clone(),
            private_key: self.private_key.clone(),
            addresses: self.addresses.clone(),
            peers: vec![WireguardPeer {
                public_key: self.public_key.clone(),
                pre_shared_key: self.pre_shared_key.clone(),
                endpoint: Some(address.to_string()),
                allowed_ips: self.allowed_ips.clone(),
                persistent_keepalive: self.persistent_keepalive,
            }],
            listen: None,
            bind_interface,
            peer_client_chain: self.peer_client_chain.clone(),
            mtu: effective_mtu(self.mtu, self.obfuscation_overhead()),
            mtu_clamped: derived_mtu_is_clamped(self.mtu, self.obfuscation_overhead()),
            amnezia: self.amnezia.clone(),
            phobos: self.phobos.clone(),
            inbound: None,
            resource_limits: self.resource_limits.clone(),
        }
    }
}

impl<C> WireguardServerRecord<C> {
    #[cfg(unix)]
    pub(crate) fn server_id(&self) -> String {
        use base64::engine::general_purpose::URL_SAFE_NO_PAD;

        if let Some(name) = self
            .wireguard_name
            .as_deref()
            .filter(|name| !name.is_empty())
        {
            format!("server:name:{}", URL_SAFE_NO_PAD.encode(name))
        } else {
            use gotatun::x25519::{PublicKey, StaticSecret};

            let public_key = PublicKey::from(&StaticSecret::from(self.private_key.0));
            format!(
                "server:key:{}",
                URL_SAFE_NO_PAD.encode(public_key.as_bytes())
            )
        }
    }

    fn listen(&self, bind: &super::BindLocation) -> io::Result<Option<SocketAddr>> {
        let listen = match bind {
            super::BindLocation::Unspecified {} if self.peer_client_chain.is_some() => None,
            super::BindLocation::Address(addresses) if addresses.iter().count() == 1 => {
                let address = addresses.iter().next().unwrap();
                let listen = address
                    .literal_socket_addr()
                    .filter(|address| address.port() != 0)
                    .ok_or_else(|| {
                        invalid("WireGuard server requires one nonzero literal UDP listen address")
                    })?;
                Some(listen)
            }
            _ => {
                return Err(invalid(
                    "WireGuard server requires one literal UDP listen address, or peer_client_chain without an address",
                ));
            }
        };
        if self.peer_client_chain.is_some()
            && self.peers.iter().any(|peer| peer.persistent_keepalive == 0)
        {
            return Err(invalid(
                "WireGuard server peer_client_chain requires persistent_keepalive for every peer",
            ));
        }
        Ok(listen)
    }

    pub(crate) fn validate_device(
        &self,
        bind: &super::BindLocation,
        rules_empty: bool,
    ) -> io::Result<()> {
        if self.phobos.is_some() {
            return Err(invalid("WireGuard phobos is client-only"));
        }
        DeviceValidation {
            private_key: &self.private_key,
            addresses: &self.addresses,
            peers: &self.peers,
            listen: self.listen(bind)?,
            bind_interface: self.bind_interface.as_deref(),
            has_carrier: self.peer_client_chain.is_some(),
            mtu: effective_mtu(self.mtu, obfuscation_overhead(self.amnezia.as_ref(), None)),
            amnezia: self.amnezia.as_ref(),
            phobos: None,
            resource_limits: &self.resource_limits,
            empty_rules: rules_empty,
        }
        .validate()
    }
}

impl ResolvedWireguardServerConfig {
    pub(crate) fn device(
        &self,
        server: &ResolvedServerConfig,
    ) -> io::Result<WireguardDeviceConfig> {
        let listen = self.listen(&server.bind_location)?;
        Ok(WireguardDeviceConfig {
            id: String::new(),
            private_key: self.private_key.clone(),
            addresses: self.addresses.clone(),
            peers: self.peers.clone(),
            listen,
            bind_interface: self.bind_interface.clone(),
            peer_client_chain: self.peer_client_chain.clone(),
            mtu: effective_mtu(self.mtu, obfuscation_overhead(self.amnezia.as_ref(), None)),
            mtu_clamped: derived_mtu_is_clamped(
                self.mtu,
                obfuscation_overhead(self.amnezia.as_ref(), None),
            ),
            amnezia: self.amnezia.clone(),
            phobos: None,
            inbound: Some(WireguardInbound {
                name: server.name.clone(),
                sniff: server.sniff,
                rules: server.rules.clone(),
                dns: server.dns.clone(),
            }),
            resource_limits: self.resource_limits.clone(),
        })
    }
}

const DEFAULT_MTU: u16 = 1408;
const MIN_MTU: u16 = 1280;

/// The explicit MTU, or the default less the obfuscation overhead, never below 1280.
pub(crate) fn effective_mtu(explicit: Option<u16>, overhead: u16) -> u16 {
    explicit.unwrap_or_else(|| DEFAULT_MTU.saturating_sub(overhead).max(MIN_MTU))
}

/// Only a derived MTU can be clamped: an explicit one is used as written.
fn derived_mtu_is_clamped(explicit: Option<u16>, overhead: u16) -> bool {
    explicit.is_none() && DEFAULT_MTU.saturating_sub(overhead) < MIN_MTU
}

fn obfuscation_overhead(amnezia: Option<&AmneziaSettings>, phobos: Option<&PhobosSettings>) -> u16 {
    // Saturates: both blocks may still be set here, before the mutual-exclusion check.
    amnezia
        .map_or(0, AmneziaSettings::transport_overhead)
        .saturating_add(
            phobos
                .and_then(|phobos| phobos.masking)
                .map_or(0, super::PhobosMasking::overhead),
        )
}

pub(crate) fn invalid(message: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message.into())
}

impl WireguardDeviceConfig {
    #[cfg(unix)]
    pub(crate) fn can_reach_endpoint(&self, endpoint: SocketAddr) -> bool {
        can_reach_endpoint(self.listen, endpoint)
    }

    pub fn limits(&self) -> TunResourceLimits {
        device_limits(&self.resource_limits)
    }

    /// Bytes this device adds to a full-size packet once the handshake is done. Content
    /// padding and trailers are not counted: the fork never pads a packet past the tunnel MTU.
    pub(crate) fn steady_overhead(&self) -> u16 {
        obfuscation_overhead(self.amnezia.as_ref(), self.phobos.as_ref())
    }

    pub fn validate(&self) -> io::Result<()> {
        DeviceValidation {
            private_key: &self.private_key,
            addresses: &self.addresses,
            peers: &self.peers,
            listen: self.listen,
            bind_interface: self.bind_interface.as_deref(),
            has_carrier: self.peer_client_chain.is_some(),
            mtu: self.mtu,
            amnezia: self.amnezia.as_ref(),
            phobos: self.phobos.as_ref(),
            resource_limits: &self.resource_limits,
            empty_rules: self
                .inbound
                .as_ref()
                .is_some_and(|inbound| inbound.rules.is_empty()),
        }
        .validate()
    }
}

struct DeviceValidation<'a> {
    private_key: &'a WireguardKey,
    addresses: &'a [String],
    peers: &'a [WireguardPeer],
    listen: Option<SocketAddr>,
    bind_interface: Option<&'a str>,
    has_carrier: bool,
    mtu: u16,
    amnezia: Option<&'a AmneziaSettings>,
    phobos: Option<&'a PhobosSettings>,
    resource_limits: &'a TunResourceLimits,
    empty_rules: bool,
}

impl DeviceValidation<'_> {
    fn validate(&self) -> io::Result<()> {
        if !cfg!(unix) {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "WireGuard requires Unix",
            ));
        }
        if self.peers.is_empty() || self.addresses.is_empty() {
            return Err(invalid("WireGuard requires local addresses and peers"));
        }
        // Invalid blocks report their own error before the exclusion rule is applied.
        #[cfg(unix)]
        {
            if let Some(amnezia) = self.amnezia {
                amnezia.to_gotatun()?;
            }
            if let Some(phobos) = self.phobos {
                phobos.to_gotatun()?;
            }
        }
        // A plain `amnezia` block behaves as no block, here and after lowering.
        if self.amnezia.is_some_and(|amnezia| !amnezia.is_plain()) && self.phobos.is_some() {
            return Err(invalid(
                "WireGuard amnezia and phobos are mutually exclusive",
            ));
        }
        if !(1280..=1420).contains(&self.mtu) {
            return Err(invalid("WireGuard MTU must be between 1280 and 1420"));
        }
        device_limits(self.resource_limits).validate()?;
        if self.has_carrier {
            if self.listen.is_some() || self.bind_interface.is_some() {
                return Err(invalid(
                    "WireGuard peer_client_chain conflicts with listen and bind_interface",
                ));
            }
            if self.peers.iter().any(|peer| peer.endpoint.is_none()) {
                return Err(invalid(
                    "WireGuard peer_client_chain requires an endpoint for every peer",
                ));
            }
        }
        if self.empty_rules {
            return Err(invalid("WireGuard server requires nonempty explicit rules"));
        }
        #[cfg(not(any(target_os = "linux", target_os = "android", target_os = "fuchsia")))]
        if self.bind_interface.is_some() {
            return Err(invalid(
                "WireGuard bind_interface is unsupported on this platform",
            ));
        }
        #[cfg(unix)]
        {
            use gotatun::x25519::{PublicKey, StaticSecret};
            use ipnetwork::IpNetwork;
            let mut families = HashSet::new();
            for address in self.addresses {
                let network: IpNetwork = address
                    .parse()
                    .map_err(|_| invalid("invalid WireGuard local CIDR"))?;
                if network.ip().to_canonical() != network.ip() {
                    return Err(invalid(
                        "WireGuard local addresses must not be IPv4-mapped IPv6",
                    ));
                }
                if !families.insert(network.is_ipv4())
                    || !smoltcp::wire::IpAddress::from(network.ip()).is_unicast()
                {
                    return Err(invalid(
                        "WireGuard requires at most one unicast local address per family",
                    ));
                }
            }
            let secret = StaticSecret::from(self.private_key.0);
            let own_key = PublicKey::from(&secret);
            let mut keys = HashSet::new();
            let mut ranges: Vec<(usize, IpNetwork)> = Vec::new();
            for (index, peer) in self.peers.iter().enumerate() {
                if !secret
                    .diffie_hellman(&PublicKey::from(peer.public_key.0))
                    .was_contributory()
                {
                    return Err(invalid("WireGuard peer key is non-contributory"));
                }
                if peer.public_key.0 == *own_key.as_bytes() || !keys.insert(peer.public_key.0) {
                    return Err(invalid(
                        "WireGuard peer key is duplicated or equals the local public key",
                    ));
                }
                if peer.allowed_ips.is_empty() {
                    return Err(invalid("WireGuard peer requires allowed_ips"));
                }
                if let Some(endpoint) = &peer.endpoint {
                    let location = crate::address::NetLocation::from_str(endpoint, None)
                        .map_err(|_| invalid("invalid WireGuard peer endpoint"))?;
                    if location.port() == 0 {
                        return Err(invalid("WireGuard peer endpoint requires a nonzero port"));
                    }
                    if location
                        .to_socket_addr_nonblocking()
                        .is_some_and(|address| !can_reach_endpoint(self.listen, address))
                    {
                        return Err(invalid(
                            "WireGuard peer endpoint is incompatible with the listen address",
                        ));
                    }
                }
                for prefix in &peer.allowed_ips {
                    let network: IpNetwork = prefix
                        .parse()
                        .map_err(|_| invalid("invalid WireGuard allowed_ips CIDR"))?;
                    if ranges.iter().any(|(other, range)| {
                        *other != index
                            && (range.contains(network.network())
                                || network.contains(range.network()))
                    }) {
                        return Err(invalid("WireGuard allowed_ips overlap between peers"));
                    }
                    ranges.push((index, network));
                }
            }
        }
        Ok(())
    }
}

#[cfg(unix)]
pub(crate) fn can_reach_endpoint(listen: Option<SocketAddr>, endpoint: SocketAddr) -> bool {
    listen.is_none_or(|listen| {
        let listen_ip = listen.ip().to_canonical();
        let endpoint_ip = endpoint.ip().to_canonical();
        listen_ip.is_ipv4() == endpoint_ip.is_ipv4()
            || listen_ip.is_ipv6() && listen_ip.is_unspecified()
    })
}

pub(crate) fn device_limits(resource_limits: &TunResourceLimits) -> TunResourceLimits {
    let mut limits = resource_limits.clone();
    limits
        .tcp_memory_bytes
        .get_or_insert(DEFAULT_TCP_MEMORY_BYTES);
    limits.max_tcp_connections.get_or_insert(256);
    limits.max_udp_sessions.get_or_insert(1024);
    limits.max_udp_destinations.get_or_insert(4096);
    limits.max_udp_destinations_per_session.get_or_insert(64);
    limits.max_udp_queued_bytes.get_or_insert(8 * 1024 * 1024);
    limits
}

impl<C> WireguardClientRecord<C> {
    pub(crate) fn obfuscation_overhead(&self) -> u16 {
        obfuscation_overhead(self.amnezia.as_ref(), self.phobos.as_ref())
    }

    pub(crate) fn validate_device(
        &self,
        address: &crate::address::NetLocation,
        bind_interface: Option<&str>,
    ) -> io::Result<()> {
        let peer = WireguardPeer {
            public_key: self.public_key.clone(),
            pre_shared_key: self.pre_shared_key.clone(),
            endpoint: Some(address.to_string()),
            allowed_ips: self.allowed_ips.clone(),
            persistent_keepalive: self.persistent_keepalive,
        };
        DeviceValidation {
            private_key: &self.private_key,
            addresses: &self.addresses,
            peers: &[peer],
            listen: None,
            bind_interface,
            has_carrier: self.peer_client_chain.is_some(),
            mtu: effective_mtu(self.mtu, self.obfuscation_overhead()),
            amnezia: self.amnezia.as_ref(),
            phobos: self.phobos.as_ref(),
            resource_limits: &self.resource_limits,
            empty_rules: false,
        }
        .validate()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wireguard_buffer_defaults_preserve_admission_and_explicit_overrides() {
        use serde_json::json;

        #[cfg(target_os = "ios")]
        let (expected_buf, larger_buf, larger_conns, mem_32m_conns) = (32768, 131072, 64, 256);
        #[cfg(not(target_os = "ios"))]
        let (expected_buf, larger_buf, larger_conns, mem_32m_conns) = (131072, 262144, 128, 64);

        for server in [false, true] {
            for (limits, buffer, connections) in [
                (None, expected_buf, 256),
                (Some(json!({})), expected_buf, 256),
                (Some(json!({"max_tcp_connections": 17})), expected_buf, 17),
                (
                    Some(json!({"tcp_memory_bytes": 33554432})),
                    expected_buf,
                    mem_32m_conns,
                ),
                (Some(json!({"tcp_buffer_size": 32768})), 32768, 256),
                (
                    Some(json!({"tcp_buffer_size": larger_buf})),
                    larger_buf,
                    larger_conns,
                ),
                (
                    Some(json!({"tcp_buffer_size": 262144, "tcp_memory_bytes": 268435456})),
                    262144,
                    256,
                ),
            ] {
                let mut value = json!({
                    "private_key": STANDARD.encode([7; 32]),
                    "addresses": ["10.77.0.1/32"],
                });
                if server {
                    value["peers"] = json!([]);
                } else {
                    value["public_key"] = json!(STANDARD.encode([8; 32]));
                }
                if let Some(limits) = limits {
                    value["resource_limits"] = limits;
                }
                let yaml = serde_yaml::to_string(&value).unwrap();
                let (from_yaml, from_json) = if server {
                    (
                        serde_yaml::from_str::<WireguardServerRecord<()>>(&yaml)
                            .unwrap()
                            .resource_limits,
                        serde_json::from_value::<WireguardServerRecord<()>>(value)
                            .unwrap()
                            .resource_limits,
                    )
                } else {
                    (
                        serde_yaml::from_str::<WireguardClientRecord<()>>(&yaml)
                            .unwrap()
                            .resource_limits,
                        serde_json::from_value::<WireguardClientRecord<()>>(value)
                            .unwrap()
                            .resource_limits,
                    )
                };
                for limits in [from_yaml, from_json] {
                    assert_eq!(limits.tcp_buffer_size, buffer);
                    let limits = device_limits(&limits);
                    limits.validate().unwrap();
                    assert_eq!(limits.tcp_connection_limit(), Some(connections));
                }
            }
        }
    }

    #[test]
    fn wireguard_resource_limits_reject_unknown_fields_and_preserve_invalid_buffers() {
        for yaml in [
            "{unknown: 1}",
            "{tcp_buffer_size: null}",
            "{tcp_buffer_size: -1}",
        ] {
            let deserializer = serde_yaml::Deserializer::from_str(yaml);
            assert!(deserialize_resource_limits(deserializer).is_err());
        }
        let deserializer = serde_yaml::Deserializer::from_str("{tcp_buffer_size: 0}");
        let limits = deserialize_resource_limits(deserializer).unwrap();
        assert_eq!(limits.tcp_buffer_size, 0);
        assert!(device_limits(&limits).validate().is_err());
    }

    #[test]
    fn keys_roundtrip_without_debug_or_error_disclosure() {
        let secret = STANDARD.encode([7; 32]);
        let key: WireguardKey = serde_yaml::from_str(&secret).unwrap();
        assert!(!format!("{key:?}").contains(&secret));
        let restored: WireguardKey =
            serde_yaml::from_str(&serde_yaml::to_string(&key).unwrap()).unwrap();
        assert_eq!(key.0, restored.0);
        for value in ["secret-value", "12345", "[secret-value]", "''"] {
            let error = serde_yaml::from_str::<WireguardKey>(value)
                .unwrap_err()
                .to_string();
            assert!(!error.contains("secret-value"));
        }
    }
}
