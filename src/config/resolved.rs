//! Routing output of configuration compilation. These types are not input syntax.
//!
//! Source and resolved records are distinct despite sharing their settings layout.
//! ```compile_fail
//! use shoes::config::{ClientConfig, resolved::ResolvedClientConfig};
//! let source: ClientConfig = ResolvedClientConfig::default();
//! ```
//!
//! Resolved output cannot be parsed as configuration.
//! ```compile_fail
//! use shoes::config::resolved::ResolvedClientConfig;
//! let _: ResolvedClientConfig = serde_yaml::from_str("{}").unwrap();
//! ```
//!
//! Carrier routes cannot reintroduce source syntax through a resolved client.
//! ```compile_fail
//! use shoes::config::{ClientChain, resolved::ResolvedWireguardClientConfig};
//! fn replace_carrier(client: &mut ResolvedWireguardClientConfig, source: ClientChain) {
//!     client.peer_client_chain = Some(source);
//! }
//! ```

//! Source routes cannot contain resolved choices.
//! ```compile_fail
//! use shoes::config::{ClientChainHop, resolved::ResolvedClientChoice};
//! fn source(choice: ResolvedClientChoice) -> ClientChainHop {
//!     ClientChainHop::Choice(Box::new(choice))
//! }
//! ```
//!
//! Executable routes cannot contain source chains.
//! ```compile_fail
//! use shoes::config::{ClientChain, resolved::ResolvedClientChain};
//! fn execute(_: ResolvedClientChain) {}
//! execute(ClientChain::default());
//! ```
//!
//! Valid counterparts verify imports and field access independently of the
//! rejection tests, which cannot match diagnostic codes on stable Rust.
//! ```no_run
//! use shoes::config::{ClientChain, ClientChainHop, ClientConfig, ConfigSelection};
//! use shoes::config::resolved::{
//!     ResolvedClientChain, ResolvedClientChoice, ResolvedClientConfig,
//!     ResolvedClientHop, ResolvedWireguardClientConfig,
//! };
//! let _: ClientConfig = ClientConfig::default();
//! let _: ResolvedClientConfig = ResolvedClientConfig::default();
//! let _: ClientChain = ClientChain::default();
//! fn parse_source(yaml: &str) -> Result<ClientConfig, serde_yaml::Error> {
//!     serde_yaml::from_str(yaml)
//! }
//! fn replace_carrier(client: &mut ResolvedWireguardClientConfig, route: ResolvedClientChain) {
//!     client.peer_client_chain = Some(route);
//! }
//! fn source(client: ClientConfig) -> ClientChainHop {
//!     ClientChainHop::Single(ConfigSelection::Config(client))
//! }
//! fn resolved(choice: ResolvedClientChoice) -> ResolvedClientHop {
//!     ResolvedClientHop::Choice(Box::new(choice))
//! }
//! fn execute(_: ResolvedClientChain) {}
//! execute(ResolvedClientChain::default());
//! ```

use serde::Serialize;

use super::GroupType;
use super::types::{client, rules, server, tun, wireguard, xhttp};
use crate::option_util::OneOrSome;

pub use client::ResolvedClientProxyConfig;
pub use server::ResolvedServerProxyConfig;

pub type ResolvedClientConfig = client::ClientRecord<ResolvedClientProxyConfig>;
pub type ResolvedTlsClientConfig = client::TlsClientRecord<ResolvedClientProxyConfig>;
pub type ResolvedWebsocketClientConfig = client::WebsocketClientRecord<ResolvedClientProxyConfig>;
pub type ResolvedXhttpClientConfig = xhttp::XhttpClientRecord<ResolvedClientProxyConfig>;
pub type ResolvedXhttpServerConfig = xhttp::XhttpServerRecord<ResolvedServerProxyConfig>;
#[derive(Debug, Clone, Serialize)]
pub struct ResolvedMasqueClientConfig {
    #[serde(flatten)]
    pub(crate) settings: client::MasqueClientConfig<ResolvedClientChain>,
    #[serde(skip)]
    pub(crate) endpoint_id: String,
    #[serde(skip)]
    pub(crate) connector: Option<std::sync::Arc<dyn crate::tcp::socket_connector::SocketConnector>>,
}

impl std::ops::Deref for ResolvedMasqueClientConfig {
    type Target = client::MasqueClientConfig<ResolvedClientChain>;
    fn deref(&self) -> &Self::Target {
        &self.settings
    }
}

impl std::ops::DerefMut for ResolvedMasqueClientConfig {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.settings
    }
}

impl From<ResolvedMasqueClientConfig> for client::MasqueClientConfig<ResolvedClientChain> {
    fn from(config: ResolvedMasqueClientConfig) -> Self {
        config.settings
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct ResolvedWireguardClientConfig {
    #[serde(flatten)]
    pub(crate) settings: wireguard::WireguardClientRecord<ResolvedClientChain>,
    #[cfg(unix)]
    #[serde(skip)]
    pub(crate) endpoint_id: String,
    #[serde(skip)]
    pub(crate) connector: Option<std::sync::Arc<dyn crate::tcp::socket_connector::SocketConnector>>,
}

impl std::ops::Deref for ResolvedWireguardClientConfig {
    type Target = wireguard::WireguardClientRecord<ResolvedClientChain>;
    fn deref(&self) -> &Self::Target {
        &self.settings
    }
}

impl std::ops::DerefMut for ResolvedWireguardClientConfig {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.settings
    }
}
pub type ResolvedWireguardServerConfig = wireguard::WireguardServerRecord<ResolvedClientChain>;

pub type ResolvedRuleConfig = rules::RuleRecord<ResolvedClientChain>;
pub type ResolvedRuleActionConfig = rules::RuleActionRecord<ResolvedClientChain>;
pub type ResolvedServerConfig =
    server::ServerRecord<ResolvedServerProxyConfig, ResolvedRuleConfig, ResolvedDnsConfig, u32>;
pub type ResolvedTunConfig = tun::TunRecord<ResolvedRuleConfig, ResolvedDnsConfig>;
pub type ResolvedTlsServerConfig =
    server::TlsServerRecord<ResolvedServerProxyConfig, ResolvedRuleConfig>;
pub type ResolvedWebsocketServerConfig =
    server::WebsocketServerRecord<ResolvedServerProxyConfig, ResolvedRuleConfig>;
// Keeps the original spelling for exports while runtime consumers use the parsed value.
#[derive(Clone, Serialize)]
#[serde(transparent)]
pub struct Compiled<T> {
    spelling: String,
    #[serde(skip)]
    pub(crate) value: T,
}

impl<T> Compiled<T> {
    pub(crate) fn new(spelling: String, value: T) -> Self {
        Self { spelling, value }
    }
}

impl<T> std::fmt::Debug for Compiled<T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("<redacted>")
    }
}

impl<T: PartialEq> PartialEq for Compiled<T> {
    fn eq(&self, other: &Self) -> bool {
        self.value == other.value
    }
}

impl Compiled<[u8; 16]> {
    pub(crate) fn uuid(text: String) -> std::io::Result<Self> {
        let bytes = crate::uuid_util::parse_uuid(&text)?
            .try_into()
            .map_err(|_| std::io::Error::other("invalid UUID length"))?;
        Ok(Self::new(text, bytes))
    }
}

#[derive(Debug, Clone, Serialize, PartialEq)]
#[serde(transparent)]
pub struct VmessCipher(pub(crate) Compiled<crate::vmess::DataCipher>);

impl TryFrom<String> for VmessCipher {
    type Error = std::io::Error;
    fn try_from(text: String) -> Result<Self, Self::Error> {
        let value = text.parse::<crate::vmess::DataCipher>()?;
        Ok(Self(Compiled::new(text, value)))
    }
}

#[derive(Clone, Serialize)]
pub struct ResolvedRealityServerConfig {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mldsa65_seed: Option<Compiled<std::sync::Arc<aws_lc_rs::signature::PqdsaKeyPair>>>,
    pub private_key: Compiled<[u8; 32]>,
    pub short_ids: OneOrSome<Compiled<[u8; 8]>>,
    pub dest: crate::address::NetLocation,
    pub max_time_diff: Option<u64>,
    pub min_client_version: Option<[u8; 3]>,
    pub max_client_version: Option<[u8; 3]>,
    pub cipher_suites: crate::option_util::NoneOrSome<crate::reality::CipherSuite>,
    pub vision: bool,
    pub protocol: ResolvedServerProxyConfig,
    pub dest_client_chain: crate::option_util::NoneOrSome<ResolvedClientHop>,
    pub override_rules: crate::option_util::NoneOrSome<ResolvedRuleConfig>,
}
impl std::fmt::Debug for ResolvedRealityServerConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ResolvedRealityServerConfig")
            .field("dest", &self.dest)
            .field("vision", &self.vision)
            .finish_non_exhaustive()
    }
}
pub type ResolvedShadowTlsServerConfig = server::ShadowTlsServerRecord<
    ResolvedServerProxyConfig,
    ResolvedRuleConfig,
    ResolvedShadowTlsServerHandshakeConfig,
>;
pub type ResolvedShadowTlsRemoteHandshake =
    server::ShadowTlsRemoteHandshakeRecord<ResolvedClientHop>;

#[derive(Debug, Clone, Serialize)]
#[serde(untagged)]
#[allow(clippy::large_enum_variant)]
pub enum ResolvedShadowTlsServerHandshakeConfig {
    Local(server::ShadowTlsLocalHandshake),
    Remote(ResolvedShadowTlsRemoteHandshake),
}

#[derive(Debug, Clone)]
#[allow(clippy::large_enum_variant)]
pub enum ResolvedConfig {
    Server(ResolvedServerConfig),
    TunServer(ResolvedTunConfig),
}

#[derive(Debug, Clone, Serialize)]
pub struct ResolvedDnsConfig {
    pub group: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ChainPlan<C> {
    #[serde(rename = "chain")]
    pub(crate) hops: OneOrSome<HopPlan<C>>,
}

#[derive(Debug, Clone, Serialize, PartialEq)]
#[serde(untagged)]
pub enum HopPlan<C> {
    Single(C),
    Choice(Box<ChoicePlan<C>>),
}

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct ChoicePlan<C> {
    pub(crate) name: String,
    pub(crate) group_type: GroupType,
    pub(crate) labels: Vec<String>,
    pub(crate) members: Vec<ChainPlan<C>>,
}

pub type ResolvedClientChain = ChainPlan<ResolvedClientConfig>;
pub type ResolvedClientHop = HopPlan<ResolvedClientConfig>;
pub type ResolvedClientChoice = ChoicePlan<ResolvedClientConfig>;

impl Default for ResolvedClientConfig {
    fn default() -> Self {
        Self {
            name: None,
            control: None,
            bind_interface: crate::option_util::NoneOrOne::None,
            address: super::types::common::unspecified_address(),
            protocol: ResolvedClientProxyConfig::Direct,
            transport: super::Transport::default(),
            tcp_settings: None,
            quic_settings: None,
        }
    }
}

impl Default for ResolvedClientChain {
    fn default() -> Self {
        Self {
            hops: OneOrSome::One(HopPlan::Single(ResolvedClientConfig::default())),
        }
    }
}

impl Default for ResolvedRuleConfig {
    fn default() -> Self {
        Self {
            criteria: super::rules::RuleCriteria::default(),
            action: ResolvedRuleActionConfig::Allow {
                override_address: None,
                client_chains: crate::option_util::NoneOrSome::One(ResolvedClientChain::default()),
            },
        }
    }
}

impl ResolvedDnsConfig {
    pub fn resolved_group(&self) -> Option<&str> {
        self.group.as_deref()
    }
}

impl<C: PartialEq> PartialEq for ChainPlan<C> {
    fn eq(&self, other: &Self) -> bool {
        self.hops.as_slice() == other.hops.as_slice()
    }
}
// Device IDs and prepared connectors belong to one running generation.
impl PartialEq for ResolvedMasqueClientConfig {
    fn eq(&self, other: &Self) -> bool {
        self.settings == other.settings
    }
}

impl PartialEq for ResolvedWireguardClientConfig {
    fn eq(&self, other: &Self) -> bool {
        self.settings == other.settings
    }
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod typed_tests {
    use super::*;

    #[test]
    fn compiled_uuid_keeps_export_spelling_and_redacts_debug() {
        let spelling = "550E8400E29B41D4A716446655440000";
        let id = Compiled::uuid(spelling.to_owned()).unwrap();
        assert_eq!(
            id.value,
            *uuid::Uuid::parse_str(spelling).unwrap().as_bytes()
        );
        assert_eq!(serde_json::to_value(&id).unwrap(), spelling);
        assert_eq!(format!("{id:#?}"), "<redacted>");
        assert_eq!(
            Compiled::uuid("bad".into()).unwrap_err().to_string(),
            "Invalid uuid: bad"
        );
    }
}
