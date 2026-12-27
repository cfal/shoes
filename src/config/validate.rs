//! Configuration validation - validates configs and creates final ServerConfigs.

use std::collections::{HashMap, HashSet};

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;

use crate::address::Address;
use crate::dns::{ParsedDnsUrl, tendns_resolver::classify};
use crate::option_util::{NoneOrOne, NoneOrSome, OneOrSome};
use crate::reality::{decode_private_key, decode_short_id};
use crate::thread_util::get_num_threads;

use super::compiler::{self, DraftClient};
use super::plan_ops;
use super::resolved::*;

use super::pem::{embed_optional_pem_from_map, embed_pem_from_map};
use super::types::{
    BindLocation, ClientChain, ClientChainHop, ClientConfig, ClientProxyConfig, Config,
    ConfigSelection, DEFAULT_REALITY_SHORT_ID, DnsConfig, DnsConfigGroup, DnsServerSpec,
    ExpandedDnsGroup, ExpandedDnsSpec, GlobalLimits, PemSource, RuleActionConfig, RuleConfig,
    ServerConfig, ServerProxyConfig, ServerQuicConfig, ShadowTlsServerHandshakeConfig,
    ShadowsocksConfig, TlsServerConfig, Transport, TunConfig, direct_allow_rule,
};

const MIN_TLS_BUFFER_SIZE: usize = 16 * 1024;

/// Result of config validation containing server configs and expanded DNS groups.
/// DNS resolvers are built at runtime from the expanded groups.
pub struct ValidatedConfigs {
    pub catalog: Option<crate::control::catalog::Catalog>,
    pub control: super::ControlConfig,
    pub certificates: Vec<std::sync::Arc<crate::certificates::Source>>,
    pub reload_files: Vec<std::path::PathBuf>,
    pub global_limits: GlobalLimits,
    pub ntp: Option<super::NtpConfig>,
    pub configs: Vec<ResolvedConfig>,
    /// Expanded DNS groups in topological order (bootstrap deps first).
    pub dns_groups: super::DnsGroups,
    pub wireguard_endpoints: Vec<super::types::wireguard::WireguardDeviceConfig>,
    pub(crate) masque_endpoints: Vec<super::masque_devices::MasqueEndpointConfig>,
    pub(crate) remote_rules: Vec<crate::rule_set::ResolvedRuleSource>,
    pub(crate) rule_cache_dir: Option<std::path::PathBuf>,
}

impl ValidatedConfigs {
    #[cfg(any(target_os = "android", target_os = "ios", feature = "ffi", test))]
    pub(crate) fn validate_ffi_support(&self) -> std::io::Result<()> {
        if self
            .configs
            .iter()
            .any(|config| matches!(config, ResolvedConfig::TunServer(tun) if tun.auto_route))
        {
            return Err(std::io::Error::new(
                std::io::ErrorKind::Unsupported,
                "managed TUN requires the CLI process lifecycle; FFI hosts must manage their own network",
            ));
        }
        self.control.reject_ffi()?;
        if self
            .catalog
            .as_ref()
            .is_some_and(|catalog| !catalog.selection.automatic.0.is_empty())
        {
            return Err(std::io::Error::new(
                std::io::ErrorKind::Unsupported,
                "url-test groups require the process runtime and are not supported by FFI",
            ));
        }
        Ok(())
    }
}

/// Validates configs and returns startable server configs with expanded DNS groups.
///
/// This function:
/// - Builds client_groups and rule_groups from ClientConfigGroup and RuleConfigGroup entries
/// - Resolves group references using topological sort
/// - Collects named PEMs
/// - Expands DNS groups (composition, client chains) and validates them
/// - Validates all ServerConfigs and TunConfigs against the groups and PEMs
/// - Returns ValidatedConfigs containing configs and expanded DNS groups
pub fn create_server_configs(all_configs: Vec<Config>) -> std::io::Result<ValidatedConfigs> {
    compile(all_configs, None)
}

// Rules need their sources loaded before group expansion. DNS chains need resolved
// clients, and downloads and inbounds need the complete set of DNS names.
pub(super) fn compile(
    mut all_configs: Vec<Config>,
    memory: Option<crate::rule_set::MemorySources>,
) -> std::io::Result<ValidatedConfigs> {
    crate::rule_set::validate_remote_paths(&mut all_configs, &[])?;
    let rule_cache_dir = crate::rule_set::cache_directory(&all_configs)?;

    let certificates = crate::certificates::configure(&mut all_configs)?;
    let mut catalog = crate::control::catalog::CatalogDraft::capture(&mut all_configs)?;
    let mut compiler = crate::rules::Compiler::default();
    compiler.memory = memory.or_else(|| rule_cache_dir.is_none().then(Default::default));
    let mut reload_files = crate::rule_set::dependencies(&mut all_configs)?;
    reload_files.extend(super::pem_reload_dependencies(&mut all_configs)?);
    let remote_rules = crate::rule_set::normalize_sources(&mut all_configs, &mut compiler)?;
    crate::rule_set::load(&mut all_configs, &mut compiler)?;
    super::rule_visit::compile(&mut all_configs, &mut compiler)?;

    let mut inputs = collect_groups(all_configs, catalog.as_ref())?;
    let final_dns_groups = compile_dns(&mut inputs)?;
    let group_names = final_dns_groups
        .iter()
        .map(|group| group.name.as_str())
        .collect();
    let remote_rules = resolve_rule_downloads(
        remote_rules,
        &inputs.client_groups,
        &inputs.named_pems,
        &group_names,
        inputs.global_limits,
    )?;

    let result = compile_inbounds(&mut inputs, &group_names)?;
    let Collected {
        control,
        ntp,
        global_limits,
        private_dns,
        client_groups,
        named_pems,
        ..
    } = inputs;
    let mut client_groups = client_groups;
    let mut validated = ValidatedConfigs {
        ntp,
        catalog: None,
        control,
        certificates,
        reload_files,
        global_limits,
        configs: result,
        dns_groups: super::DnsGroups {
            groups: final_dns_groups,
            private: private_dns,
        },
        wireguard_endpoints: Vec::new(),
        masque_endpoints: Vec::new(),
        remote_rules,
        rule_cache_dir,
    };
    validate_wireguard_dns(&validated)?;
    #[cfg(unix)]
    super::wireguard_devices::collect_devices(&mut validated, &mut client_groups, &mut catalog)?;
    super::masque_devices::collect_devices(&mut validated, &mut client_groups, &mut catalog)?;
    super::fake_dns::validate(
        &mut validated,
        catalog.as_ref().map(|catalog| catalog.selection.as_ref()),
    )?;
    refresh_catalog_clients(&mut validated, &client_groups, &mut catalog)?;
    validated.catalog = catalog
        .map(|catalog| {
            catalog.finish(|client| {
                compiler::compile_client(client, &client_groups, &named_pems, global_limits)
            })
        })
        .transpose()?;
    super::masque_devices::match_catalog_leaves(&mut validated)?;
    Ok(validated)
}

mod groups;
#[cfg(unix)]
pub(crate) use groups::validate_rule_bootstrap;
pub(super) use groups::*;
mod dns;
#[cfg(unix)]
pub(super) use dns::chain_uses_wireguard;
use dns::*;
mod servers;
use servers::*;
mod clients;
pub(super) use clients::*;
mod reality;
pub(crate) use reality::*;

fn normalize_fingerprints(
    fingerprints: &mut NoneOrSome<String>,
    peer: &str,
) -> std::io::Result<()> {
    if !fingerprints.is_unspecified() && fingerprints.is_empty() {
        eprintln!("WARNING: {peer} fingerprints provided but empty, defaulting to 'any'");
    }

    if fingerprints.iter().any(|fp| fp == "any") {
        *fingerprints = NoneOrSome::Unspecified;
    } else {
        crate::rustls_config_util::process_fingerprints(&fingerprints.clone().into_vec())?;
    }

    Ok(())
}

fn validate_sni(sni: &str) -> std::io::Result<()> {
    rustls::pki_types::ServerName::try_from(sni)
        .map(|_| ())
        .map_err(|_| {
            std::io::Error::new(std::io::ErrorKind::InvalidInput, "invalid TLS server name")
        })
}

fn validate_nonempty_secret(secret: &str, protocol: &str) -> std::io::Result<()> {
    if secret.is_empty() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("{protocol} server password must not be empty"),
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod default_dns_tests;

#[cfg(test)]
mod hosts_tests;
