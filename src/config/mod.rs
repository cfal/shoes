//! Configuration module for the proxy server.
//!
//! This module provides:
//! - [`types`]: All configuration types (server, client, rules, etc.)
//! - [`pem`]: PEM file handling and certificate loading
//! - [`validate`]: Configuration validation and server config creation
//!
//! The main entry points are:
//! - [`load_configs`]: Load config files from disk
//! - [`convert_cert_paths`]: Convert PEM file paths to inline data
//! - [`create_server_configs`]: Validate and create final server configs
//! - [`compile_configs`]: Compile parsed configurations

pub(crate) mod client_visit;
mod compiler;
pub(crate) mod composition;
#[cfg(test)]
mod composition_tests;
mod dns_chain;
pub(crate) use dns_chain::DnsChainKey;
mod fake_dns;
pub(crate) mod layers;
mod lower;
pub(crate) mod masque_devices;
mod pem;
mod plan_ops;
pub mod resolved;
pub(crate) mod resolved_visit;
pub(crate) mod rule_visit;
#[cfg(test)]
pub(crate) mod test_support;
#[cfg(test)]
mod tests;
mod types;
mod validate;
#[cfg(unix)]
mod wireguard_devices;

#[cfg(unix)]
pub(crate) use fake_dns::source_tun_endpoint_ips;
pub(crate) use fake_dns::{protects_tun_endpoints, tun_endpoint_ips, validate_tun_endpoints};
pub use pem::convert_cert_paths;
pub(crate) use pem::{is_pem_file_path, pem_candidate_dependencies, pem_reload_dependencies};
pub use resolved::*;
pub use types::*;
#[cfg(unix)]
pub(crate) use validate::validate_rule_bootstrap;
pub use validate::{ValidatedConfigs, create_server_configs};
pub(crate) use validate::{
    validate_resolved_client_vision_protocol, validate_resolved_server_vision,
};

fn parse_config_yaml(config_str: &str) -> Result<Vec<Config>, serde_yaml::Error> {
    use serde::de::{Deserializer, Error, SeqAccess, Visitor};

    struct ConfigList;

    impl<'de> Visitor<'de> for ConfigList {
        type Value = Vec<Config>;

        fn expecting(&self, formatter: &mut std::fmt::Formatter) -> std::fmt::Result {
            formatter.write_str("a sequence of Shoes configuration entries")
        }

        fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
            let mut configs = Vec::new();
            // Keep YAML locations intact; only Config decoding needs an added index.
            while let Some(value) = seq.next_element::<serde_yaml::Value>()? {
                let config = serde_yaml::from_value(value).map_err(|error| {
                    let error = error.to_string();
                    let hint = removed_field_hint(&error).unwrap_or_default();
                    A::Error::custom(format!("config[{}]: {error}{hint}", configs.len()))
                })?;
                configs.push(config);
            }
            Ok(configs)
        }
    }

    serde_yaml::Deserializer::from_str(config_str).deserialize_seq(ConfigList)
}

/// Explains how to replace a removed field when the list of valid fields does not show it.
/// Renaming `client_proxies` would even load, but send traffic through all proxies in sequence.
fn removed_field_hint(error: &str) -> Option<&'static str> {
    let unknown = |field: &str| error.contains(&format!("unknown field `{field}`"));
    if unknown("client_proxy") || unknown("client_proxies") {
        Some(
            ". This field was removed. For one proxy, write `client_chain: a`. A list `[a, b]` meant \
             either a or b: write `client_chain: {pool: [a, b]}`, or in a client group \
             `client_chains: [{chain: [a]}, {chain: [b]}]`. Renaming the field is not enough, because \
             `client_chain: [a, b]` goes through a and then b.",
        )
    } else if unknown("aead") || unknown("force_aead") {
        Some(". This field was removed. VMess always uses AEAD, so delete the line.")
    } else if unknown("shadowtls_password") {
        Some(
            ". This field was removed. Write `type: shadowtls` with `password` instead of `type: tls`.",
        )
    } else if error.contains("\"global_limits\"") {
        Some(". `global_limits` was removed. Put the same settings under `global_settings`.")
    } else {
        None
    }
}

/// Loads configuration files from the provided paths.
///
/// Reads each file, parses it as YAML, and returns the combined list of configs.
pub async fn load_configs(args: &[String]) -> std::io::Result<Vec<Config>> {
    let mut configs = load_config_files(args).await?;
    let files: Vec<_> = args.iter().map(std::path::PathBuf::from).collect();
    crate::rule_set::validate_remote_paths(&mut configs, &files)?;
    Ok(configs)
}

pub(crate) async fn load_config_files(args: &[String]) -> std::io::Result<Vec<Config>> {
    let mut all_configs = vec![];
    for config_filename in args {
        let config_bytes = match tokio::fs::read(config_filename).await {
            Ok(b) => b,
            Err(e) => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    format!("Could not read config file {config_filename}: {e}"),
                ));
            }
        };

        let config_str = match String::from_utf8(config_bytes) {
            Ok(s) => s,
            Err(e) => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    format!("Could not parse config file {config_filename} as UTF8: {e}"),
                ));
            }
        };

        let parsed = tokio::task::spawn_blocking(move || parse_config_yaml(&config_str))
            .await
            .map_err(std::io::Error::other)?;
        let mut configs = match parsed {
            Ok(c) => c,
            Err(e) => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    format!("Could not parse config file {config_filename} as config YAML: {e}"),
                ));
            }
        };
        crate::rule_set::anchor(&mut configs, std::path::Path::new(config_filename))?;
        all_configs.append(&mut configs)
    }

    Ok(all_configs)
}

pub async fn compile_configs(configs: Vec<Config>) -> std::io::Result<ValidatedConfigs> {
    compile_configs_with_memory(configs, None).await
}

pub(crate) async fn compile_configs_with_memory(
    configs: Vec<Config>,
    memory: Option<crate::rule_set::MemorySources>,
) -> std::io::Result<ValidatedConfigs> {
    blocking_compile(move || validate::compile(configs, memory)).await
}

pub(crate) async fn blocking_compile<T: Send + 'static>(
    compile: impl FnOnce() -> std::io::Result<T> + Send + 'static,
) -> std::io::Result<T> {
    static COMPILER: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(1);
    let permit = COMPILER.acquire().await.map_err(std::io::Error::other)?;
    tokio::task::spawn_blocking(move || {
        // A canceled caller cannot release the permit while its build is still running.
        let _permit = permit;
        compile()
    })
    .await
    .map_err(std::io::Error::other)?
}

/// Load config from a string (used by FFI targets)
#[cfg(any(target_os = "android", target_os = "ios", feature = "ffi"))]
pub fn load_config_str(config_str: &str) -> std::io::Result<Vec<Config>> {
    parse_config_yaml(config_str).map_err(|e| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("Could not parse config string as config YAML: {e}"),
        )
    })
}

#[cfg(test)]
mod strict_tests;
