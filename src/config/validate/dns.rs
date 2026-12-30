use super::*;

pub(super) fn validate_wireguard_dns(validated: &ValidatedConfigs) -> std::io::Result<()> {
    let tunnel_dns: HashSet<_> = validated
        .dns_groups
        .iter()
        .filter(|group| {
            group
                .specs
                .iter()
                .any(|spec| spec.client_chains.iter().any(chain_uses_tunnel))
        })
        .map(|group| group.name.as_str())
        .collect();
    if validated
        .remote_rules
        .iter()
        .filter_map(|source| source.download.as_ref())
        .any(|download| tunnel_dns.contains(download.bootstrap_url.as_str()))
    {
        return Err(crate::rules::invalid(
            "rule download bootstrap cannot depend on WireGuard or MASQUE",
        ));
    }
    for group in &validated.dns_groups {
        for spec in &group.specs {
            if spec
                .bootstrap_url
                .as_deref()
                .is_some_and(|name| tunnel_dns.contains(name))
            {
                return Err(crate::config::types::wireguard::invalid(
                    "DNS bootstrap cannot depend on a WireGuard or MASQUE group",
                ));
            }
        }
    }
    Ok(())
}

pub(super) struct ComposedDnsGroup {
    pub(super) specs: Vec<DnsServerSpec>,
    pub(super) hosts: crate::dns::StaticHosts,
}

/// Expands DNS group references and inherits static hosts in reference order.
fn expand_dns_groups_composition(
    dns_groups: HashMap<String, DnsConfigGroup>,
) -> std::io::Result<HashMap<String, ComposedDnsGroup>> {
    // Build composition dependency graph and validate references
    let mut dependencies: HashMap<String, Vec<String>> = HashMap::new();

    for (group_name, group) in &dns_groups {
        let deps: Vec<String> = group
            .dns_servers
            .iter()
            .filter_map(|spec| {
                spec.as_group_ref().map(|ref_name| {
                    if !dns_groups.contains_key(ref_name) {
                        Err(std::io::Error::new(
                            std::io::ErrorKind::InvalidInput,
                            format!(
                                "DNS group '{}' references unknown group '{}'",
                                group_name, ref_name
                            ),
                        ))
                    } else {
                        Ok(ref_name.to_string())
                    }
                })
            })
            .collect::<std::io::Result<Vec<_>>>()?;
        dependencies.insert(group_name.clone(), deps);
    }

    // Topological sort by composition dependencies
    let order = topological_sort(&dependencies).map_err(|e| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            e.to_string()
                .replace("client groups", "DNS groups (composition)"),
        )
    })?;

    // Expand in topological order
    let mut expanded: HashMap<String, ComposedDnsGroup> = HashMap::new();

    for name in order {
        let group = dns_groups.get(&name).unwrap();
        let mut hosts = group.hosts.clone();
        let mut specs = Vec::new();
        for spec in group.dns_servers.iter() {
            match spec.as_group_ref() {
                Some(ref_name) => {
                    let referenced = expanded.get(ref_name).unwrap();
                    hosts.inherit(&referenced.hosts);
                    specs.extend_from_slice(&referenced.specs);
                }
                None => specs.push(spec.clone()),
            }
        }
        expanded.insert(name, ComposedDnsGroup { specs, hosts });
    }

    Ok(expanded)
}

/// Sorts expanded DNS groups by their bootstrap_url dependencies.
/// Returns groups in order such that bootstrap dependencies come before dependents.
fn topological_sort_dns_groups_by_bootstrap(
    expanded_groups: &HashMap<String, ComposedDnsGroup>,
) -> std::io::Result<Vec<String>> {
    // Build dependency graph: for each group, collect which groups it references via bootstrap_url
    let dependencies: HashMap<String, Vec<String>> = expanded_groups
        .iter()
        .map(|(group_name, group)| {
            let deps: Vec<String> = group
                .specs
                .iter()
                .filter_map(|spec| spec.bootstrap_url())
                .filter(|url| expanded_groups.contains_key(*url))
                .map(String::from)
                .collect();
            (group_name.clone(), deps)
        })
        .collect();

    topological_sort(&dependencies).map_err(|e| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            e.to_string()
                .replace("client groups", "DNS groups (bootstrap)"),
        )
    })
}

/// Extracts inline DNS specs from a config into dns_groups with a generated name.
/// Replaces config.dns.servers with a single group name reference.
/// Normalizes empty selections to None so they use the default resolver.
pub(super) fn extract_inline_dns(
    dns: &mut Option<DnsConfig>,
    dns_groups: &mut HashMap<String, DnsConfigGroup>,
    counter: &mut u32,
    identity: &str,
    default_dns_groups: &mut HashSet<String>,
) -> std::io::Result<()> {
    let Some(config) = dns else {
        return Ok(());
    };

    // Empty means use default resolver - nothing to extract
    if config.servers.is_empty() && config.fake_ip.is_none() && config.hosts.is_empty() {
        config.servers = NoneOrSome::None;
        return Ok(());
    }

    // Already a single group reference - nothing to extract
    if let NoneOrSome::One(spec) = &config.servers
        && spec.as_group_ref().is_some()
        && config.fake_ip.is_none()
        && config.hosts.is_empty()
    {
        return Ok(());
    }

    // Generate unique name and extract specs into a new group
    let generated_name = if config.fake_ip.is_some() {
        format!("__inline_fake_dns:{identity}")
    } else {
        format!("__inline_dns_{}", *counter)
    };
    *counter += 1;

    if dns_groups.contains_key(&generated_name) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "ambiguous private DNS context identity; use a named DNS group",
        ));
    }
    let servers = std::mem::replace(&mut config.servers, NoneOrSome::Unspecified);
    if servers.is_empty() {
        default_dns_groups.insert(generated_name.clone());
    }

    let group = DnsConfigGroup {
        hosts: std::mem::take(&mut config.hosts),
        fake_ip: config.fake_ip.take(),
        dns_group: generated_name.clone(),
        dns_servers: if servers.is_empty() {
            NoneOrSome::One(DnsServerSpec::Simple("system".into()))
        } else {
            servers
        },
    };
    dns_groups.insert(generated_name.clone(), group);

    // Replace servers with the group reference
    config.servers = NoneOrSome::One(DnsServerSpec::Simple(generated_name));

    Ok(())
}

/// Validates that DNS config references an existing group.
pub(super) fn validate_dns_group_ref(
    dns: &Option<DnsConfig>,
    group_names: &HashSet<&str>,
    context: &str,
) -> std::io::Result<()> {
    let Some(config) = dns else {
        return Ok(());
    };

    // Empty means use default resolver
    if config.servers.is_empty() {
        return Ok(());
    }

    // After extraction, servers should be a single group reference
    if let NoneOrSome::One(spec) = &config.servers
        && let Some(group_name) = spec.as_group_ref()
    {
        if !group_names.contains(group_name) {
            return Err(std::io::Error::other(format!(
                "unknown dns_group in {context}: '{}'",
                group_name
            )));
        }
        return Ok(());
    }

    // Should not reach here after extract_inline_dns
    Err(std::io::Error::other(
        "DNS servers should be a single group reference after extraction",
    ))
}

/// Expand and validate DNS specs.
///
/// Expands client chains (resolves group refs to configs) and validates:
/// - Inline client configs (PEMs, etc.)
/// - Protocol compatibility (system doesn't support chains, UDP/H3 only direct chains)
/// - System-only use of native_cache_secs
/// - Bootstrap URL validity (must be a known group or valid IP-only URL)
pub(super) fn expand_dns_specs(
    specs: &[DnsServerSpec],
    client_groups: &compiler::Groups,
    named_pems: &HashMap<String, String>,
    dns_group_names: &HashSet<&str>,
    global_limits: GlobalLimits,
) -> std::io::Result<Vec<ExpandedDnsSpec>> {
    let mut result = Vec::new();

    for spec in specs {
        let url_str = spec.url();
        let server_name_override = spec.server_name();

        // Parse URL to validate and check protocol
        let parsed_url = ParsedDnsUrl::parse_with_server_name(url_str, server_name_override)
            .map_err(|e| std::io::Error::other(e.to_string()))?;

        if spec.native_cache_secs().is_some() && !matches!(parsed_url, ParsedDnsUrl::System) {
            return Err(std::io::Error::other(
                "native_cache_secs is only supported for system DNS resolver",
            ));
        }

        let cache_min_ttl_secs = spec.cache_min_ttl_secs();
        if let Some(seconds) = cache_min_ttl_secs {
            ExpandedDnsSpec::validate_cache_min_ttl_secs(seconds)?;
        }
        if cache_min_ttl_secs.is_some() && matches!(parsed_url, ParsedDnsUrl::System) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "cache_min_ttl_secs is not supported for system DNS resolver",
            ));
        }

        // Expand and validate client chains
        let client_chains_raw = spec.client_chains();
        let mut expanded_chains: Vec<ResolvedClientChain> = Vec::new();

        for chain in client_chains_raw.iter() {
            expanded_chains.push(compiler::compile_chain(
                chain.hops.clone(),
                client_groups,
                named_pems,
                global_limits,
            )?);
        }

        // Validate protocol compatibility with chains
        if !expanded_chains.is_empty() {
            // System DNS never supports client_chain
            if matches!(&parsed_url, ParsedDnsUrl::System) {
                return Err(std::io::Error::other(
                    "client_chain is not supported for system DNS resolver",
                ));
            }

            // Check if all chains are direct-only (for UDP/H3 validation)
            let all_direct = expanded_chains
                .iter()
                .all(|chain| crate::config::composition::direct_only(&chain.hops));

            if !all_direct {
                match &parsed_url {
                    ParsedDnsUrl::Udp { .. } => {
                        return Err(std::io::Error::other(
                            "UDP DNS only supports direct client_chain (for bind_interface)",
                        ));
                    }
                    ParsedDnsUrl::H3 { .. } => {
                        return Err(std::io::Error::other(
                            "H3 DNS only supports direct client_chain (for bind_interface)",
                        ));
                    }
                    _ => {}
                }
            }
        }

        let uses_tunnel = expanded_chains.iter().any(chain_uses_tunnel);
        if uses_tunnel && (parsed_url.has_hostname() || spec.bootstrap_url().is_some()) {
            return Err(crate::config::types::wireguard::invalid(
                "WireGuard or MASQUE DNS requires a literal upstream IP and no bootstrap_url",
            ));
        }

        // Validate bootstrap_url
        if let Some(bootstrap_url) = spec.bootstrap_url() {
            // Must be either a known group name or a valid IP-only URL
            if !dns_group_names.contains(bootstrap_url) {
                let bootstrap_parsed = ParsedDnsUrl::parse(bootstrap_url).map_err(|e| {
                    std::io::Error::other(format!(
                        "invalid bootstrap_url '{}': {}",
                        bootstrap_url, e
                    ))
                })?;

                if bootstrap_parsed.has_hostname() {
                    return Err(std::io::Error::other(format!(
                        "bootstrap_url '{}' contains hostname - must use IP address or dns_group name",
                        bootstrap_url
                    )));
                }
            }
        }

        result.push(ExpandedDnsSpec {
            url: url_str.to_string(),
            server_name: server_name_override.map(String::from),
            client_chains: expanded_chains,
            bootstrap_url: spec.bootstrap_url().map(String::from),
            ip_strategy: spec.ip_strategy(),
            timeout_secs: spec.timeout_secs(),
            connect_timeout_secs: spec.connect_timeout_secs(),
            attempts: spec.attempts(),
            native_cache_secs: spec.native_cache_secs().unwrap_or(0),
            cache_min_ttl_secs: cache_min_ttl_secs.unwrap_or(0),
        });
    }

    Ok(result)
}

pub(super) fn chain_uses_tunnel(chain: &ResolvedClientChain) -> bool {
    chain
        .hops
        .iter()
        .flat_map(crate::config::composition::clients)
        .any(|client| {
            matches!(
                client.protocol,
                ResolvedClientProxyConfig::Wireguard(_) | ResolvedClientProxyConfig::Masque(_)
            )
        })
}

#[cfg(unix)]
pub(in crate::config) fn chain_uses_wireguard(chain: &ResolvedClientChain) -> bool {
    chain
        .hops
        .iter()
        .flat_map(crate::config::composition::clients)
        .any(|client| client.protocol.is_wireguard())
}

pub(super) fn resolve_dns_binding(dns: Option<DnsConfig>) -> Option<ResolvedDnsConfig> {
    dns.map(|dns| ResolvedDnsConfig {
        group: dns.resolved_group().map(str::to_owned),
    })
}

pub(super) fn compile_dns(inputs: &mut Collected) -> std::io::Result<Vec<ExpandedDnsGroup>> {
    let Collected {
        server_configs,
        tun_configs,
        global_default_dns,
        dns_groups,
        client_groups,
        named_pems,
        global_limits,
        ..
    } = inputs;
    // Extract inline DNS configs from server/tun configs into dns_groups.
    // This replaces inline specs with group name references.
    let mut inline_dns_counter = 0u32;
    let mut default_dns_groups = HashSet::new();
    #[cfg(unix)]
    let mut wireguard_server_ids = HashSet::new();
    for config in server_configs.iter_mut() {
        let identity = match &config.protocol {
            #[cfg(unix)]
            ServerProxyConfig::Wireguard(protocol) => {
                let id = protocol.server_id();
                if !wireguard_server_ids.insert(id.clone()) {
                    return Err(crate::config::types::wireguard::invalid(
                        "duplicate WireGuard server identity; set a distinct wireguard_name for each server",
                    ));
                }
                format!("wireguard:{id}")
            }
            _ => {
                let bind = match &config.bind_location {
                    BindLocation::Path(path) => format!(
                        "path:{}",
                        URL_SAFE_NO_PAD.encode(path.as_os_str().as_encoded_bytes())
                    ),
                    BindLocation::Address(_) => format!(
                        "address:{}",
                        URL_SAFE_NO_PAD.encode(config.bind_location.to_string())
                    ),
                    BindLocation::Unspecified {} => "no-listener".into(),
                };
                format!("server:{:?}:{bind}", config.transport)
            }
        };
        extract_inline_dns(
            &mut config.dns,
            dns_groups,
            &mut inline_dns_counter,
            &identity,
            &mut default_dns_groups,
        )?;
    }
    for config in tun_configs.iter_mut() {
        let identity = format!(
            "tun:{}",
            URL_SAFE_NO_PAD.encode(config.device_name.as_deref().unwrap_or("default"))
        );
        extract_inline_dns(
            &mut config.dns,
            dns_groups,
            &mut inline_dns_counter,
            &identity,
            &mut default_dns_groups,
        )?;
    }

    // Runs after inbound extraction to preserve inline numbering. Normalizing once
    // gives inherited fake DNS a shared, stable persisted pool owner.
    extract_inline_dns(
        global_default_dns,
        dns_groups,
        &mut inline_dns_counter,
        "global_settings",
        &mut default_dns_groups,
    )?;
    for dns in server_configs
        .iter_mut()
        .map(|server| &mut server.dns)
        .chain(tun_configs.iter_mut().map(|tun| &mut tun.dns))
    {
        if dns.is_none() {
            *dns = global_default_dns.clone();
        }
    }

    // Expand DNS group composition references for ALL groups (named + inline).
    let mut fake_policies = HashMap::new();
    let mut state_files = HashSet::new();
    for (name, group) in dns_groups.iter() {
        let policy = group.fake_ip.as_ref().and_then(|config| config.options());
        if let Some(options) = &policy {
            options.validate()?;
            if let Some(path) = &options.state_file
                && !state_files.insert(path.clone())
            {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "multiple fake DNS contexts own the same state_file",
                ));
            }
        }
        if group.fake_ip.is_none()
            && group
                .dns_servers
                .iter()
                .filter_map(|spec| spec.as_group_ref())
                .any(|name| {
                    dns_groups.get(name).is_some_and(|referenced| {
                        referenced
                            .fake_ip
                            .as_ref()
                            .and_then(|config| config.options())
                            .is_some()
                    })
                })
        {
            let message = if group.hosts.is_empty() {
                "DNS composition referencing a fake IP group requires an explicit fake_ip policy; reference the group directly to share its pool"
            } else {
                "DNS composition or inline hosts overlay referencing a fake IP group requires an explicit fake_ip policy for a separate context; to share its pool, put hosts on the referenced group and reference it without an overlay"
            };
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                message,
            ));
        }
        fake_policies.insert(name.clone(), policy);
    }
    let expanded_dns_groups = expand_dns_groups_composition(std::mem::take(dns_groups))?;

    // Topological sort by bootstrap dependencies and detect errors
    // This is necessary if we have a DNS group A with bootstrap set to DNS group B, we need
    // to know to build DNS group B first.
    let dns_group_order = topological_sort_dns_groups_by_bootstrap(&expanded_dns_groups)?;

    // Expand and validate DNS specs (client chains, protocol compatibility).
    let mut final_dns_groups: Vec<ExpandedDnsGroup> = Vec::new();
    let group_names: HashSet<&str> = expanded_dns_groups.keys().map(|s| s.as_str()).collect();
    validate_dns_group_ref(
        global_default_dns,
        &group_names,
        "global_settings.default_dns",
    )?;

    for name in dns_group_order {
        let group = expanded_dns_groups.get(&name).unwrap();
        let expanded_specs = expand_dns_specs(
            &group.specs,
            client_groups,
            named_pems,
            &group_names,
            *global_limits,
        )?;
        final_dns_groups.push(ExpandedDnsGroup {
            hosts: group.hosts.clone(),
            fake_ip: fake_policies.remove(&name).flatten(),
            use_default_resolver: default_dns_groups.contains(&name),
            name,
            specs: expanded_specs,
        });
    }
    Ok(final_dns_groups)
}
