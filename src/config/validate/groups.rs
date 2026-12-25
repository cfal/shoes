use super::*;

pub(super) fn resolve_rule_downloads(
    sources: Vec<crate::rule_set::RuleSource>,
    clients: &compiler::Groups,
    pems: &HashMap<String, String>,
    dns_names: &HashSet<&str>,
    limits: GlobalLimits,
) -> std::io::Result<Vec<crate::rule_set::ResolvedRuleSource>> {
    sources
        .into_iter()
        .map(|source| {
            let source = source
                .map_chain(|chain| compiler::compile_chain(chain.hops, clients, pems, limits))?;
            let download = source.download.as_ref().expect("remote source checked");
            if chain_uses_wireguard(&download.client_chain) {
                return Err(crate::rules::invalid(
                    "rule downloads cannot bootstrap through WireGuard devices",
                ));
            }
            if !dns_names.contains(download.bootstrap_url.as_str()) {
                let parsed = ParsedDnsUrl::parse(&download.bootstrap_url)
                    .map_err(|_| crate::rules::invalid("invalid rule download bootstrap_url"))?;
                if parsed.has_hostname() {
                    return Err(crate::rules::invalid(
                        "rule download bootstrap_url requires an IP URL, system, or DNS group",
                    ));
                }
            }
            Ok(source)
        })
        .collect()
}

#[cfg(unix)]
pub(crate) fn validate_rule_bootstrap(
    configs: &[Config],
    sources: Vec<crate::rule_set::RuleSource>,
) -> std::io::Result<(GlobalLimits, Vec<crate::rule_set::ResolvedRuleSource>)> {
    use crate::rules::invalid;

    let mut limits = None;
    let mut pems = HashMap::new();
    let mut dns_names = HashSet::new();
    for config in configs {
        match config {
            Config::GlobalSettings(settings) => {
                settings.limits.validate()?;
                if limits.replace(settings.limits).is_some() {
                    return Err(invalid("global_settings may only be specified once"));
                }
            }
            Config::NamedPem(pem) => {
                let PemSource::Data(data) = &pem.source else {
                    return Err(invalid(
                        "bootstrap PEM paths must be loaded before validation",
                    ));
                };
                if pems.insert(pem.pem.clone(), data.clone()).is_some() {
                    return Err(invalid("named pem already exists"));
                }
            }
            Config::DnsConfigGroup(group) => {
                dns_names.insert(group.dns_group.as_str());
            }
            Config::ClientConfigGroup(group) if group.client_group == "direct" => {
                return Err(invalid("client group already exists: direct"));
            }
            _ => {}
        }
    }
    let limits = limits.unwrap_or_default();
    let clients = HashMap::from([(
        "direct".into(),
        HopPlan::Single(compiler::DraftClient::Ready(ResolvedClientConfig::default())),
    )]);
    let mut resolved = Vec::with_capacity(sources.len());
    for source in sources {
        let path = source.path.clone();
        let result = (|| {
            let download = source.download.as_ref().expect("remote source checked");
            if dns_names.contains(download.bootstrap_url.as_str()) {
                return Err(invalid(
                    "named DNS groups are not supported for missing-cache bootstrap",
                ));
            }
            let dns = ParsedDnsUrl::parse(&download.bootstrap_url)
                .map_err(|_| invalid("invalid rule bootstrap_url"))?;
            if dns.has_hostname() || matches!(dns, ParsedDnsUrl::H3 { .. }) {
                return Err(invalid(
                    "missing-cache bootstrap requires system or an IP-based UDP/TCP/TLS/HTTPS DNS URL",
                ));
            }
            for hop in download.client_chain.hops.iter() {
                for member in hop.selections() {
                    match member {
                        ConfigSelection::GroupName(name) if name == "direct" => {}
                        ConfigSelection::Config(client)
                            if client.transport == Transport::Tcp
                                && !client.protocol.is_wireguard()
                                && client.control.is_none() => {}
                        _ => {
                            return Err(invalid(
                                "missing-cache bootstrap supports only direct and inline TCP clients; named client groups, selectors, WireGuard and QUIC are unsupported",
                            ));
                        }
                    }
                }
            }
            source.map_chain(|chain| compiler::compile_chain(chain.hops, &clients, &pems, limits))
        })();
        resolved.push(result.map_err(|error| {
            std::io::Error::new(
                error.kind(),
                format!("rule bootstrap {}: {error}", path.display()),
            )
        })?);
    }
    Ok((limits, resolved))
}

pub(super) fn direct_client(
    catalog: Option<&crate::control::catalog::CatalogDraft>,
) -> ClientConfig {
    let mut direct = ClientConfig::default();
    if let Some(catalog) = catalog {
        direct.control = Some(crate::control::catalog::MemberOrigin {
            name: std::sync::Arc::from("DIRECT"),
            path: Vec::new(),
            selection: catalog.selection.clone(),
        });
    }
    direct
}

pub(in crate::config) fn refresh_catalog_clients(
    validated: &mut ValidatedConfigs,
    groups: &compiler::Groups,
    catalog: &mut Option<crate::control::catalog::CatalogDraft>,
) -> std::io::Result<()> {
    if let Some(catalog) = catalog {
        for group in groups.values() {
            for client in plan_ops::clients(group) {
                catalog.update_client(client.resolved());
            }
        }
        validated.visit_clients(&mut |client| {
            catalog.update_client(client);
            Ok(())
        })?;
    }
    Ok(())
}

/// Resolves client group references using topological sort.
///
/// Groups can reference other groups, forming a dependency graph.
/// This function:
/// 1. Builds the dependency graph
/// 2. Detects cycles
/// 3. Resolves groups in topological order
pub(super) fn resolve_client_groups_topologically(
    mut raw_groups: HashMap<
        String,
        (
            crate::config::GroupType,
            OneOrSome<crate::config::ClientGroupMember>,
        ),
    >,
) -> std::io::Result<compiler::Groups> {
    let mut dependencies = HashMap::new();
    for (name, (_, members)) in &raw_groups {
        let mut deps = Vec::new();
        for member in members.iter() {
            match member {
                crate::config::ClientGroupMember::Client(client) => {
                    collect_client_dependencies(client, &mut deps);
                }
                crate::config::ClientGroupMember::Chain { chain, .. } => {
                    for hop in chain.hops.iter() {
                        collect_hop_dependencies(hop, &mut deps);
                    }
                }
            }
        }
        for dep in &deps {
            if !raw_groups.contains_key(dep) {
                return Err(crate::config::composition::invalid(format!(
                    "Client group '{name}' references unknown group '{dep}'"
                )));
            }
        }
        dependencies.insert(name.clone(), deps);
    }
    let mut resolved = compiler::Groups::new();
    for name in topological_sort(&dependencies)? {
        let (kind, raw_members) = raw_groups.remove(&name).expect("sorted group exists");
        let mut labels = Vec::new();
        let mut members = Vec::new();
        let mut budget = compiler::NodeBudget::default();
        for (index, member) in raw_members.into_vec().into_iter().enumerate() {
            let label = crate::control::catalog::group_member_name(&member)
                .unwrap_or_else(|| format!("{name}-chain-{}", index + 1));
            let chain = member.into_chain();
            let mut chain = compiler::expand(chain.hops, &resolved, &mut budget)?;
            for hop in chain.hops.iter_mut() {
                prepend_origin(hop, &name, &label)?;
            }
            labels.push(label);
            members.push(chain);
        }
        let hop = if kind == crate::config::GroupType::RoundRobin
            && members.len() == 1
            && members[0].hops.iter().count() == 1
        {
            members.remove(0).hops.into_vec().remove(0)
        } else {
            budget.charge(1)?;
            HopPlan::Choice(Box::new(ChoicePlan {
                name: name.clone(),
                group_type: kind,
                labels,
                members,
            }))
        };
        compiler::measure(&hop, 0)?;
        resolved.insert(name, hop);
    }
    Ok(resolved)
}

pub(super) fn prepend_origin(
    hop: &mut HopPlan<DraftClient>,
    group: &str,
    member: &str,
) -> std::io::Result<()> {
    if group == "direct" {
        return Ok(());
    }
    plan_ops::visit_leaves(hop, &mut |client| {
        if let Some(origin) = client.origin_mut() {
            origin.path.insert(0, (group.to_owned(), member.to_owned()));
        }
        Ok(())
    })
}

pub(super) fn collect_hop_dependencies(hop: &ClientChainHop, dependencies: &mut Vec<String>) {
    for selection in hop.selections() {
        collect_client_dependencies(selection, dependencies);
    }
}

pub(super) fn collect_client_dependencies(
    selection: &ConfigSelection<ClientConfig>,
    dependencies: &mut Vec<String>,
) {
    match selection {
        ConfigSelection::GroupName(name) => dependencies.push(name.clone()),
        ConfigSelection::Config(client) => {
            if let ClientProxyConfig::Wireguard(config) = &client.protocol
                && let Some(chain) = &config.peer_client_chain
            {
                for hop in chain.hops.iter() {
                    collect_hop_dependencies(hop, dependencies);
                }
            }
        }
    }
}

/// Performs topological sort on a dependency graph using Kahn's algorithm.
/// Returns groups in order such that dependencies come before dependents.
/// Returns an error if a cycle is detected.
pub(super) fn topological_sort(
    dependencies: &HashMap<String, Vec<String>>,
) -> std::io::Result<Vec<String>> {
    let mut in_degree: HashMap<String, usize> = HashMap::new();
    let mut reverse_deps: HashMap<String, Vec<String>> = HashMap::new();

    // Initialize in-degree for all nodes
    for group_name in dependencies.keys() {
        in_degree.entry(group_name.clone()).or_insert(0);
        reverse_deps.entry(group_name.clone()).or_default();
    }

    // Build in-degree counts and reverse dependency map
    for (group_name, deps) in dependencies {
        for dep in deps {
            *in_degree.entry(group_name.clone()).or_insert(0) += 1;
            reverse_deps
                .entry(dep.clone())
                .or_default()
                .push(group_name.clone());
        }
    }

    // Find all nodes with in-degree 0 (no dependencies)
    let mut queue: Vec<String> = in_degree
        .iter()
        .filter(|&(_, deg)| *deg == 0)
        .map(|(name, _)| name.clone())
        .collect();

    let mut result = vec![];

    while let Some(node) = queue.pop() {
        result.push(node.clone());

        // Reduce in-degree for all nodes that depend on this one
        if let Some(dependents) = reverse_deps.get(&node) {
            for dependent in dependents {
                if let Some(deg) = in_degree.get_mut(dependent) {
                    *deg -= 1;
                    if *deg == 0 {
                        queue.push(dependent.clone());
                    }
                }
            }
        }
    }

    // If we haven't processed all nodes, there's a cycle
    if result.len() != dependencies.len() {
        // Find the cycle for a better error message
        let processed: HashSet<_> = result.iter().collect();
        let in_cycle: Vec<_> = dependencies
            .keys()
            .filter(|k| !processed.contains(k))
            .cloned()
            .collect();

        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!(
                "Circular dependency detected in client groups: {}",
                in_cycle.join(", ")
            ),
        ));
    }

    Ok(result)
}

pub(in crate::config) fn resolve_rule_config(
    mut rule: RuleConfig,
    client_groups: &compiler::Groups,
    named_pems: &HashMap<String, String>,
    global_limits: GlobalLimits,
) -> std::io::Result<ResolvedRuleConfig> {
    rule.compile(&mut crate::rules::Compiler::default())?;
    let action = match rule.action {
        RuleActionConfig::Block => ResolvedRuleActionConfig::Block,
        RuleActionConfig::Allow {
            override_address,
            mut client_chains,
        } => {
            if client_chains.is_unspecified() {
                client_chains = NoneOrSome::One(ClientChain::default());
            }
            if matches!(client_chains, NoneOrSome::None) {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "client_chains cannot be empty; omit the field for default direct connection",
                ));
            }
            let client_chains = plan_ops::map_some(client_chains, &mut |chain| {
                compiler::compile_chain(chain.hops, client_groups, named_pems, global_limits)
            })?;
            ResolvedRuleActionConfig::Allow {
                override_address,
                client_chains,
            }
        }
    };
    Ok(ResolvedRuleConfig {
        criteria: rule.criteria,
        action,
    })
}

pub(in crate::config) fn resolve_rules(
    mut rules: NoneOrSome<ConfigSelection<RuleConfig>>,
    client_groups: &compiler::Groups,
    rule_groups: &HashMap<String, Vec<RuleConfig>>,
    named_pems: &HashMap<String, String>,
    global_limits: GlobalLimits,
) -> std::io::Result<NoneOrSome<ResolvedRuleConfig>> {
    ConfigSelection::replace_none_or_some_groups(&mut rules, rule_groups)?;
    plan_ops::map_some(rules, &mut |rule| {
        resolve_rule_config(
            rule.unwrap_config(),
            client_groups,
            named_pems,
            global_limits,
        )
    })
}

pub(super) struct Collected {
    pub control: crate::config::ControlConfig,
    pub ntp: Option<crate::config::NtpConfig>,
    pub private_dns: Option<std::sync::Arc<crate::config::PrivateDns>>,
    pub global_limits: GlobalLimits,
    pub global_default_dns: Option<DnsConfig>,
    pub server_configs: Vec<ServerConfig>,
    pub tun_configs: Vec<TunConfig>,
    pub named_pems: HashMap<String, String>,
    pub dns_groups: HashMap<String, DnsConfigGroup>,
    pub rule_groups: HashMap<String, Vec<RuleConfig>>,
    pub client_groups: compiler::Groups,
}

pub(super) fn collect_groups(
    all_configs: Vec<Config>,
    catalog: Option<&crate::control::catalog::CatalogDraft>,
) -> std::io::Result<Collected> {
    let mut control = crate::config::ControlConfig::default();
    let mut global_limits = None;
    let mut global_default_dns = None;
    let mut ntp = None;
    let mut private_dns = None;
    // First pass: collect raw groups with unresolved references
    let mut raw_client_groups: HashMap<
        String,
        (
            crate::config::GroupType,
            OneOrSome<crate::config::ClientGroupMember>,
        ),
    > = HashMap::new();
    raw_client_groups.insert(
        String::from("direct"),
        (
            crate::config::GroupType::RoundRobin,
            OneOrSome::One(crate::config::ClientGroupMember::Client(
                ConfigSelection::Config(direct_client(catalog)),
            )),
        ),
    );

    let mut rule_groups: HashMap<String, Vec<RuleConfig>> = HashMap::new();
    rule_groups.insert(
        String::from("allow-all-direct"),
        vec![RuleConfig {
            criteria: Default::default(),
            action: RuleActionConfig::Allow {
                override_address: None,
                client_chains: NoneOrSome::One(ClientChain::default()),
            },
        }],
    );
    rule_groups.insert(
        String::from("block-all"),
        vec![RuleConfig {
            criteria: Default::default(),
            action: RuleActionConfig::Block,
        }],
    );

    let mut server_configs: Vec<ServerConfig> = vec![];
    let mut tun_configs: Vec<TunConfig> = vec![];
    let mut named_pems: HashMap<String, String> = HashMap::new();
    let mut dns_groups: HashMap<String, DnsConfigGroup> = HashMap::new();

    for config in all_configs.into_iter() {
        match config {
            Config::ClashApi(config) => control.listeners.push(config),
            Config::CacheFile(config) => {
                if control
                    .cache_file_path
                    .replace(config.cache_file_path)
                    .is_some()
                {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        "cache_file_path may only be specified once across all config files",
                    ));
                }
            }
            Config::CertificateSource(_) | Config::RuleSourceGroup(_) => {}
            Config::GlobalSettings(settings) => {
                let limits = settings.limits;
                if global_limits.replace(limits).is_some() {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        "global_settings may only be specified once across all config files",
                    ));
                }
                limits.validate()?;
                if let Some(config) = &settings.ntp {
                    config.validate()?;
                }
                private_dns = settings
                    .tendns
                    .as_ref()
                    .map(crate::config::TendnsSettings::compile)
                    .transpose()?;
                ntp = settings.ntp;
                global_default_dns = settings.default_dns;
            }
            Config::ClientConfigGroup(group) => {
                if raw_client_groups
                    .insert(
                        group.client_group.clone(),
                        (group.group_type, group.client_chains),
                    )
                    .is_some()
                {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        format!("client group already exists: {}", group.client_group),
                    ));
                }
            }
            Config::RuleConfigGroup(group) => {
                if rule_groups
                    .insert(group.rule_group.clone(), group.rules.into_vec())
                    .is_some()
                {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        format!("rule group already exists: {}", group.rule_group),
                    ));
                }
            }
            Config::Server(server_config) => {
                server_configs.push(server_config);
            }
            Config::TunServer(tun_config) => {
                tun_configs.push(tun_config);
            }
            Config::NamedPem(pem) => {
                let pem_data = match pem.source {
                    PemSource::Data(data) => data,
                    PemSource::Path(_) => {
                        panic!("named pem path should have been converted to data");
                    }
                };

                if named_pems.insert(pem.pem.clone(), pem_data).is_some() {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        format!("named pem already exists: {}", pem.pem),
                    ));
                }
            }
            Config::DnsConfigGroup(group) => {
                let group_name = group.dns_group.clone();
                if dns_groups.insert(group_name.clone(), group).is_some() {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        format!("dns group already exists: {}", group_name),
                    ));
                }
            }
        }
    }

    let global_limits = global_limits.unwrap_or_default();

    // Resolve client groups using topological sort
    let mut client_groups = resolve_client_groups_topologically(raw_client_groups)?;

    client_groups = client_groups
        .into_iter()
        .map(|(name, hop)| {
            let hop = plan_ops::map_hop(hop, &mut |client| {
                compiler::lower_client(client, &named_pems, global_limits).map(DraftClient::Ready)
            })?;
            Ok((name, hop))
        })
        .collect::<std::io::Result<_>>()?;
    Ok(Collected {
        control,
        ntp,
        private_dns,
        global_limits,
        global_default_dns,
        server_configs,
        tun_configs,
        named_pems,
        dns_groups,
        rule_groups,
        client_groups,
    })
}
