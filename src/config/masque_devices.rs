use std::collections::{HashMap, HashSet};
use std::io;
use std::net::SocketAddrV6;

use super::resolved_visit::visit_client;
use super::types::client::{MasqueClientConfig, MasqueConnectProtocol};
use super::{
    ResolvedClientChain, ResolvedClientConfig, ResolvedClientHop, ResolvedClientProxyConfig,
    ValidatedConfigs,
};
use crate::address::{Address, NetLocation};
use crate::option_util::{NoneOrOne, NoneOrSome, OneOrSome};

fn invalid(message: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message.into())
}

#[derive(Debug, Clone)]
pub(crate) struct MasqueEndpointConfig {
    pub id: String,
    pub endpoint: NetLocation,
    pub bind_interface: Option<String>,
    pub settings: MasqueClientConfig<ResolvedClientChain>,
    pub canonical_key: serde_yaml::Value,
}

#[derive(Default)]
struct ClientRegistry {
    by_key: HashMap<serde_yaml::Value, usize>,
    endpoints: Vec<MasqueEndpointConfig>,
}

impl ClientRegistry {
    fn register(&mut self, client: &mut ResolvedClientConfig) -> io::Result<()> {
        normalize_client(client)?;
        if !client.protocol.is_masque() {
            return Ok(());
        }
        let key = canonical_key(client)?;
        let ResolvedClientProxyConfig::Masque(config) = &mut client.protocol else {
            unreachable!("checked MASQUE protocol")
        };
        if let Some(&index) = self.by_key.get(&key) {
            config.endpoint_id = self.endpoints[index].id.clone();
            return Ok(());
        }
        let index = self.endpoints.len();
        let id = format!("masque-{index}");
        config.endpoint_id = id.clone();
        self.by_key.insert(key.clone(), index);
        self.endpoints.push(MasqueEndpointConfig {
            id,
            endpoint: client.address.clone(),
            bind_interface: client.bind_interface.clone().into_option(),
            settings: config.settings.clone(),
            canonical_key: key,
        });
        Ok(())
    }
}

fn canonical_key(client: &ResolvedClientConfig) -> io::Result<serde_yaml::Value> {
    // Compares effective settings and carrier defaults without rewriting ordinary clients.
    let mut settings = client.clone();
    // The leaf's placement chooses this endpoint; only its carriers affect endpoint identity.
    settings.control = None;
    let mut selection_paths = Vec::new();
    visit_client(&mut settings, &mut |node| {
        if let Some(chain) = node.protocol.peer_chain_mut() {
            normalize_round_robin_names(chain);
        }
        selection_paths.push(
            node.control
                .as_ref()
                .map(crate::control::catalog::MemberOrigin::policy_path)
                .unwrap_or_default(),
        );
        if node.bind_interface.is_unspecified() {
            node.bind_interface = NoneOrOne::None;
        }
        if node.tcp_settings.as_ref().is_some_and(|tcp| tcp.no_delay) {
            node.tcp_settings = None;
        }
        if let ResolvedClientProxyConfig::Masque(masque) = &mut node.protocol {
            canonicalize_masque_settings(&mut masque.settings)?;
        }
        Ok(())
    })?;
    // Serialization excludes generation-local endpoint_ids and prepared connectors.
    serde_yaml::to_value((settings, selection_paths))
        .map_err(|_| invalid("cannot compare MASQUE client settings"))
}

fn canonicalize_masque_settings(
    config: &mut MasqueClientConfig<ResolvedClientChain>,
) -> io::Result<()> {
    // Compute effective defaults before mutating the source fields they derive from.
    let is_warp = config.is_warp();
    let include_context_id = config.include_context_id();
    let effective_sni = config.sni().to_ascii_lowercase();
    let effective_keepalive = config.keepalive_secs.unwrap_or(15);

    config.protocol_mode = if is_warp {
        MasqueConnectProtocol::CfConnectIp
    } else {
        MasqueConnectProtocol::ConnectIp
    };
    config.disable_capsule_context_id = Some(!include_context_id);
    config.sni = Some(effective_sni);
    config.keepalive_secs = Some(effective_keepalive);

    if config.network.is_ip_tunnel() {
        config.mtu = Some(config.mtu());
        config.resource_limits = Some(super::types::wireguard::device_limits(
            &config.resource_limits.take().unwrap_or_default(),
        ));
    }

    if let Some(key) = &mut config.private_key {
        *key = key.trim().to_owned();
    }

    let mut ca_certs = std::mem::take(&mut config.ca_certs).into_vec();
    ca_certs.sort();
    ca_certs.dedup();
    config.ca_certs = if ca_certs.is_empty() {
        NoneOrSome::None
    } else {
        NoneOrSome::Some(ca_certs)
    };

    let raw_fingerprints = std::mem::take(&mut config.server_fingerprints).into_vec();
    config.server_fingerprints = if raw_fingerprints.is_empty() {
        NoneOrSome::None
    } else {
        let processed = crate::rustls_config_util::process_fingerprints(&raw_fingerprints)?;
        let normalized = processed
            .into_iter()
            .map(|bytes| bytes.iter().map(|byte| format!("{byte:02x}")).collect())
            .collect();
        NoneOrSome::Some(normalized)
    };

    if let Some(headers) = config.headers.take()
        && !headers.is_empty()
    {
        let normalized = headers
            .into_iter()
            .map(|(name, value)| (name.to_ascii_lowercase(), value))
            .collect();
        config.headers = Some(normalized);
    }

    if let Some(mut addresses) = config.addresses.take() {
        for ip in &mut addresses {
            *ip = ip.to_canonical();
        }
        addresses.sort();
        addresses.dedup();
        if !addresses.is_empty() {
            config.addresses = Some(addresses);
        }
    }

    if let Some(dns) = &mut config.dns {
        for ip in dns.iter_mut() {
            *ip = ip.to_canonical();
        }
    }

    if config.network.transport() == super::Transport::Udp && config.congestion_controller.is_none()
    {
        config.congestion_controller = Some(super::MasqueCongestionController::default());
    }

    Ok(())
}

fn normalize_round_robin_names(chain: &mut ResolvedClientChain) {
    for hop in chain.hops.iter_mut() {
        if let ResolvedClientHop::Choice(choice) = hop {
            if choice.group_type == super::GroupType::RoundRobin {
                choice.name.clear();
                choice.labels = (0..choice.members.len())
                    .map(|index| index.to_string())
                    .collect();
            }
            for member in &mut choice.members {
                normalize_round_robin_names(member);
            }
        }
    }
}

fn normalize_client(client: &mut ResolvedClientConfig) -> io::Result<()> {
    let ResolvedClientProxyConfig::Masque(config) = &mut client.protocol else {
        return Ok(());
    };
    if client.bind_interface.is_unspecified() {
        client.bind_interface = NoneOrOne::None;
    }
    if let Address::Hostname(host) = client.address.address()
        && host.starts_with('[')
    {
        let endpoint: SocketAddrV6 = client
            .address
            .to_string()
            .parse()
            .map_err(|_| invalid("invalid scoped MASQUE endpoint"))?;
        client.address = NetLocation::from_str(&endpoint.to_string(), None)?;
    }
    let address = match client.address.address() {
        Address::Hostname(host) if !host.starts_with('[') => {
            Address::from(&host.to_ascii_lowercase())?
        }
        Address::Ipv6(ip) if ip.to_ipv4_mapped().is_some() => {
            Address::Ipv4(ip.to_ipv4_mapped().unwrap())
        }
        address => address.clone(),
    };
    client.address = NetLocation::new(address, client.address.port());
    if let Some(addresses) = &mut config.addresses {
        for ip in addresses.iter_mut() {
            *ip = ip.to_canonical();
        }
        addresses.sort();
        addresses.dedup();
    }
    if let Some(dns) = &mut config.dns {
        for ip in dns.iter_mut() {
            *ip = ip.to_canonical();
        }
    }
    config.peer_client_chain = config.peer_client_chain.take().map(normalize_fixed_chain);
    Ok(())
}

fn normalize_fixed_chain(chain: ResolvedClientChain) -> ResolvedClientChain {
    let mut hops = Vec::new();
    for hop in chain.hops.into_vec() {
        match hop {
            ResolvedClientHop::Choice(mut choice) => {
                choice.members = choice
                    .members
                    .into_iter()
                    .map(normalize_fixed_chain)
                    .collect();
                // A fixed alias carries no scheduling policy; leaf origins retain selectors.
                if choice.group_type == super::GroupType::RoundRobin && choice.members.len() == 1 {
                    hops.extend(choice.members.remove(0).hops.into_vec());
                } else {
                    hops.push(ResolvedClientHop::Choice(choice));
                }
            }
            hop => hops.push(hop),
        }
    }
    ResolvedClientChain {
        hops: OneOrSome::Some(hops),
    }
}

pub(super) fn collect_devices(
    validated: &mut ValidatedConfigs,
    groups: &mut super::compiler::Groups,
    catalog: &mut Option<crate::control::catalog::CatalogDraft>,
) -> io::Result<()> {
    let mut clients = ClientRegistry::default();
    // Unused groups still get normalized and assigned consistent IDs before filtering active ones.
    let mut sorted_groups: Vec<_> = groups.iter_mut().collect();
    sorted_groups.sort_by_key(|(name, _)| *name);
    for (_, group) in sorted_groups {
        super::plan_ops::visit_leaves(group, &mut |client| {
            visit_client(client.resolved_mut(), &mut |client| {
                clients.register(client)
            })
        })?;
    }
    validated.visit_clients(&mut |client| clients.register(client))?;
    if !validated.control.listeners.is_empty() {
        super::validate::refresh_catalog_clients(validated, groups, catalog)?;
    }
    let mut used = HashSet::new();
    validated.visit_clients(&mut |client| {
        if let ResolvedClientProxyConfig::Masque(config) = &client.protocol {
            used.insert(config.endpoint_id.clone());
        }
        Ok(())
    })?;
    validated.masque_endpoints = clients
        .endpoints
        .into_iter()
        .filter(|endpoint| used.contains(&endpoint.id))
        .collect();
    Ok(())
}

/// Assigns active MASQUE endpoint IDs to catalog-only leaves (e.g. from unused rule groups)
/// when their canonical settings match an active endpoint, so controller probes share it.
pub(super) fn match_catalog_leaves(validated: &mut ValidatedConfigs) -> io::Result<()> {
    let Some(catalog) = &mut validated.catalog else {
        return Ok(());
    };
    let active: HashMap<serde_yaml::Value, String> = validated
        .masque_endpoints
        .iter()
        .map(|endpoint| (endpoint.canonical_key.clone(), endpoint.id.clone()))
        .collect();
    if active.is_empty() {
        return Ok(());
    }
    for node in catalog.nodes.values_mut() {
        if let crate::control::catalog::CatalogNode::Leaf(client) = node {
            visit_client(client, &mut |client| {
                normalize_client(client)?;
                if !client.protocol.is_masque() {
                    return Ok(());
                }
                if let ResolvedClientProxyConfig::Masque(config) = &client.protocol
                    && !config.endpoint_id.is_empty()
                {
                    return Ok(());
                }
                let key = canonical_key(client)?;
                if let Some(id) = active.get(&key)
                    && let ResolvedClientProxyConfig::Masque(config) = &mut client.protocol
                {
                    config.endpoint_id = id.clone();
                }
                Ok(())
            })?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{Config, create_server_configs};
    use serde_json::{Value, json};

    fn validate(configs: Value) -> io::Result<ValidatedConfigs> {
        let configs: Vec<Config> = serde_json::from_value(configs).unwrap();
        create_server_configs(configs)
    }

    fn masque_client(mut protocol: Value) -> Value {
        protocol["type"] = json!("masque");
        json!({
            "address": "edge.example:443",
            "protocol": protocol,
        })
    }

    fn collect_endpoint_ids(validated: &mut ValidatedConfigs) -> Vec<String> {
        let mut ids = Vec::new();
        validated
            .visit_clients(&mut |client| {
                if let ResolvedClientProxyConfig::Masque(config) = &client.protocol {
                    ids.push(config.endpoint_id.clone());
                }
                Ok(())
            })
            .unwrap();
        ids
    }

    #[test]
    fn identical_configs_across_rules_and_groups_share_one_endpoint_id() {
        let client_a = masque_client(json!({
            "network": "h3-proxy",
            "username": "alice",
            "password": "secret",
            "headers": {"X-Custom": "1", "X-Other": "2"},
        }));
        let mut client_b = masque_client(json!({
            "network": "h3-proxy",
            "username": "alice",
            "password": "secret",
            "sni": "EDGE.EXAMPLE",
            "keepalive_secs": 15,
            "congestion_controller": "cubic",
            "headers": {"x-other": "2", "x-custom": "1"},
        }));
        client_b["address"] = json!("EDGE.EXAMPLE:443");

        let mut validated = validate(json!([
            {"client_group": "g1", "client_chain": client_a},
            {"client_group": "g2", "client_chain": client_b},
            {
                "address": "127.0.0.1:0",
                "protocol": {"type": "socks"},
                "rules": [
                    {"masks": "a.example", "action": "allow", "client_chain": "g1"},
                    {"masks": "b.example", "action": "allow", "client_chain": "g2"},
                    {"masks": "c.example", "action": "allow", "client_chain": client_a},
                ]
            }
        ]))
        .unwrap();

        assert_eq!(validated.masque_endpoints.len(), 1);
        let ids = collect_endpoint_ids(&mut validated);
        assert_eq!(ids.len(), 3);
        assert!(ids.iter().all(|id| id == &validated.masque_endpoints[0].id));
    }

    #[test]
    fn distinct_configs_to_same_address_get_distinct_endpoint_ids() {
        let base = masque_client(json!({
            "network": "h3-proxy",
            "username": "alice",
            "password": "secret",
        }));
        let diff_network = masque_client(json!({
            "network": "h2-proxy",
            "username": "alice",
            "password": "secret",
        }));
        let diff_uri = masque_client(json!({
            "network": "h3-proxy",
            "uri": "https://edge.example/",
            "username": "alice",
            "password": "secret",
        }));
        let diff_user = masque_client(json!({
            "network": "h3-proxy",
            "username": "bob",
            "password": "secret",
        }));

        let mut validated = validate(json!([
            {
                "address": "127.0.0.1:0",
                "protocol": {"type": "socks"},
                "rules": [
                    {"masks": "a.example", "action": "allow", "client_chain": base},
                    {"masks": "b.example", "action": "allow", "client_chain": diff_network},
                    {"masks": "c.example", "action": "allow", "client_chain": diff_uri},
                    {"masks": "d.example", "action": "allow", "client_chain": diff_user},
                ]
            }
        ]))
        .unwrap();

        assert_eq!(validated.masque_endpoints.len(), 4);
        let ids = collect_endpoint_ids(&mut validated);
        let unique: HashSet<_> = ids.iter().collect();
        assert_eq!(unique.len(), 4);
    }

    #[test]
    fn nested_masque_carrier_is_registered_before_outer_masque_and_shared() {
        let inner = masque_client(json!({
            "network": "h3-proxy",
            "username": "inner",
            "password": "pw",
        }));
        let outer = masque_client(json!({
            "network": "h2-proxy",
            "username": "outer",
            "password": "pw",
            "peer_client_chain": [inner],
        }));

        let validated = validate(json!([
            {
                "address": "127.0.0.1:0",
                "protocol": {"type": "socks"},
                "rules": [
                    {"masks": "outer.example", "action": "allow", "client_chain": outer},
                    {"masks": "inner.example", "action": "allow", "client_chain": inner},
                ]
            }
        ]))
        .unwrap();

        assert_eq!(validated.masque_endpoints.len(), 2);
        // Inner carrier must precede outer endpoint so Prepared builds inner first.
        assert_eq!(
            validated.masque_endpoints[0].settings.username.as_deref(),
            Some("inner")
        );
        assert_eq!(
            validated.masque_endpoints[1].settings.username.as_deref(),
            Some("outer")
        );
        assert!(
            validated.masque_endpoints[0]
                .settings
                .peer_client_chain
                .is_none()
        );
        assert!(
            validated.masque_endpoints[1]
                .settings
                .peer_client_chain
                .is_some()
        );
    }

    #[test]
    fn dns_routes_and_controller_catalog_share_endpoint_id_with_rules() {
        let mut named = masque_client(json!({
            "network": "h3-proxy",
            "bearer_token": "tok",
        }));
        named["name"] = json!("my-masque");

        let validated = validate(json!([
            {"clash_api_address": "127.0.0.1:0", "secret": "test"},
            {"client_group": "m", "client_chain": named},
            {"dns_group": "d", "dns_servers": [{"url": "tcp://192.0.2.53", "client_chain": "m"}]},
            {
                "address": "127.0.0.1:0",
                "protocol": {"type": "socks"},
                "dns": {"servers": "d"},
                "rules": [{"masks": "0.0.0.0/0", "action": "allow", "client_chain": "m"}]
            }
        ]))
        .unwrap();

        assert_eq!(validated.masque_endpoints.len(), 1);
        let expected_id = &validated.masque_endpoints[0].id;
        let catalog = validated.catalog.as_ref().unwrap();
        let crate::control::catalog::CatalogNode::Leaf(leaf) = &catalog.nodes["my-masque"] else {
            panic!("expected catalog leaf");
        };
        let ResolvedClientProxyConfig::Masque(leaf_masque) = &leaf.protocol else {
            panic!("expected MASQUE leaf");
        };
        assert_eq!(&leaf_masque.endpoint_id, expected_id);
    }
}
