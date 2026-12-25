use std::io;

use super::{
    ClientChain, ClientChainHop, ClientConfig, ClientProxyConfig, Config, ConfigSelection,
    RuleActionConfig, RuleConfig, ServerProxyConfig, ShadowTlsServerHandshakeConfig,
};
use crate::option_util::NoneOrSome;

type Visitor<'a> = dyn FnMut(&mut ClientConfig) -> io::Result<()> + 'a;

fn visit_chain(chain: &mut ClientChain, visitor: &mut Visitor<'_>) -> io::Result<()> {
    for hop in chain.hops.iter_mut() {
        visit_source_hop(hop, visitor)?;
    }
    Ok(())
}

fn visit_source_hop(hop: &mut ClientChainHop, visitor: &mut Visitor<'_>) -> io::Result<()> {
    match hop {
        ClientChainHop::Single(selection) => visit_selection(selection, visitor),
        ClientChainHop::Pool(selections) => {
            for selection in selections.iter_mut() {
                visit_selection(selection, visitor)?;
            }
            Ok(())
        }
    }
}

fn visit_selection(
    selection: &mut ConfigSelection<ClientConfig>,
    visitor: &mut Visitor<'_>,
) -> io::Result<()> {
    if let ConfigSelection::Config(client) = selection {
        visit_source_client(client, visitor)?;
    }
    Ok(())
}

pub(crate) fn visit_source_client(
    client: &mut ClientConfig,
    visitor: &mut Visitor<'_>,
) -> io::Result<()> {
    if let ClientProxyConfig::Wireguard(config) = &mut client.protocol
        && let Some(chain) = &mut config.peer_client_chain
    {
        visit_chain(chain, visitor)?;
    }
    visitor(client)
}

fn visit_action(action: &mut RuleActionConfig, visitor: &mut Visitor<'_>) -> io::Result<()> {
    if let RuleActionConfig::Allow { client_chains, .. } = action {
        for chain in client_chains.iter_mut() {
            visit_chain(chain, visitor)?;
        }
    }
    Ok(())
}

fn visit_rules(
    rules: &mut NoneOrSome<ConfigSelection<RuleConfig>>,
    visitor: &mut Visitor<'_>,
) -> io::Result<()> {
    for rule in rules.iter_mut() {
        if let ConfigSelection::Config(rule) = rule {
            visit_action(&mut rule.action, visitor)?;
        }
    }
    Ok(())
}

fn visit_dns(
    specs: &mut NoneOrSome<super::DnsServerSpec>,
    visitor: &mut Visitor<'_>,
) -> io::Result<()> {
    for spec in specs.iter_mut() {
        if let super::DnsServerSpec::WithOptions { client_chain, .. } = spec {
            for chain in client_chain.iter_mut() {
                visit_chain(chain, visitor)?;
            }
        }
    }
    Ok(())
}

pub(crate) fn visit_source_configs(
    configs: &mut [Config],
    visitor: &mut Visitor<'_>,
) -> io::Result<()> {
    for config in configs.iter_mut() {
        match config {
            Config::GlobalSettings(settings) => {
                if let Some(dns) = &mut settings.default_dns {
                    visit_dns(&mut dns.servers, visitor)?;
                }
            }
            Config::ClientConfigGroup(group) => {
                for member in group.client_chains.iter_mut() {
                    match member {
                        super::ClientGroupMember::Client(client) => {
                            visit_selection(client, visitor)?
                        }
                        super::ClientGroupMember::Chain { chain, .. } => {
                            visit_chain(chain, visitor)?
                        }
                    }
                }
            }
            Config::RuleConfigGroup(group) => {
                for rule in group.rules.iter_mut() {
                    visit_action(&mut rule.action, visitor)?;
                }
            }
            Config::Server(server) => {
                visit_rules(&mut server.rules, visitor)?;
                visit_protocol(&mut server.protocol, visitor)?;
                if let Some(dns) = &mut server.dns {
                    visit_dns(&mut dns.servers, visitor)?;
                }
            }
            Config::TunServer(tun) => {
                visit_rules(&mut tun.rules, visitor)?;
                if let Some(dns) = &mut tun.dns {
                    visit_dns(&mut dns.servers, visitor)?;
                }
            }
            Config::DnsConfigGroup(group) => visit_dns(&mut group.dns_servers, visitor)?,
            _ => {}
        }
    }
    crate::rule_set::visit_sources(configs, &mut |rule_source| {
        if let Some(download) = &mut rule_source.download {
            visit_chain(&mut download.client_chain, visitor)?;
        }
        Ok(())
    })
}

fn visit_protocol(protocol: &mut ServerProxyConfig, visitor: &mut Visitor<'_>) -> io::Result<()> {
    if let ServerProxyConfig::Wireguard(config) = protocol
        && let Some(chain) = &mut config.peer_client_chain
    {
        visit_chain(chain, visitor)?;
    }
    use crate::config::layers::Layer;
    let mut layers = protocol.layers_mut();
    layers.sort_unstable_by_key(Layer::order);
    for layer in layers {
        match layer {
            Layer::Tls(_, t) => {
                visit_rules(&mut t.override_rules, visitor)?;
                visit_protocol(&mut t.protocol, visitor)?;
            }
            Layer::Websocket(_, t) => {
                visit_rules(&mut t.override_rules, visitor)?;
                visit_protocol(&mut t.protocol, visitor)?;
            }
            Layer::Shadow(_, t) => {
                visit_rules(&mut t.override_rules, visitor)?;
                visit_protocol(&mut t.protocol, visitor)?;
                if let ShadowTlsServerHandshakeConfig::Remote(remote) = &mut t.handshake {
                    for hop in remote.client_chain.iter_mut() {
                        visit_source_hop(hop, visitor)?;
                    }
                }
            }
            Layer::Reality(_, t) => {
                visit_rules(&mut t.override_rules, visitor)?;
                visit_protocol(&mut t.protocol, visitor)?;
                for hop in t.dest_client_chain.iter_mut() {
                    visit_source_hop(hop, visitor)?;
                }
            }
            Layer::Wrapper(_, p) => visit_protocol(p, visitor)?,
        }
    }
    Ok(())
}
