use std::io;

use super::ValidatedConfigs;
use super::resolved::{
    ResolvedClientChain as ClientChain, ResolvedClientConfig as ClientConfig,
    ResolvedClientHop as ClientChainHop, ResolvedClientProxyConfig as ClientProxyConfig,
    ResolvedConfig as Config, ResolvedRuleActionConfig as RuleActionConfig,
    ResolvedRuleConfig as RuleConfig, ResolvedServerProxyConfig as ServerProxyConfig,
    ResolvedShadowTlsServerHandshakeConfig as ShadowTlsServerHandshakeConfig,
};
use crate::option_util::NoneOrSome;

type Visitor<'a> = dyn FnMut(&mut ClientConfig) -> io::Result<()> + 'a;

pub(crate) fn rules(configs: &[Config]) -> impl Iterator<Item = &RuleConfig> {
    configs.iter().flat_map(|config| {
        let (rules, protocol) = match config {
            Config::Server(server) => (&server.rules, Some(&server.protocol)),
            Config::TunServer(tun) => (&tun.rules, None),
        };
        rules
            .iter()
            .chain(protocol.into_iter().flat_map(protocol_rules))
    })
}

fn protocol_rules(protocol: &ServerProxyConfig) -> Box<dyn Iterator<Item = &RuleConfig> + '_> {
    use super::layers::Layer;
    Box::new(protocol.layers().into_iter().flat_map(|layer| {
        let (rules, inner) = match layer {
            Layer::Tls(_, t) => (Some(&t.override_rules), &t.protocol),
            Layer::Shadow(_, t) => (Some(&t.override_rules), &t.protocol),
            Layer::Reality(_, t) => (Some(&t.override_rules), &t.protocol),
            Layer::Websocket(_, t) => (Some(&t.override_rules), &t.protocol),
            Layer::Wrapper(_, p) => (None, p),
        };
        rules
            .into_iter()
            .flat_map(|rules| rules.iter())
            .chain(protocol_rules(inner))
    }))
}

pub(crate) fn visit_chain(chain: &mut ClientChain, visitor: &mut Visitor<'_>) -> io::Result<()> {
    for hop in chain.hops.iter_mut() {
        visit_hop(hop, visitor)?;
    }
    Ok(())
}

pub(crate) fn visit_hop(hop: &mut ClientChainHop, visitor: &mut Visitor<'_>) -> io::Result<()> {
    super::plan_ops::visit_leaves(hop, &mut |client| visit_client(client, visitor))
}

pub(crate) fn visit_client(client: &mut ClientConfig, visitor: &mut Visitor<'_>) -> io::Result<()> {
    if let ClientProxyConfig::Wireguard(config) = &mut client.protocol
        && let Some(chain) = &mut config.peer_client_chain
    {
        visit_chain(chain, visitor)?;
    }
    visitor(client)
}

pub(crate) fn client_tree(client: &ClientConfig) -> Box<dyn Iterator<Item = &ClientConfig> + '_> {
    let carrier: Box<dyn Iterator<Item = &ClientConfig>> = match &client.protocol {
        ClientProxyConfig::Wireguard(config) => Box::new(
            config
                .peer_client_chain
                .iter()
                .flat_map(|chain| chain.hops.iter().flat_map(super::composition::clients))
                .flat_map(client_tree),
        ),
        _ => Box::new(std::iter::empty()),
    };
    Box::new(carrier.chain(std::iter::once(client)))
}

fn visit_rules(rules: &mut NoneOrSome<RuleConfig>, visitor: &mut Visitor<'_>) -> io::Result<()> {
    for rule in rules.iter_mut() {
        if let RuleActionConfig::Allow { client_chains, .. } = &mut rule.action {
            for chain in client_chains.iter_mut() {
                visit_chain(chain, visitor)?;
            }
        }
    }
    Ok(())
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
                        visit_hop(hop, visitor)?;
                    }
                }
            }
            Layer::Reality(_, t) => {
                visit_rules(&mut t.override_rules, visitor)?;
                visit_protocol(&mut t.protocol, visitor)?;
                for hop in t.dest_client_chain.iter_mut() {
                    visit_hop(hop, visitor)?;
                }
            }
            Layer::Wrapper(_, p) => visit_protocol(p, visitor)?,
        }
    }
    Ok(())
}

impl ValidatedConfigs {
    pub(crate) fn refresh_catalog(&mut self) -> io::Result<()> {
        if let Some(mut catalog) = self.catalog.take() {
            self.visit_clients(&mut |client| {
                catalog.update_client(client);
                Ok(())
            })?;
            self.catalog = Some(catalog);
        }
        Ok(())
    }

    pub(crate) fn visit_clients(&mut self, visitor: &mut Visitor<'_>) -> io::Result<()> {
        for source in &mut self.remote_rules {
            if let Some(download) = &mut source.download {
                visit_chain(&mut download.client_chain, visitor)?;
            }
        }
        for config in &mut self.configs {
            match config {
                Config::Server(server) => {
                    visit_rules(&mut server.rules, visitor)?;
                    visit_protocol(&mut server.protocol, visitor)?;
                }
                Config::TunServer(tun) => visit_rules(&mut tun.rules, visitor)?,
            }
        }
        for endpoint in &mut self.wireguard_endpoints {
            if let Some(chain) = &mut endpoint.peer_client_chain {
                visit_chain(chain, visitor)?;
            }
            if let Some(inbound) = &mut endpoint.inbound {
                visit_rules(&mut inbound.rules, visitor)?;
            }
        }
        for group in &mut self.dns_groups {
            for spec in &mut group.specs {
                for chain in &mut spec.client_chains {
                    visit_chain(chain, visitor)?;
                }
            }
        }
        Ok(())
    }
}
