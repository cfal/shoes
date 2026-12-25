use std::io;

use super::{Config, ConfigSelection, RuleConfig, ServerProxyConfig};
use crate::option_util::NoneOrSome;
use crate::rules::Compiler;

fn rules(
    rules: &mut NoneOrSome<ConfigSelection<RuleConfig>>,
    visitor: &mut dyn FnMut(&mut RuleConfig) -> io::Result<()>,
    group: &mut dyn FnMut(&str) -> io::Result<()>,
) -> io::Result<()> {
    for rule in rules.iter_mut() {
        match rule {
            ConfigSelection::Config(rule) => visitor(rule)?,
            ConfigSelection::GroupName(name) => group(name)?,
        }
    }
    Ok(())
}

fn protocol(
    protocol: &mut ServerProxyConfig,
    visitor: &mut dyn FnMut(&mut RuleConfig) -> io::Result<()>,
    group: &mut dyn FnMut(&str) -> io::Result<()>,
) -> io::Result<()> {
    use crate::config::layers::Layer;
    let mut layers = protocol.layers_mut();
    layers.sort_unstable_by_key(Layer::order);
    for layer in layers {
        match layer {
            Layer::Tls(_, t) => {
                rules(&mut t.override_rules, visitor, group)?;
                self::protocol(&mut t.protocol, visitor, group)?;
            }
            Layer::Websocket(_, t) => {
                rules(&mut t.override_rules, visitor, group)?;
                self::protocol(&mut t.protocol, visitor, group)?;
            }
            Layer::Shadow(_, t) => {
                rules(&mut t.override_rules, visitor, group)?;
                self::protocol(&mut t.protocol, visitor, group)?;
            }
            Layer::Reality(_, t) => {
                rules(&mut t.override_rules, visitor, group)?;
                self::protocol(&mut t.protocol, visitor, group)?;
            }
            Layer::Wrapper(_, p) => self::protocol(p, visitor, group)?,
        }
    }
    Ok(())
}

pub(crate) fn compile(configs: &mut [Config], compiler: &mut Compiler) -> io::Result<()> {
    visit(configs, &mut |rule| rule.compile(compiler), &mut |_| Ok(()))
}

pub(crate) fn visit(
    configs: &mut [Config],
    visitor: &mut dyn FnMut(&mut RuleConfig) -> io::Result<()>,
    group: &mut dyn FnMut(&str) -> io::Result<()>,
) -> io::Result<()> {
    for config in configs {
        match config {
            Config::Server(server) => {
                rules(&mut server.rules, visitor, group)?;
                protocol(&mut server.protocol, visitor, group)?;
            }
            Config::TunServer(tun) => rules(&mut tun.rules, visitor, group)?,
            Config::RuleConfigGroup(group) => {
                for rule in group.rules.iter_mut() {
                    visitor(rule)?;
                }
            }
            _ => {}
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    #[test]
    fn generated_defaults_are_compiled_during_validation() {
        for rules in ["[]", "block-all", "allow-all-direct"] {
            let configs = serde_yaml::from_str(&format!(
                "- address: '127.0.0.1:1080'\n  protocol: {{type: socks}}\n  rules: {rules}\n"
            ))
            .unwrap();
            let validated = crate::config::create_server_configs(configs).unwrap();
            let crate::config::ResolvedConfig::Server(server) = &validated.configs[0] else {
                panic!("expected server")
            };
            let rule = server.rules.iter().next().unwrap();
            let predicate = rule
                .criteria
                .compiled
                .as_ref()
                .unwrap_or_else(|| panic!("uncompiled validation-generated rule: {rules}"));
            assert_eq!(
                predicate.evaluate(Some("example.com"), None, 443),
                crate::rules::Outcome::Match,
                "rules: {rules}"
            );
        }
    }

    #[test]
    fn group_predicates_are_shared_before_listener_expansion() {
        let configs = serde_yaml::from_str(
            "\
- rule_group: shared\n  rules: [{masks: {domain_suffix: [example.com]}, action: block}]\n\
- address: '127.0.0.1:1080'\n  protocol: {type: socks}\n  rules: shared\n\
- address: '127.0.0.1:1081'\n  protocol: {type: socks}\n  rules: shared\n",
        )
        .unwrap();
        let validated = crate::config::create_server_configs(configs).unwrap();
        let predicates: Vec<_> = validated
            .configs
            .iter()
            .filter_map(|config| {
                if let crate::config::ResolvedConfig::Server(server) = config {
                    let rule = server.rules.iter().next().unwrap();
                    Some(rule.criteria.compiled.as_ref().unwrap().clone())
                } else {
                    None
                }
            })
            .collect();
        assert_eq!(predicates.len(), 2);
        assert!(Arc::ptr_eq(&predicates[0], &predicates[1]));
    }
}
