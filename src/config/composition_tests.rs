use crate::config::create_server_configs;
use serde_json::{Value, json};

use crate::config::ResolvedClientConfig as ClientConfig;

fn selector(members: Value) -> Value {
    let members: Vec<_> = members
        .as_array()
        .unwrap()
        .iter()
        .map(|member| {
            if member.get("chain").is_some() {
                member.clone()
            } else {
                json!({"chain":[member]})
            }
        })
        .collect();
    json!({"client_group":"out", "type":"selector",
        "client_chains":members})
}

fn proxy(name: &str) -> Value {
    json!({"name":name, "address":"192.0.2.10:80", "protocol":{"type":"http"}})
}

fn server(chain: Value) -> Value {
    json!({"address":"127.0.0.1:0", "protocol":{"type":"socks"},
        "rules":[{"mask":"0.0.0.0/0", "action":"allow", "client_chain":chain}]})
}

fn validate(values: Value) -> std::io::Result<crate::config::ValidatedConfigs> {
    create_server_configs(serde_json::from_value(values).unwrap())
}

#[test]
fn composition_validation_preserves_fixed_and_variable_prefixes() {
    use crate::config::{ResolvedClientChain, ResolvedClientHop, composition};
    use crate::option_util::OneOrSome;

    let validate = |pools: Vec<Vec<ClientConfig>>| {
        let hops = pools
            .into_iter()
            .map(|clients| {
                composition::pool_choice(
                    clients
                        .into_iter()
                        .map(|client| ResolvedClientChain {
                            hops: OneOrSome::One(ResolvedClientHop::Single(client)),
                        })
                        .collect(),
                )
            })
            .collect();
        composition::validate(&OneOrSome::Some(hops))
    };
    let proxy: ClientConfig = crate::config::test_support::from_json(proxy("proxy")).unwrap();
    let protocol = json!({"type":"naive", "username":"user", "password":"secret"});
    for protocol in [protocol.clone(), json!({"type":"tls", "protocol":protocol})] {
        let naive: ClientConfig = crate::config::test_support::from_json(json!({
            "address":"192.0.2.20:443", "protocol":protocol
        }))
        .unwrap();
        validate(vec![vec![proxy.clone()], vec![naive.clone()]]).unwrap();
        validate(vec![
            vec![naive.clone(), proxy.clone()],
            vec![proxy.clone()],
        ])
        .unwrap();
        for hops in [
            vec![vec![proxy.clone(), proxy.clone()], vec![naive.clone()]],
            vec![
                vec![proxy.clone(), proxy.clone()],
                vec![proxy.clone()],
                vec![naive],
            ],
        ] {
            validate(hops).unwrap();
        }
    }
}

#[cfg(unix)]
fn wireguard(carrier: Value) -> Value {
    let mut group = crate::wireguard::test_support::client(51820);
    group["client_chains"][0]["protocol"]["peer_client_chain"] = carrier;
    group
}

#[test]
fn naive_choice_entries_and_shared_variable_suffixes_are_supported() {
    let naive = json!({"address":"192.0.2.20:443",
        "protocol":{"type":"naive", "username":"user", "password":"secret"}});
    let groups = vec![
        json!({"client_group":"inner", "client_chains":[
            {"chain":[naive]}, {"chain":[proxy("prefix"), naive]}
        ]}),
        json!({"client_group":"outer", "client_chains":[
            {"chain":["inner"]}, {"chain":[proxy("other")]}
        ]}),
    ];
    for route in [
        json!("outer"),
        json!(["outer", naive]),
        json!([{"pool":[proxy("a"), proxy("b")]}, "outer"]),
    ] {
        let mut configs = groups.clone();
        configs.push(server(route));
        validate(json!(configs)).unwrap();
    }
    validate(json!([{"client_group":"out", "client_chains":[
        {"chain":[proxy("fixed")]},
        {"chain":[{"pool":[proxy("a"), proxy("b")]}, naive]}
    ]}]))
    .unwrap();
}

#[cfg(unix)]
#[test]
fn health_review5_dynamic_wireguard_allowed_in_unused_groups_and_all_policies() {
    for kind in ["round-robin", "selector", "url-test"] {
        let mut carrier = json!({"client_group":"carrier", "type":kind,
            "client_chains":[{"chain": ["direct"]}, {"chain": [proxy("tcp-only")]}]});
        if kind == "url-test" {
            carrier["url"] = json!("http://192.0.2.1/");
        }
        validate(json!([
            wireguard(json!("carrier")),
            carrier,
            selector(json!(["wg"]))
        ]))
        .unwrap();
    }
}

#[cfg(unix)]
#[test]
fn health_review5_wireguard_health_covers_recursive_and_separate_hops() {
    let carrier = json!({"client_group":"carrier", "type":"selector", "client_chains":[{"chain": ["direct"]}, {"chain": [proxy("tcp-only")]}]});
    let mut inner = wireguard(json!("carrier"));
    inner["client_group"] = json!("inner");
    inner["client_chains"][0]["name"] = json!("inner-wg");
    inner["client_chains"][0]["address"] = json!("127.0.0.1:51821");
    inner["client_chains"][0]["protocol"]["private_key"] =
        json!(crate::wireguard::test_support::key(44));
    inner["client_chains"][0]["protocol"]["public_key"] =
        json!(crate::wireguard::test_support::public(45));
    inner["client_chains"][0]["protocol"]["addresses"] = json!(["10.78.0.2/32"]);
    let mut outer = wireguard(json!("inner"));
    outer["client_chains"][0]["protocol"]["mtu"] = json!(1280);
    validate(json!([
        inner.clone(), carrier.clone(), outer.clone(),
        {"client_group":"out", "client_chains":["wg"]}
    ]))
    .unwrap();
    validate(json!([
        inner,
        carrier.clone(),
        outer,
        selector(json!(["wg"]))
    ]))
    .unwrap();

    for dns in [false, true] {
        let chain = json!(["wg", "out"]);
        let consumer = if dns {
            json!({"dns_group":"dns", "dns_servers":[{"url":"tcp://192.0.2.53", "client_chain":{"chain":chain}}]})
        } else {
            server(chain)
        };
        validate(json!([
            wireguard(json!("carrier")),
            carrier.clone(),
            selector(json!([proxy("end")])),
            consumer
        ]))
        .unwrap();
    }
    // A group can combine a selector branch and a dynamic WireGuard sibling.
    validate(
        json!([wireguard(json!("carrier")), carrier, selector(json!(["direct"])),
        {"client_group":"mixed", "client_chains":[{"chain": ["out"]}, {"chain": ["wg"]}]}]),
    )
    .unwrap();
}

#[test]
fn naive_acceptance_covers_prefixes_wrappers_and_dns() {
    let naive = json!({"type":"naive", "username":"user", "password":"secret"});
    for protocol in [
        naive.clone(),
        json!({"type":"sudoku_mask", "protocol":{"type":"tls", "verify":false, "protocol":naive.clone()}}),
        json!({"type":"tls", "verify":false, "protocol":naive.clone()}),
        json!({"type":"ws", "protocol":naive.clone()}),
        json!({"type":"shadowtls", "password":"secret", "protocol":naive.clone()}),
        json!({"type":"reality", "public_key":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", "sni_hostname":"example.com", "protocol":naive.clone()}),
        json!({"type":"xhttp", "mode":"stream-one", "protocol":naive}),
    ] {
        let hop = json!({"name":"naive", "address":"192.0.2.20:443", "protocol":protocol});
        let connector = crate::tcp_factory::proxy_connector_impl::create_proxy_connector(
            crate::config::test_support::from_json(hop.clone()).unwrap(),
            std::sync::Arc::new(crate::resolver::NativeResolver::new()),
        )
        .unwrap()
        .unwrap();
        assert!(connector.needs_carrier_dialer());
        validate(json!([
            selector(json!([proxy("a"), proxy("b")])),
            server(json!(["out", hop.clone()]))
        ]))
        .unwrap();
        validate(json!([
            selector(json!([hop.clone()])),
            server(json!([{"pool":[proxy("a"), proxy("b")]}, "out"]))
        ]))
        .unwrap();
        validate(
            json!([selector(json!([proxy("a"), proxy("b")])),
            {"dns_group":"dns", "dns_servers":[{"url":"tcp://192.0.2.53", "client_chain":{"chain":["out", hop]}}]}])
        ).unwrap();
    }
}

#[cfg(unix)]
#[test]
fn health_review5_inline_carriers_are_expanded_without_route_health_restrictions() {
    let mut inner = wireguard(json!("carrier"))["client_chains"][0].clone();
    inner["address"] = json!("127.0.0.1:51821");
    inner["protocol"]["private_key"] = json!(crate::wireguard::test_support::key(44));
    inner["protocol"]["public_key"] = json!(crate::wireguard::test_support::public(45));
    inner["protocol"]["addresses"] = json!(["10.78.0.2/32"]);
    let mut outer = wireguard(json!({"chain":[{"pool":["out", inner]}]}));
    outer["client_chains"][0]["protocol"]["mtu"] = json!(1280);
    let carrier = json!({"client_group":"carrier", "type":"selector", "client_chains":[{"chain": ["direct"]}, {"chain": [proxy("tcp-only")]}]});
    validate(
        json!([outer.clone(), carrier.clone(), {"client_group":"out", "client_chains":["direct"]}]),
    )
    .unwrap();
    validate(json!([outer, carrier, selector(json!(["direct"]))])).unwrap();
}

#[cfg(unix)]
#[test]
fn health_review7_peer_chains_accept_dynamic_carriers_with_group_health() {
    let carrier = json!({"client_group":"carrier", "type":"selector",
        "client_chains":[{"chain": ["direct"]}, {"chain": [proxy("tcp-only")]}]});
    let mut inner = wireguard(json!("carrier"));
    inner["client_group"] = json!("inner");
    inner["client_chains"][0]["name"] = json!("inner-wg");
    inner["client_chains"][0]["address"] = json!("127.0.0.1:51821");
    inner["client_chains"][0]["protocol"]["private_key"] =
        json!(crate::wireguard::test_support::key(44));
    inner["client_chains"][0]["protocol"]["public_key"] =
        json!(crate::wireguard::test_support::public(45));
    inner["client_chains"][0]["protocol"]["addresses"] = json!(["10.78.0.2/32"]);
    let members = json!([{"name":"end", "address":"192.0.2.10:80",
        "protocol":crate::wireguard::test_support::vless_protocol()}]);

    for chain in [
        json!({"chain":["inner", "out"]}),
        json!({"chain":[{"pool":["out", "inner"]}]}),
    ] {
        let mut outer = wireguard(chain);
        outer["client_chains"][0]["protocol"]["mtu"] = json!(1280);
        for used in [false, true] {
            let mut configs = vec![inner.clone(), carrier.clone(), outer.clone()];
            if used {
                configs.push(server(json!("wg")));
            }
            let mut ordinary = configs.clone();
            ordinary.push(json!({"client_group":"out", "client_chains":members}));
            validate(json!(ordinary)).unwrap();

            configs.push(selector(members.clone()));
            validate(json!(configs)).unwrap();
        }
    }
}

#[test]
fn naive_allows_fixed_and_shared_variable_prefixes() {
    let naive = json!({"name":"naive", "address":"192.0.2.20:443",
        "protocol":{"type":"naive", "username":"user", "password":"secret"}});
    validate(json!([
        selector(json!([proxy("a")])),
        server(json!(["out", naive.clone()]))
    ]))
    .unwrap();
    validate(json!([
        selector(json!([naive.clone(), proxy("a")])),
        server(json!("out"))
    ]))
    .unwrap();
    validate(json!([
        selector(json!([proxy("a"), proxy("b")])),
        server(json!([naive.clone(), "out"]))
    ]))
    .unwrap();
    validate(json!([server(
        json!([{"pool":[proxy("a"), proxy("b")]}, naive])
    )]))
    .unwrap();
}

#[cfg(unix)]
#[test]
fn health_review5_static_wireguard_and_resolver_only_dynamics_remain_supported() {
    validate(json!([
        wireguard(json!("direct")),
        selector(json!(["wg"])),
        server(json!("out"))
    ]))
    .unwrap();
    let carrier = json!({"client_group":"carrier", "type":"selector", "client_chains":[{"chain": ["direct"]}, {"chain": [proxy("tcp-only")]}]});
    validate(
        json!([wireguard(json!("carrier")), carrier, selector(json!([proxy("a")])),
        {"dns_group":"dns", "dns_servers":[{"url":"tcp://192.0.2.53", "client_chain":"wg"}]},
        {"address":"127.0.0.1:0", "protocol":{"type":"socks"}, "dns":{"servers":"dns"},
            "rules":[{"mask":"0.0.0.0/0", "action":"allow", "client_chain":"out"}]}]),
    )
    .unwrap();
}

#[test]
fn selector_routes_do_not_enumerate_pool_products() {
    validate(json!([
        selector(json!([proxy("a"), proxy("b")])),
        server(json!(vec!["out"; 12]))
    ]))
    .unwrap();
}

#[test]
fn physical_hop_limit_accepts_sixty_four_flat_hops_but_not_sixty_five() {
    let hop = json!({"address":"192.0.2.10:80", "protocol":{"type":"http"}});
    validate(json!([server(json!(vec![hop.clone(); 64]))])).unwrap();
    let error = validate(json!([server(json!(vec![hop; 65]))]))
        .err()
        .unwrap()
        .to_string();
    assert!(error.contains("64 hops"), "{error}");
}

#[test]
fn physical_hop_limit_uses_the_longest_alternative_plus_the_suffix() {
    let hop = json!({"address":"192.0.2.10:80", "protocol":{"type":"http"}});
    let group = selector(json!([
        {"name":"short", "chain":vec![hop.clone(); 31]},
        {"name":"long", "chain":vec![hop.clone(); 32]}
    ]));
    for suffix in [32, 33] {
        let mut route = vec![json!("out")];
        route.extend(vec![hop.clone(); suffix]);
        let result = validate(json!([group, server(json!(route))]));
        if suffix == 32 {
            result.unwrap();
        } else {
            let error = result.err().unwrap().to_string();
            assert!(error.contains("64 hops"), "{error}");
        }
    }
}

#[test]
fn release_removed_keys() {
    let tls_target = json!({"cert":"cert", "key":"key", "protocol":{"type":"socks"}});
    let tls = json!({"address":"127.0.0.1:0", "protocol":{"type":"tls", "tls_targets":{"a.test":tls_target}}});
    super::parse_config_yaml(&json!([tls]).to_string()).unwrap();
    let mut failures = Vec::new();
    for (mut entry, path, key, value) in [
        (json!({}), "", "global_limits", json!({"max_connections":1})),
        (
            json!({"client_group":"out"}),
            "",
            "client_proxies",
            json!(["direct"]),
        ),
        (
            server(json!("direct")),
            "/rules/0",
            "client_proxy",
            json!("direct"),
        ),
        (
            json!({"client_group":"out","client_chain":{"address":"localhost:80","protocol":{"type":"tls","protocol":{"type":"http"}}}}),
            "/client_chain/protocol",
            "shadowtls_password",
            json!("password"),
        ),
        (
            json!({"address":"localhost:80","protocol":{"type":"vmess","cipher":"auto","user_id":"id"}}),
            "/protocol",
            "force_aead",
            json!(true),
        ),
        (
            json!({"client_group":"out","client_chain":{"address":"localhost:80","protocol":{"type":"vmess","cipher":"auto","user_id":"id"}}}),
            "/client_chain/protocol",
            "aead",
            json!(true),
        ),
        (tls.clone(), "/protocol", "sni_targets", json!({})),
        (tls.clone(), "/protocol", "targets", json!({})),
        (tls, "/protocol", "default_target", tls_target),
    ] {
        let target = entry.pointer_mut(path).unwrap();
        target.as_object_mut().unwrap().remove("client_chain");
        target[key] = value;
        let error = super::parse_config_yaml(&json!([entry]).to_string())
            .err()
            .map(|e| e.to_string())
            .unwrap_or_default();
        let replacement = match key {
            "client_proxy" | "client_proxies" => "write `client_chain: {pool: [a, b]}`",
            "aead" | "force_aead" => "delete the line",
            "shadowtls_password" => "Write `type: shadowtls`",
            "global_limits" => "under `global_settings`",
            "default_target" => "`default_tls_target`",
            _ => "`tls_targets`",
        };
        if !error.contains(key) || !error.contains(replacement) {
            failures.push((key, error));
        }
    }
    assert!(failures.is_empty(), "{failures:?}");
}

#[test]
fn a_pool_is_a_chain_of_its_own() {
    use super::{ClientChain, HopPlan, ResolvedConfig, ResolvedRuleActionConfig};
    let short = json!({"pool":["a", "b"]});
    let parsed: ClientChain = serde_json::from_value(short.clone()).unwrap();
    assert_eq!(
        serde_json::to_value(&parsed).unwrap(),
        json!({"chain":{"pool":["a", "b"]}})
    );
    for chain in [short.clone(), json!([short]), json!({"chain":[short]})] {
        let validated = validate(json!([
            {"client_group":"a","client_chain":proxy("first")},
            {"client_group":"b","client_chain":proxy("second")},
            {"client_group":"out","client_chain":chain},
            server(chain.clone()),
            {"dns_group":"dns","dns_servers":[
                {"url":"tcp://192.0.2.53","client_chain":chain},
                {"url":"tcp://192.0.2.54","client_chain":"out"}
            ]}
        ]))
        .unwrap();
        let ResolvedConfig::Server(server) = &validated.configs[0] else {
            panic!()
        };
        let ResolvedRuleActionConfig::Allow { client_chains, .. } =
            &server.rules.iter().next().unwrap().action
        else {
            panic!()
        };
        // One hop with two alternatives, not two hops.
        let chains: Vec<_> = client_chains.iter().collect();
        assert_eq!((chains.len(), chains[0].hops.iter().count()), (1, 1));
        let HopPlan::Choice(choice) = chains[0].hops.iter().next().unwrap() else {
            panic!("a pool must stay a choice")
        };
        assert_eq!(choice.members.len(), 2);
    }
    serde_json::from_value::<super::types::server::ShadowTlsRemoteHandshake>(
        json!({"address":"localhost:443", "client_chain":short}),
    )
    .unwrap();
    serde_json::from_value::<super::types::server::RealityServerConfig>(json!({
        "private_key":"key", "dest":"localhost:443", "dest_client_chain":short,
        "protocol":{"type":"socks"}
    }))
    .unwrap();
    let error =
        serde_json::from_value::<ClientChain>(json!({"pool":["a"], "extra":1})).unwrap_err();
    assert!(
        error
            .to_string()
            .contains("unknown field `extra` beside pool")
    );
}

#[test]
fn release_chain_shapes() {
    use super::{ResolvedClientHop, ResolvedConfig, ResolvedRuleActionConfig};
    for (chain, lengths) in [
        (json!(["a", "b"]), vec![2]),
        (json!([{"chain":["a"]},{"chain":["b"]}]), vec![1, 1]),
    ] {
        let validated = validate(json!([
            {"client_group":"a","client_chain":proxy("first")},
            {"client_group":"b","client_chain":proxy("second")},
            {"client_group":"out","client_chain":chain},
            server(chain.clone()),
            {"dns_group":"dns","dns_servers":[
                {"url":"tcp://192.0.2.53","client_chain":chain},
                {"url":"tcp://192.0.2.54","client_chain":"out"}
            ]}
        ]))
        .unwrap();
        let ResolvedConfig::Server(server) = &validated.configs[0] else {
            panic!()
        };
        let ResolvedRuleActionConfig::Allow { client_chains, .. } =
            &server.rules.iter().next().unwrap().action
        else {
            panic!()
        };
        assert_eq!(
            client_chains
                .iter()
                .map(|c| c.hops.len())
                .collect::<Vec<_>>(),
            lengths
        );
        let specs = &validated.dns_groups[0].specs;
        assert_eq!(
            specs[0]
                .client_chains
                .iter()
                .map(|c| c.hops.len())
                .collect::<Vec<_>>(),
            lengths
        );
        let group = &specs[1].client_chains[0];
        match group.hops.iter().next().unwrap() {
            ResolvedClientHop::Choice(choice) if choice.name == "out" => assert_eq!(
                choice
                    .members
                    .iter()
                    .map(|c| c.hops.len())
                    .collect::<Vec<_>>(),
                lengths
            ),
            _ => assert_eq!(vec![group.hops.len()], lengths),
        }
    }
}

#[cfg(unix)]
#[test]
fn masque_requires_a_valid_first_hop() {
    use aws_lc_rs::{
        encoding::{AsDer, EcPrivateKeyRfc5915Der},
        signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair},
    };
    use base64::{Engine, engine::general_purpose::STANDARD};

    let pair = EcdsaKeyPair::generate(&ECDSA_P256_SHA256_ASN1_SIGNING).unwrap();
    let der: EcPrivateKeyRfc5915Der<'_> = pair.private_key().as_der().unwrap();
    let client = json!({
        "address":"192.0.2.1:443",
        "protocol":{
            "type":"masque",
            "private_key":STANDARD.encode(der.as_ref()),
            "peer_public_key":rcgen::KeyPair::generate().unwrap().public_key_pem(),
            "addresses":["10.0.0.1", "fd00::1"]
        }
    });
    let parsed: crate::config::ClientConfig = serde_json::from_value(client.clone()).unwrap();
    assert_eq!(parsed.transport, crate::config::Transport::Udp);
    let crate::config::ClientProxyConfig::Masque(settings) = parsed.protocol else {
        panic!("expected MASQUE");
    };
    assert_eq!(settings.sni(), "consumer-masque.cloudflareclient.com");
    assert_eq!(settings.mtu(), 1280);
    assert_eq!(settings.handshake_timeout_secs, 15);
    for (network, uri, accepted) in [
        ("h3", "https://connect.example:8443/tunnel?q=1", true),
        ("h2", "https://connect.example:8443", true),
        ("h2", "https://connect.example/path", false),
        ("h2", "https://connect.example/?query", false),
        ("h3", "/relative", false),
        ("h3", "http://connect.example", false),
        ("h3", "https://connect.example:0", false),
        ("h3", "https://connect.example:bad", false),
        ("h3", "https://user@connect.example", false),
        ("h3", "https://connect.example/#fragment", false),
        ("h3", "https://connect.example/{var}", false),
    ] {
        let mut custom = client.clone();
        custom["protocol"]["network"] = json!(network);
        custom["protocol"]["uri"] = json!(uri);
        assert_eq!(
            validate(json!([server(json!([custom]))])).is_ok(),
            accepted,
            "{uri}"
        );
    }
    let mut timed = client.clone();
    timed["protocol"]["handshake_timeout_secs"] = json!(30);
    validate(json!([server(json!([timed]))])).unwrap();
    timed["protocol"]["handshake_timeout_secs"] = json!(0);
    assert!(validate(json!([server(json!([timed]))])).is_err());
    assert_eq!(settings.network, crate::config::MasqueNetwork::H3);
    let mut l4 = client.clone();
    l4["protocol"]["network"] = json!("h3-l4proxy");
    assert!(validate(json!([server(json!([l4]))])).is_err());
    l4["protocol"].as_object_mut().unwrap().remove("addresses");
    validate(json!([server(json!([l4]))])).unwrap();
    let chain: crate::config::ResolvedClientChain =
        crate::config::test_support::from_json(json!([l4])).unwrap();
    assert!(!crate::tcp_factory::chain_builder::supports_udp_offline(&chain).unwrap());
    let runtime = crate::tcp_factory::chain_builder::build_client_proxy_chain(
        chain.hops,
        std::sync::Arc::new(crate::resolver::NativeResolver),
    );
    assert!(!runtime.supports_udp());
    for (field, value) in [
        ("mtu", json!(1280)),
        ("dns", json!(["1.1.1.1"])),
        ("addresses", json!([])),
        ("uri", json!("https://example.net")),
    ] {
        let mut bad = l4.clone();
        bad["protocol"][field] = value;
        assert!(validate(json!([server(json!([bad]))])).is_err());
    }
    let mut bad = client.clone();
    bad["protocol"]["peer_client_chain"] = json!([l4]);
    assert!(validate(json!([server(json!([bad]))])).is_err());
    let mut h2 = client.clone();
    h2["protocol"]["network"] = json!("h2");
    let parsed: crate::config::ClientConfig = serde_json::from_value(h2.clone()).unwrap();
    assert_eq!(parsed.transport, crate::config::Transport::Tcp);
    validate(json!([server(json!([h2]))])).unwrap();
    for mut bound in [client.clone(), h2.clone()] {
        bound["bind_interface"] = json!("eth0");
        assert_eq!(
            validate(json!([server(json!([bound]))])).is_ok(),
            cfg!(any(
                target_os = "linux",
                target_os = "android",
                target_os = "fuchsia",
                target_os = "macos"
            ))
        );
        for invalid in ["", "eth\0other"] {
            bound["bind_interface"] = json!(invalid);
            assert!(validate(json!([server(json!([bound]))])).is_err());
        }
    }
    h2["transport"] = json!("udp");
    assert!(validate(json!([server(json!([h2]))])).is_err());
    h2["protocol"]["network"] = json!("http2");
    assert!(serde_json::from_value::<crate::config::ClientConfig>(h2).is_err());
    validate(json!([server(json!([client]))])).unwrap();
    validate(json!([server(json!([client, proxy("next")]))])).unwrap();
    assert!(validate(json!([server(json!([proxy("first"), client]))])).is_err());
    let mut named = client.clone();
    named["address"] = json!("example.net:443");
    named["protocol"]["addresses"] = json!(["10.0.0.1"]);
    named["protocol"]["dns"] = json!(["1.1.1.1", "2606:4700:4700::1111"]);
    validate(json!([server(json!([named]))])).unwrap();
    named["protocol"]["dns"] = json!(["bad"]);
    assert!(serde_json::from_value::<crate::config::ClientConfig>(named.clone()).is_err());
    for dns in [json!([]), json!(["0.0.0.0"]), json!(["::1"])] {
        named["protocol"]["dns"] = dns;
        assert!(validate(json!([server(json!([named]))])).is_err());
    }
    for (field, value) in [
        ("/address", json!("bad..name:443")),
        ("/address", json!("192.0.2.1:0")),
        ("/protocol/addresses", json!([])),
        ("/protocol/addresses", json!(["10.0.0.1", "10.0.0.2"])),
        ("/protocol/private_key", json!("invalid")),
        ("/protocol/peer_public_key", json!("invalid")),
    ] {
        let mut bad = client.clone();
        *bad.pointer_mut(field).unwrap() = value;
        assert!(
            validate(json!([server(json!([bad]))])).is_err(),
            "accepted {field}"
        );
    }
    for (field, value) in [
        ("congestion_controller", json!("cubic")),
        ("congestion_controller", json!("new_reno")),
        ("congestion_controller", json!("bbr")),
        ("cwnd", json!(32)),
    ] {
        let mut custom = client.clone();
        custom["protocol"][field] = value;
        validate(json!([server(json!([custom]))])).unwrap();
        custom["protocol"]["network"] = json!("h2");
        assert!(validate(json!([server(json!([custom]))])).is_err());
    }
    for (field, value) in [
        ("congestion_controller", json!("bbr_meta_v2")),
        ("bbr_profile", json!("foo")),
    ] {
        let mut custom = client.clone();
        custom["protocol"][field] = value;
        assert!(serde_json::from_value::<crate::config::ClientConfig>(custom).is_err());
    }
    for cwnd in [0, 1, 1025] {
        let mut custom = client.clone();
        custom["protocol"]["cwnd"] = json!(cwnd);
        assert!(validate(json!([server(json!([custom]))])).is_err());
    }
    for (network, max) in [("h3", 1400), ("h2", 1500)] {
        for mtu in [1279, 1280, 1350, max, max + 1, 65536] {
            let mut custom = client.clone();
            custom["protocol"]["network"] = json!(network);
            custom["protocol"]["mtu"] = json!(mtu);
            assert_eq!(
                validate(json!([server(json!([custom]))])).is_ok(),
                (1280..=max).contains(&mtu)
            );
        }
    }
    let mut chained = client.clone();
    chained["protocol"]["peer_client_chain"] = json!("carrier");
    let group = |member: Value| json!({"client_group":"carrier", "client_chains":[member]});
    let via = json!({"address":"127.0.0.1:1234", "protocol":{"type":"vless", "user_id":"b85798ef-e9dc-46a4-9a87-8da4499d36d0"}});
    validate(json!([group(via.clone()), server(json!([chained]))])).unwrap();
    assert!(validate(json!([group(chained.clone()), server(json!([chained]))])).is_err());
    let mut bound = chained.clone();
    bound["bind_interface"] = json!("lo");
    assert!(validate(json!([group(via), server(json!([bound]))])).is_err());
    let tcp = group(proxy("tcp-only"));
    let error = validate(json!([tcp, server(json!([chained]))]))
        .err()
        .unwrap();
    assert!(
        error.to_string().contains("does not support UDP"),
        "{error}"
    );
    chained["protocol"]["network"] = json!("h2");
    validate(json!([tcp, server(json!([chained]))])).unwrap();

    let mut bad = client;
    bad["transport"] = json!("tcp");
    assert!(validate(json!([server(json!([bad]))])).is_err());
}
