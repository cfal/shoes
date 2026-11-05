use super::*;
use crate::config::{Config, ResolvedClientProxyConfig, ServerProxyConfig};
use serde_json::{Value, json};

fn key(byte: u8) -> String {
    use base64::Engine;
    base64::engine::general_purpose::STANDARD.encode([byte; 32])
}

fn client() -> Value {
    use base64::Engine;
    let public = PublicKey::from(&StaticSecret::from([41; 32]));
    json!({
        "address": "vpn.example:51820",
        "protocol": {
            "type": "wireguard", "private_key": key(42),
            "public_key": base64::engine::general_purpose::STANDARD.encode(public.as_bytes()),
            "addresses": ["10.77.0.2/32", "fd77::2/128"],
        },
    })
}

fn server() -> Value {
    use base64::Engine;
    let public = PublicKey::from(&StaticSecret::from([42; 32]));
    json!({
        "address": "[::]:51820",
        "protocol": {
            "type": "wireguard", "private_key": key(41), "addresses": ["10.77.0.1/32"],
            "peers": [{"public_key": base64::engine::general_purpose::STANDARD.encode(public.as_bytes()),
                       "allowed_ips": ["10.77.0.2/32"]}],
        },
        "rules": "block-all",
    })
}

#[test]
fn servers_inherit_global_default_dns_before_device_extraction() {
    let validated = validate(json!([
        {"global_settings": {"default_dns": {"servers": "selected"}}},
        {"dns_group": "selected", "dns_servers": "tcp://192.0.2.53"},
        server()
    ]))
    .unwrap();
    assert_eq!(
        validated.wireguard_endpoints[0]
            .inbound
            .as_ref()
            .unwrap()
            .dns
            .as_ref()
            .unwrap()
            .resolved_group(),
        Some("selected")
    );
}

#[test]
fn servers_keep_inbound_sniff_setting() {
    for sniff in [false, true] {
        let mut config = server();
        config["sniff"] = json!(sniff);
        let validated = validate(json!([config])).unwrap();
        let inbound = validated.wireguard_endpoints[0].inbound.as_ref().unwrap();
        assert_eq!(inbound.sniff, sniff);
    }
}

#[test]
fn server_names_and_public_keys_have_separate_stable_identities() {
    let original = validate(json!([server()]))
        .unwrap()
        .wireguard_endpoints
        .remove(0)
        .id;
    assert!(original.starts_with("server:key:"));
    let mut unnamed = server();
    unnamed["protocol"]["wireguard_name"] = json!("");
    let mut equivalent_key = [41; 32];
    equivalent_key[0] ^= 7;
    equivalent_key[31] ^= 128;
    use base64::Engine;
    unnamed["protocol"]["private_key"] =
        json!(base64::engine::general_purpose::STANDARD.encode(equivalent_key));
    assert_eq!(
        validate(json!([unnamed])).unwrap().wireguard_endpoints[0].id,
        original
    );
    let mut blank = server();
    blank["protocol"]["wireguard_name"] = Value::Null;
    assert_eq!(
        validate(json!([blank])).unwrap().wireguard_endpoints[0].id,
        original
    );

    let mut named = server();
    named["address"] = json!("[::]:51821");
    named["protocol"]["wireguard_name"] = json!(original.strip_prefix("server:key:").unwrap());
    let validated = validate(json!([server(), named.clone()])).unwrap();
    assert_ne!(
        validated.wireguard_endpoints[0].id,
        validated.wireguard_endpoints[1].id
    );
    let expected = validated.wireguard_endpoints[1].id.clone();
    named["protocol"]["private_key"] = json!(key(44));
    let protocol: ServerProxyConfig = serde_yaml::from_str(&named["protocol"].to_string()).unwrap();
    let roundtrip = serde_yaml::to_string(&protocol).unwrap();
    let ServerProxyConfig::Wireguard(protocol) = serde_yaml::from_str(&roundtrip).unwrap() else {
        panic!("expected WireGuard protocol");
    };
    assert_eq!(protocol.server_id(), expected);
    let validated = validate(json!([named])).unwrap();
    assert_eq!(validated.wireguard_endpoints[0].id, expected);
}

#[test]
fn server_identities_cannot_turn_private_dns_references_into_urls() {
    let mut identities = HashSet::new();
    for name in [
        "region://gateway",
        "//edge",
        "/",
        "%2F",
        "gateway",
        "Gateway",
    ] {
        for fake_ip in [false, true] {
            let mut config = server();
            config["protocol"]["wireguard_name"] = json!(name);
            config["dns"] = json!({"fake_ip": fake_ip});
            let validated = validate(json!([config])).unwrap();
            let device = &validated.wireguard_endpoints[0];
            assert!(!device.id.contains('/'));
            if fake_ip {
                assert!(identities.insert(device.id.clone()));
            }
            assert_eq!(
                device
                    .inbound
                    .as_ref()
                    .unwrap()
                    .dns
                    .as_ref()
                    .unwrap()
                    .resolved_group(),
                Some(format!("__inline_fake_dns:wireguard:{}", device.id).as_str())
            );
        }
    }
    for fake_ip in [false, true] {
        let mut config = server();
        config["protocol"]["private_key"] = json!("CCUAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=");
        config["dns"] = json!({"fake_ip": fake_ip});
        let validated = validate(json!([config])).unwrap();
        let device = &validated.wireguard_endpoints[0];
        assert_eq!(
            device.id,
            "server:key:__326N9SoT-V7q8es5GvY-Pop9oC_6MG7LMYJCNWgTs"
        );
        assert_eq!(
            device
                .inbound
                .as_ref()
                .unwrap()
                .dns
                .as_ref()
                .unwrap()
                .resolved_group(),
            Some(format!("__inline_fake_dns:wireguard:{}", device.id).as_str())
        );
    }
}

#[test]
fn duplicate_server_identities_reject_with_or_without_fake_dns() {
    for name in [None, Some(""), Some("gateway")] {
        for fake_ip in [None, Some(false), Some(true)] {
            let mut first = server();
            if let Some(name) = name {
                first["protocol"]["wireguard_name"] = json!(name);
            }
            if let Some(fake_ip) = fake_ip {
                first["dns"] = json!({"fake_ip":fake_ip});
            }
            let mut second = first.clone();
            second["address"] = json!("[::]:51821");
            if name == Some("gateway") {
                second["protocol"]["private_key"] = json!(key(44));
            }
            let error = validate(json!([first, second])).err().unwrap();
            assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
            assert!(
                error
                    .to_string()
                    .contains("duplicate WireGuard server identity"),
                "{error}"
            );
            assert!(!error.to_string().contains(&key(41)));
        }
    }
    let mut second = server();
    second["protocol"]["wireguard_name"] = json!("other");
    let error = validate(json!([server(), second])).err().unwrap();
    assert!(
        error
            .to_string()
            .contains("duplicate WireGuard server listen address"),
        "{error}"
    );
}

#[tokio::test]
async fn server_private_dns_ownership_survives_reordering_clients_and_key_rotation() {
    use crate::dns::{build_dns_registry, build_dns_registry_reusing};

    let mut first = server();
    first["protocol"]["wireguard_name"] = json!("first");
    first["dns"] = json!({"fake_ip":true});
    let mut second = first.clone();
    second["address"] = json!("[::]:51821");
    second["protocol"]["wireguard_name"] = json!("second");
    let initial = validate(json!([first.clone(), second.clone()])).unwrap();
    let group_names: Vec<_> = initial
        .wireguard_endpoints
        .iter()
        .map(|device| {
            let group = device
                .inbound
                .as_ref()
                .unwrap()
                .dns
                .as_ref()
                .unwrap()
                .resolved_group()
                .unwrap();
            assert_eq!(group, format!("__inline_fake_dns:wireguard:{}", device.id));
            group.to_owned()
        })
        .collect();
    let mut registry = build_dns_registry(initial.dns_groups).await.unwrap();
    let mut mappings = Vec::new();
    for (group, hostname) in group_names.iter().zip(["first.example", "second.example"]) {
        let context = registry
            .get_by_name(group)
            .unwrap()
            .fake_dns_context()
            .unwrap();
        mappings.push((
            group.clone(),
            hostname,
            context.allocate(hostname, false).unwrap(),
        ));
    }
    first["protocol"]["private_key"] = json!(key(44));
    for enabled in [true, false, true] {
        first["dns"]["fake_ip"] = json!(enabled);
        second["dns"]["fake_ip"] = json!(enabled);
        let mut configs = copies(client());
        configs
            .as_array_mut()
            .unwrap()
            .extend([second.clone(), first.clone()]);
        let validated = validate(configs).unwrap();
        assert!(
            validated
                .wireguard_endpoints
                .iter()
                .any(|device| device.inbound.is_none())
        );
        for device in validated
            .wireguard_endpoints
            .iter()
            .filter(|device| device.inbound.is_some())
        {
            let group = device
                .inbound
                .as_ref()
                .unwrap()
                .dns
                .as_ref()
                .unwrap()
                .resolved_group()
                .unwrap();
            let index = match device.listen.unwrap().port() {
                51820 => 0,
                51821 => 1,
                port => panic!("unexpected server port {port}"),
            };
            assert_eq!(group, group_names[index]);
            assert_eq!(group, format!("__inline_fake_dns:wireguard:{}", device.id));
        }
        let next = build_dns_registry_reusing(
            validated.dns_groups,
            crate::resources::limits(),
            Some(&registry),
        )
        .await
        .unwrap();
        for (group, hostname, ip) in &mappings {
            let context = next.get_by_name(group).unwrap().fake_dns_context();
            if enabled {
                assert_eq!(
                    context.unwrap().restore(*ip).unwrap().as_deref(),
                    Some(*hostname)
                );
            } else {
                assert!(context.is_none());
            }
        }
        registry = next;
    }
}

#[test]
fn proxied_servers_with_shared_keys_require_distinct_names() {
    let mut first = server();
    first.as_object_mut().unwrap().remove("address");
    first["protocol"]["peer_client_chain"] = json!("direct");
    first["protocol"]["peers"][0]["endpoint"] = json!("peer.example:51820");
    first["protocol"]["peers"][0]["persistent_keepalive"] = json!(25);
    let mut second = first.clone();
    assert!(
        validate(json!([first, second]))
            .err()
            .unwrap()
            .to_string()
            .contains("duplicate WireGuard server identity")
    );
    first["protocol"]["wireguard_name"] = json!("first");
    second["protocol"]["wireguard_name"] = json!("second");
    let validated = validate(json!([first, second])).unwrap();
    assert_eq!(validated.wireguard_endpoints[0].id, "server:name:Zmlyc3Q");
    assert_eq!(validated.wireguard_endpoints[1].id, "server:name:c2Vjb25k");
}

#[test]
fn servers_parse_literal_binds_and_reject_duplicates_and_implicit_policy() {
    for address in ["0.0.0.0:51820", "[::]:51820", "[fe80::1%3]:51820"] {
        let mut config = server();
        config["address"] = json!(address);
        let validated = validate(json!([config])).unwrap();
        assert!(validated.configs.is_empty());
        assert_eq!(
            validated.wireguard_endpoints[0].listen,
            Some(address.parse().unwrap())
        );
    }
    assert!(
        validate(json!([server(), server()]))
            .err()
            .unwrap()
            .to_string()
            .contains("duplicate")
    );
    for address in [
        json!("0.0.0.0:0"),
        json!("[::]:0"),
        json!("[fe80::1%3]:0"),
        json!("localhost:51820"),
        json!("127.0.0.1:51820-51821"),
        json!(["127.0.0.1:51820", "127.0.0.1:51821"]),
    ] {
        let mut config = server();
        config["address"] = address;
        assert!(validate(json!([config])).is_err());
    }
    for rules in [Value::Null, json!([])] {
        let mut config = server();
        config["rules"] = rules;
        assert!(
            validate(json!([config]))
                .err()
                .unwrap()
                .to_string()
                .contains("WireGuard server requires nonempty explicit rules")
        );
    }
    let mut config = server();
    config.as_object_mut().unwrap().remove("rules");
    assert!(validate(json!([config])).is_err());
}

#[test]
fn empty_rule_groups_are_rejected_during_deserialization() {
    let error = serde_yaml::from_str::<super::super::groups::RuleConfigGroup>(
        "rule_group: empty\nrules: []\n",
    )
    .unwrap_err();
    assert!(
        error.to_string().contains("rule group cannot be empty"),
        "{error}"
    );
}

#[test]
fn servers_reject_conflicting_bind_fields() {
    for fields in [
        json!({"address": "127.0.0.1:51820", "addresses": ["[::]:51820", "127.0.0.1:51821"]}),
        json!({"address": "127.0.0.1:51820", "path": "/unused.sock"}),
        json!({"addresses": ["[::]:51820"], "path": "/unused.sock"}),
    ] {
        let mut config = server();
        let object = config.as_object_mut().unwrap();
        object.remove("address");
        object.extend(fields.as_object().unwrap().clone());
        assert!(validate(json!([config])).is_err(), "accepted {fields}");
    }
}

#[test]
fn servers_reject_port_range_syntax_for_a_single_distinct_port() {
    for address in [
        "127.0.0.1:51820-51820",
        "127.0.0.1:51820,51820",
        "[::]:51820-51820",
        "[fe80::1%3]:51820,51820",
    ] {
        let mut config = server();
        config["address"] = json!(address);
        assert!(validate(json!([config])).is_err(), "accepted {address}");
    }
}

#[test]
fn proxied_servers_roundtrip_without_a_listener_and_require_return_mappings() {
    let mut config = server();
    config.as_object_mut().unwrap().remove("address");
    config["protocol"]["peer_client_chain"] = json!("direct");
    config["protocol"]["peers"][0]["endpoint"] = json!("peer.example:51820");
    config["protocol"]["peers"][0]["persistent_keepalive"] = json!(25);
    let raw: Vec<Config> =
        serde_yaml::from_str(&serde_yaml::to_string(&json!([config])).unwrap()).unwrap();
    let serialized = serde_yaml::to_value(raw).unwrap();
    assert!(serialized[0].as_mapping().unwrap().get("address").is_none());
    let validated =
        super::super::create_server_configs(serde_yaml::from_value(serialized).unwrap()).unwrap();
    assert!(validated.wireguard_endpoints[0].listen.is_none());
    for (pointer, value) in [
        ("/protocol/peers/0/endpoint", Value::Null),
        ("/protocol/peers/0/persistent_keepalive", json!(0)),
        ("/protocol/peer_client_chain", Value::Null),
    ] {
        let mut invalid = config.clone();
        *invalid.pointer_mut(pointer).unwrap() = value;
        assert!(validate(json!([invalid])).is_err(), "accepted {pointer}");
    }
    config["address"] = json!("0.0.0.0:51820");
    assert!(validate(json!([config])).is_err());
}

#[test]
fn wireguard_implies_udp_and_rejects_stream_transport_settings() {
    for transport in ["tcp", "quic"] {
        let mut client = client();
        client["transport"] = json!(transport);
        assert!(validate(copies(client)).is_err());
        let mut server = server();
        server["transport"] = json!(transport);
        assert!(validate(json!([server])).is_err());
    }
    let mut explicit = client();
    explicit["transport"] = json!("udp");
    assert_eq!(
        validate(copies(explicit))
            .unwrap()
            .wireguard_endpoints
            .len(),
        1
    );
    let mut explicit = server();
    explicit["transport"] = json!("udp");
    validate(json!([explicit])).unwrap();
    let mut client = client();
    client["tcp_settings"] = json!({});
    assert!(validate(copies(client)).is_err());
    let mut server = server();
    server["tcp_settings"] = json!({});
    assert!(validate(json!([server])).is_err());
}

#[test]
fn client_and_server_never_share_a_device() {
    let client = client();
    let mut server = server();
    server["protocol"]["private_key"] = client["protocol"]["private_key"].clone();
    server["protocol"]["peers"][0]["public_key"] = client["protocol"]["public_key"].clone();
    let mut configs = copies(client);
    configs.as_array_mut().unwrap().push(server);
    assert_eq!(validate(configs).unwrap().wireguard_endpoints.len(), 2);
}

#[test]
fn server_overrides_reject_other_active_and_retained_fake_ranges() {
    let mut inbound = server();
    inbound["rules"] = json!([{
        "masks":"0.0.0.0/0", "action":"allow", "override_address":"198.18.0.5:443"
    }]);
    let mut config = json!([
        {"dns_group":"fake", "dns_servers":"system", "fake_ip":true},
        inbound,
    ]);
    let error = validate(config.clone()).err().unwrap();
    assert!(error.to_string().contains("rule override"), "{error}");
    config[0]["fake_ip"] = false.into();
    let mut validated = validate(config).unwrap();
    let error = validated
        .validate_network_endpoints(&["198.18.0.0/15".parse().unwrap()])
        .unwrap_err();
    assert!(error.to_string().contains("rule override"), "{error}");
}

fn validate(values: Value) -> io::Result<ValidatedConfigs> {
    super::super::create_server_configs(
        serde_yaml::from_str(&serde_yaml::to_string(&values).unwrap()).map_err(io::Error::other)?,
    )
}

fn copies(second: Value) -> Value {
    json!([
        {"client_group": "one", "client_chains": [client()]},
        {"client_group": "two", "client_chains": [second]},
        {"address": "0.0.0.0:1080", "protocol": {"type": "socks"},
         "rules": [{"masks": "0.0.0.0/0", "action": "allow",
                    "client_chain": [{"pool": ["one", "two", client()]}]}]},
    ])
}

#[test]
fn copied_clients_share_after_defaults_and_normalization() {
    let mut second = client();
    second["address"] = json!("VPN.EXAMPLE:51820");
    second["bind_interface"] = Value::Null;
    let config = &mut second["protocol"];
    config["mtu"] = json!(1408);
    config["persistent_keepalive"] = json!(0);
    config["allowed_ips"] = json!(["::/0", "0.0.0.0/0", "::/0"]);
    config["addresses"] = json!(["fd77:0::2/128", "10.77.0.2/32"]);
    config["pre_shared_key"] = json!(key(0));
    #[cfg(target_os = "ios")]
    let expected_tcp_memory_bytes = 33_554_432;
    #[cfg(not(target_os = "ios"))]
    let expected_tcp_memory_bytes = 134_217_728;
    config["resource_limits"] = json!({
        "max_tcp_connections": 256,
        "tcp_memory_bytes": expected_tcp_memory_bytes,
    });
    use base64::Engine;
    let mut equivalent_key = [42; 32];
    equivalent_key[0] ^= 7;
    equivalent_key[31] ^= 128;
    config["private_key"] = json!(base64::engine::general_purpose::STANDARD.encode(equivalent_key));
    let mut validated = validate(copies(second)).unwrap();
    assert_eq!(validated.wireguard_endpoints.len(), 1);
    assert_eq!(validated.wireguard_endpoints[0].peers.len(), 1);
    let mut ids = Vec::new();
    validated
        .visit_clients(&mut |client| {
            if let ResolvedClientProxyConfig::Wireguard(config) = &client.protocol {
                ids.push(config.endpoint_id.clone());
            }
            Ok(())
        })
        .unwrap();
    assert_eq!(ids.len(), 3);
    assert!(ids.iter().all(|id| id == &ids[0]));
}

#[test]
fn conflicting_copies_reject_every_device_setting_without_disclosing_keys() {
    for (field, value) in [
        ("mtu", json!(1280)),
        ("addresses", json!(["10.77.0.3/32"])),
        ("allowed_ips", json!(["192.0.2.0/24"])),
        ("persistent_keepalive", json!(25)),
        ("pre_shared_key", json!(key(99))),
        ("resource_limits", json!({"max_udp_sessions": 2})),
        (
            "peer_client_chain",
            json!([{"protocol": {"type": "direct"}}]),
        ),
    ] {
        let mut second = client();
        second["protocol"][field] = value;
        let error = validate(copies(second)).err().unwrap().to_string();
        assert!(
            error.contains("conflicting WireGuard client settings"),
            "{field}: {error}"
        );
        assert!(!error.contains(&key(42)) && !error.contains(&key(99)));
    }
    #[cfg(any(target_os = "linux", target_os = "android", target_os = "fuchsia"))]
    {
        let mut second = client();
        second["bind_interface"] = json!("lo");
        assert!(
            validate(copies(second))
                .err()
                .unwrap()
                .to_string()
                .contains("conflicting")
        );
    }
}

#[test]
fn copied_clients_share_with_equivalent_carrier_socket_defaults() {
    let mut first = client();
    first["protocol"]["peer_client_chain"] = json!("direct");
    for chain in [
        json!("direct"),
        json!("relay"),
        json!([{"protocol": {"type": "direct"}}]),
        json!([{"protocol": {"type": "direct"}, "bind_interface": null}]),
        json!([{"protocol": {"type": "direct"}, "tcp_settings": {}}]),
        json!([{"protocol": {"type": "direct"}, "tcp_settings": {"no_delay": true}}]),
        json!([{"pool": [{"protocol": {"type": "direct"}, "tcp_settings": {}}]}]),
    ] {
        let mut second = client();
        second["protocol"]["peer_client_chain"] = chain.clone();
        let configs = json!([
            {"client_group": "one", "client_chains": [first]},
            {"client_group": "relay", "client_chains": [{"protocol": {"type": "direct"}}]},
            {"address": "0.0.0.0:1080", "protocol": {"type": "socks"},
             "rules": [{"masks": "0.0.0.0/0", "action": "allow",
                        "client_chain": [{"pool": ["one", second]}]}]},
        ]);
        let validated =
            validate(configs.clone()).unwrap_or_else(|error| panic!("{chain}: {error}"));
        assert_eq!(validated.wireguard_endpoints.len(), 1);

        let mut conflict = configs;
        conflict[2]["rules"][0]["client_chain"][0]["pool"][1]["protocol"]["peer_client_chain"] =
            json!([{"protocol": {"type": "direct"}, "tcp_settings": {"no_delay": false}}]);
        assert!(
            validate(conflict)
                .err()
                .unwrap()
                .to_string()
                .contains("conflicting")
        );
    }
}

#[test]
fn simplification_round_robin_carrier_names_do_not_affect_device_identity() {
    let mut first = client();
    first["protocol"]["peer_client_chain"] = json!("relay");
    let mut second = client();
    second["protocol"]["peer_client_chain"] = json!([{"pool":["direct", "direct"]}]);
    let configs = json!([
        {"client_group":"relay", "client_chains":[{"chain": ["direct"]}, {"chain": ["direct"]}]},
        {"address":"0.0.0.0:1080", "protocol":{"type":"socks"},
            "rules":[{"masks":"0.0.0.0/0", "action":"allow",
                "client_chain":[{"pool":[first, second]}]}]}
    ]);
    let validated = validate(configs.clone()).unwrap();
    assert_eq!(validated.wireguard_endpoints.len(), 1);
    let mut different_weight = configs;
    different_weight[0]["client_chains"] =
        json!([{"chain":["direct"]}, {"chain":["direct"]}, {"chain":["direct"]}]);
    assert!(
        validate(different_weight)
            .err()
            .unwrap()
            .to_string()
            .contains("conflicting")
    );
}

#[test]
fn carrier_mtu_checks_single_hop_choice_members() {
    use crate::config::ResolvedClientChain as ClientChain;
    use crate::option_util::OneOrSome;

    for mtu in [1359, 1360] {
        let mut carrier = client();
        carrier["protocol"]["mtu"] = json!(mtu);
        let single: ClientChain = crate::config::test_support::from_json(json!([carrier])).unwrap();
        let multiple: ClientChain = crate::config::test_support::from_json(json!([
            carrier,
            {"address":"192.0.2.1:1080", "protocol":{"type":"socks"}}
        ]))
        .unwrap();
        let choice = ClientChain {
            hops: OneOrSome::One(super::super::composition::pool_choice(vec![
                multiple.clone(),
                single,
            ])),
        };
        let result = validate_carrier_chain_mtu(&choice, 1280, 0);
        if mtu < 1360 {
            let error = result.unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
            assert_eq!(
                error.to_string(),
                "WireGuard peer_client_chain requires carrier MTU >= 1360"
            );
        } else {
            result.unwrap();
        }
        let choice = ClientChain {
            hops: OneOrSome::One(super::super::composition::pool_choice(vec![multiple])),
        };
        validate_carrier_chain_mtu(&choice, 1280, 0).unwrap();
    }
}

#[test]
fn copied_clients_share_local_addresses_with_different_prefix_lengths() {
    let mut second = client();
    second["protocol"]["addresses"] = json!(["10.77.0.2/24", "fd77::2/64"]);
    let validated = validate(copies(second)).unwrap();
    assert_eq!(validated.wireguard_endpoints.len(), 1);
    assert_eq!(
        validated.wireguard_endpoints[0].addresses,
        ["10.77.0.2/32", "fd77::2/128"]
    );
}

#[test]
fn different_client_identities_do_not_share() {
    for (pointer, value) in [
        ("/address", json!("other.example:51820")),
        ("/protocol/private_key", json!(key(44))),
        ("/protocol/public_key", json!(key(45))),
    ] {
        let mut second = client();
        *second.pointer_mut(pointer).unwrap() = value;
        assert_eq!(
            validate(copies(second)).unwrap().wireguard_endpoints.len(),
            2
        );
    }
}

#[test]
fn scoped_endpoints_share_by_address_and_numeric_scope() {
    let mut first = client();
    first["address"] = json!("[FE80:0:0::1%03]:51820");
    let mut second = first.clone();
    second["address"] = json!("[fe80::1%3]:51820");
    let configs = json!([
        {"address": "0.0.0.0:1080", "protocol": {"type": "socks"},
         "rules": [{"masks": "0.0.0.0/0", "action": "allow",
                    "client_chain": [{"pool": [first, second]}]}]},
    ]);
    let validated = validate(configs.clone()).unwrap();
    assert_eq!(validated.wireguard_endpoints.len(), 1);
    assert_eq!(
        validated.wireguard_endpoints[0].peers[0]
            .endpoint
            .as_deref(),
        Some("[fe80::1%3]:51820")
    );
    let mut different_scope = configs;
    different_scope[0]["rules"][0]["client_chain"][0]["pool"][1]["address"] =
        json!("[fe80::1%4]:51820");
    assert_eq!(
        validate(different_scope).unwrap().wireguard_endpoints.len(),
        2
    );
}

#[test]
fn unused_groups_validate_without_starting_devices() {
    let configs = json!([{"client_group": "unused", "client_chains": [client()]}]);
    assert!(
        validate(configs.clone())
            .unwrap()
            .wireguard_endpoints
            .is_empty()
    );
    let mut invalid = configs;
    invalid[0]["client_chains"][0]["protocol"]["mtu"] = json!(9000);
    assert!(validate(invalid).is_err());
}

#[test]
fn selectors_share_wireguard_devices_without_activating_unused_nodes() {
    let mut configs = json!([
        {"clash_api_address":"127.0.0.1:9090","secret":"test"},
        {"client_group":"vpn","client_chains":[client()]},
        {"client_group":"outbound","type":"selector","client_chains":[{"chain": ["vpn"]},{"chain": ["direct"]}]},
        {"client_group":"another","type":"selector","client_chains":[{"chain": ["outbound"]},{"chain": ["vpn"]}]}
    ]);
    assert!(
        validate(configs.clone())
            .unwrap()
            .wireguard_endpoints
            .is_empty()
    );
    configs.as_array_mut().unwrap().push(json!({
        "address":"127.0.0.1:1080","protocol":{"type":"socks"},
        "rules":[{"mask":"0.0.0.0/0","action":"allow","client_chain":"another"}]
    }));
    assert_eq!(validate(configs).unwrap().wireguard_endpoints.len(), 1);
}

#[test]
fn unused_wireguard_dns_groups_validate_without_starting_devices() {
    let configs = json!([
        {"dns_group": "unused", "dns_servers": [{"url": "tcp://192.0.2.53", "client_chain": [client()]}]},
        {"dns_group": "direct", "dns_servers": ["system"]},
        {"address": "0.0.0.0:1080", "protocol": {"type": "socks"}},
    ]);
    let validated = validate(configs.clone()).unwrap();
    assert!(validated.wireguard_endpoints.is_empty());
    assert_eq!(validated.dns_groups.len(), 1);
    assert_eq!(validated.dns_groups[0].name, "direct");

    let mut invalid = configs.clone();
    invalid[0]["dns_servers"][0]["client_chain"][0]["protocol"]["mtu"] = json!(9000);
    assert!(validate(invalid).is_err());

    let mut conflict = configs.clone();
    let mut second = client();
    second["protocol"]["pre_shared_key"] = json!(key(99));
    conflict[0]["dns_servers"][0]["client_chain"] =
        json!({"chain": [{"pool": [client(), second]}]});
    let error = validate(conflict).err().unwrap();
    assert!(error.to_string().contains("conflicting"), "{error}");

    for root in [
        json!({"address": "0.0.0.0:1080", "protocol": {"type": "socks"}}),
        json!({"device_fd": 7, "rules": "block-all"}),
        server(),
    ] {
        let mut referenced = configs.clone();
        referenced[2] = root;
        referenced[2]["dns"] = json!({"servers": "unused"});
        let validated = validate(referenced).unwrap();
        assert!(
            validated
                .dns_groups
                .iter()
                .any(|group| group.name == "unused")
        );
        assert!(
            validated
                .wireguard_endpoints
                .iter()
                .any(|device| device.inbound.is_none())
        );
    }

    let mut composed = configs;
    composed[2]["dns"] = json!({"servers": ["unused", "direct"]});
    let validated = validate(composed).unwrap();
    assert_eq!(validated.wireguard_endpoints.len(), 1);
    assert_eq!(validated.dns_groups.len(), 2);
    assert!(
        validated
            .dns_groups
            .iter()
            .all(|group| group.name != "unused")
    );
}

#[test]
fn discarded_dns_groups_keep_normalized_catalog_leaves() {
    let mut client = client();
    client["name"] = json!("dns-vpn");
    client["protocol"]["peer_client_chain"] = json!("direct");
    let validated = validate(json!([
        {"clash_api_address":"127.0.0.1:0","secret":"test"},
        {"dns_group":"unused","dns_servers":[{"url":"tcp://192.0.2.53","client_chain":client}]}
    ]))
    .unwrap();
    assert!(validated.dns_groups.is_empty());
    assert!(validated.wireguard_endpoints.is_empty());
    let catalog = validated.catalog.unwrap();
    let crate::control::catalog::CatalogNode::Leaf(client) = &catalog.nodes["dns-vpn"] else {
        panic!()
    };
    let ResolvedClientProxyConfig::Wireguard(config) = &client.protocol else {
        panic!()
    };
    assert!(!config.endpoint_id.is_empty());
    assert!(config.peer_client_chain.is_some());
    assert!(config.connector.is_none());
    assert_eq!(config.resource_limits.max_tcp_connections, Some(256));
}

#[test]
fn old_endpoint_forms_and_client_peer_lists_are_rejected() {
    for value in [
        json!([{"wireguard": "old", "private_key": key(42), "addresses": ["10.77.0.2/32"], "peers": []}]),
        json!([{"client_group": "old", "client_chains": [{"protocol": {"type": "wireguard", "endpoint": "old"}}]}]),
    ] {
        assert!(validate(value).is_err());
    }
    for field in [
        "peers",
        "endpoint",
        "wireguard_name",
        "inbound",
        "listen",
        "outer_client_chain",
        "upstream_client_chain",
    ] {
        let mut invalid = client();
        invalid["protocol"][field] = json!([]);
        assert!(validate(copies(invalid)).is_err(), "accepted {field}");
    }
}

fn amnezia(s4: u32) -> Value {
    json!({
        "jc": 3, "jmin": 40, "jmax": 70, "s1": 15, "s2": 18, "s3": 20, "s4": s4,
        "h1": "100000-100100", "h2": "200000-200100",
        "h3": "300000-300100", "h4": "400000-400100",
    })
}

fn phobos(masking: Option<&str>) -> Value {
    let mut phobos = json!({"key": "a-shared-phobos-secret"});
    if let Some(masking) = masking {
        phobos["masking"] = json!(masking);
    }
    phobos
}

fn client_with(field: &str, value: Value) -> Value {
    let mut client = client();
    client["protocol"][field] = value;
    client
}

fn server_with(field: &str, value: Value) -> Value {
    let mut server = server();
    server["protocol"][field] = value;
    server
}

/// One client group holding `client`, used by a socks inbound.
fn single(client: Value) -> Value {
    json!([
        {"client_group": "one", "client_chains": [client]},
        {"address": "0.0.0.0:1080", "protocol": {"type": "socks"},
         "rules": [{"masks": "0.0.0.0/0", "action": "allow", "client_chain": ["one"]}]},
    ])
}

fn client_mtu(configs: Value) -> io::Result<u16> {
    Ok(validate(configs)?.wireguard_endpoints[0].mtu)
}

#[test]
fn plain_wireguard_serialises_without_new_fields() {
    let mut validated = validate(single(client())).unwrap();
    validated
        .visit_clients(&mut |client| {
            if let ResolvedClientProxyConfig::Wireguard(config) = &client.protocol {
                let text = serde_yaml::to_string(&**config).unwrap();
                for key in ["amnezia", "phobos", "mtu"] {
                    assert!(!text.contains(key), "{key} in {text}");
                }
            }
            Ok(())
        })
        .unwrap();
    assert_eq!(validated.wireguard_endpoints[0].mtu, 1408);
    let server_device = &validate(json!([server()])).unwrap().wireguard_endpoints[0];
    assert!(server_device.amnezia.is_none() && server_device.phobos.is_none());
    assert_eq!(server_device.mtu, 1408);
}

#[test]
fn amnezia_default_mtu_subtracts_s4() {
    let amnezia_client = client_with("amnezia", amnezia(23));
    assert_eq!(client_mtu(single(amnezia_client.clone())).unwrap(), 1385);
    let mut explicit = amnezia_client;
    explicit["protocol"]["mtu"] = json!(1400);
    assert_eq!(client_mtu(single(explicit)).unwrap(), 1400);
    let server = server_with("amnezia", amnezia(23));
    assert_eq!(client_mtu(json!([server])).unwrap(), 1385);
}

#[test]
fn phobos_default_mtu_subtracts_masking() {
    for (masking, expected) in [
        (Some("stun"), 1384),
        (Some("media"), 1396),
        (Some("none"), 1408),
        (None, 1408),
    ] {
        let configs = single(client_with("phobos", phobos(masking)));
        assert_eq!(client_mtu(configs).unwrap(), expected, "{masking:?}");
    }
}

#[test]
fn large_s4_clamps_mtu_to_1280() {
    let configs = single(client_with("amnezia", amnezia(200)));
    assert_eq!(client_mtu(configs).unwrap(), 1280);
}

#[test]
fn explicit_mtu_range_unchanged() {
    for mtu in [1279, 1421] {
        let mut client = client_with("amnezia", amnezia(23));
        client["protocol"]["mtu"] = json!(mtu);
        let error = validate(single(client)).err().unwrap().to_string();
        assert!(error.contains("between 1280 and 1420"), "{error}");
    }
}

#[test]
fn amnezia_and_phobos_rejected_together() {
    let mut client = client_with("amnezia", amnezia(23));
    client["protocol"]["phobos"] = phobos(None);
    let error = validate(single(client)).err().unwrap().to_string();
    assert!(error.contains("mutually exclusive"), "{error}");
}

#[test]
fn huge_overhead_with_both_blocks_reports_exclusion_without_overflow() {
    let mut client = client_with("amnezia", amnezia(u32::from(u16::MAX)));
    client["protocol"]["phobos"] = phobos(Some("stun"));
    let error = validate(single(client)).err().unwrap().to_string();
    assert!(error.contains("mutually exclusive"), "{error}");
}

#[test]
fn phobos_on_server_rejected() {
    let error = validate(json!([server_with("phobos", phobos(None))]))
        .err()
        .unwrap()
        .to_string();
    assert!(error.contains("client-only"), "{error}");
    assert!(!error.contains("a-shared-phobos-secret"), "{error}");
    let parsed: Vec<crate::config::Config> = serde_yaml::from_str(
        &serde_yaml::to_string(&json!([server_with("phobos", phobos(None))])).unwrap(),
    )
    .unwrap();
    let debug = format!("{parsed:?}");
    assert!(debug.contains("phobos: Some"), "{debug}");
    assert!(!debug.contains("a-shared-phobos-secret"), "{debug}");
}

#[test]
fn bad_amnezia_values_fail_config_load() {
    let mut overlapping = amnezia(23);
    overlapping["h2"] = overlapping["h1"].clone();
    for configs in [
        json!([server_with("amnezia", overlapping.clone())]),
        single(client_with("amnezia", overlapping)),
    ] {
        assert!(validate(configs).is_err());
    }
    let bad_phobos = client_with(
        "phobos",
        json!({"key": "a-shared-phobos-secret", "masking": "bogus"}),
    );
    assert!(validate(single(bad_phobos)).is_err());
}

#[test]
fn plain_amnezia_blocks_behave_as_no_block() {
    let plain_blocks = [
        json!({}),
        json!({"jc": 0, "s4": 0, "content_padding_addition": 0}),
    ];
    for block in plain_blocks {
        let client = client_with("amnezia", block.clone());
        let validated = validate(single(client.clone())).unwrap();
        let endpoint = &validated.wireguard_endpoints[0];
        assert!(endpoint.amnezia.is_none(), "{block}");
        assert_eq!(endpoint.mtu, 1408, "{block}");
        let server = validate(json!([server_with("amnezia", block.clone())])).unwrap();
        assert!(server.wireguard_endpoints[0].amnezia.is_none(), "{block}");
        // Shares a device with a plain copy instead of reporting differing settings.
        validate(copies(client.clone())).unwrap();
        let mut with_phobos = client;
        with_phobos["protocol"]["phobos"] = phobos(Some("stun"));
        let validated = validate(single(with_phobos)).unwrap();
        assert!(validated.wireguard_endpoints[0].phobos.is_some(), "{block}");
    }
    let real = validate(single(client_with("amnezia", amnezia(23)))).unwrap();
    assert!(real.wireguard_endpoints[0].amnezia.is_some());
}

#[test]
fn device_sharing_rejects_differing_obfuscation() {
    let error = validate(copies(client_with("amnezia", amnezia(23))))
        .err()
        .unwrap()
        .to_string();
    assert!(
        error.contains("conflicting WireGuard client settings"),
        "{error}"
    );
}

/// Two client groups, one client each, both used by a socks inbound.
fn pair(first: Value, second: Value) -> Value {
    json!([
        {"client_group": "one", "client_chains": [first]},
        {"client_group": "two", "client_chains": [second]},
        {"address": "0.0.0.0:1080", "protocol": {"type": "socks"},
         "rules": [{"masks": "0.0.0.0/0", "action": "allow",
                    "client_chain": [{"pool": ["one", "two"]}]}]},
    ])
}

#[test]
fn equivalent_amnezia_spellings_share_a_device() {
    let mut written = amnezia(23);
    written["h1"] = json!("5");
    written["h2"] = json!("200000");
    let mut spelled = written.clone();
    // A number for a one-value range, and defaults written out.
    spelled["h1"] = json!(5);
    spelled["h2"] = json!("200000-200000");
    spelled["content_padding_addition"] = json!(0);
    spelled["random_trailers"] = json!(false);
    let validated = validate(pair(
        client_with("amnezia", written.clone()),
        client_with("amnezia", spelled),
    ))
    .unwrap();
    assert_eq!(validated.wireguard_endpoints.len(), 1);

    let mut different = written.clone();
    different["h1"] = json!(6);
    let error = validate(pair(
        client_with("amnezia", written),
        client_with("amnezia", different),
    ))
    .err()
    .unwrap()
    .to_string();
    assert!(
        error.contains("conflicting WireGuard client settings"),
        "{error}"
    );
}

#[test]
fn invalid_amnezia_next_to_phobos_reports_the_amnezia_error() {
    let mut overlapping = amnezia(23);
    overlapping["h2"] = overlapping["h1"].clone();
    let mut client = client_with("amnezia", overlapping);
    client["protocol"]["phobos"] = phobos(None);
    let error = validate(single(client)).err().unwrap().to_string();
    assert!(error.contains("WireGuard amnezia:"), "{error}");
    assert!(!error.contains("mutually exclusive"), "{error}");
}

#[test]
fn only_a_derived_mtu_counts_as_clamped() {
    let derived = validate(single(client_with("amnezia", amnezia(200)))).unwrap();
    assert_eq!(derived.wireguard_endpoints[0].mtu, 1280);
    assert!(derived.wireguard_endpoints[0].mtu_clamped);

    let mut explicit = client_with("amnezia", amnezia(200));
    explicit["protocol"]["mtu"] = json!(1280);
    let explicit = validate(single(explicit)).unwrap();
    assert_eq!(explicit.wireguard_endpoints[0].mtu, 1280);
    assert!(!explicit.wireguard_endpoints[0].mtu_clamped);

    let roomy = validate(single(client_with("amnezia", amnezia(23)))).unwrap();
    assert!(!roomy.wireguard_endpoints[0].mtu_clamped);
}
