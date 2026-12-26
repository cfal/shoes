//! DNS connection reuse depends on the route, selection policy and effective credentials.
use super::*;
use std::sync::Arc;

#[derive(Clone, PartialEq)]
pub(crate) struct DnsChainKey {
    chains: Arc<[ResolvedClientChain]>,
    selection: Vec<Vec<(String, String)>>,
}

impl DnsChainKey {
    pub(crate) fn new(chains: &[ResolvedClientChain]) -> Self {
        Self {
            chains: chains.into(),
            selection: crate::control::catalog::chain_selection_key(chains),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{Value, json};

    fn source(protocol: Value) -> Value {
        json!({"address":"localhost:443","protocol":protocol})
    }

    fn resolved(value: &Value) -> ResolvedClientConfig {
        crate::config::test_support::from_json(value.clone()).unwrap()
    }

    fn key(client: ResolvedClientConfig) -> DnsChainKey {
        DnsChainKey::new(&[ChainPlan {
            hops: crate::option_util::OneOrSome::One(HopPlan::Single(client)),
        }])
    }

    fn changed(base: &Value, path: &str, value: Value) -> Value {
        let mut changed = base.clone();
        let mut parts = path.split('.').collect::<Vec<_>>();
        let field = parts.pop().unwrap();
        let mut target = &mut changed;
        for part in parts {
            target = target.get_mut(part).unwrap();
        }
        target.as_object_mut().unwrap().insert(field.into(), value);
        changed
    }

    fn assert_field(base: &Value, path: &str, value: Value) {
        assert!(
            key(resolved(base)) != key(resolved(&changed(base, path, value))),
            "{path} must change DNS pool identity"
        );
    }

    fn assert_fields(base: &Value, cases: &[(&str, Value)]) {
        for (path, value) in cases {
            assert_field(base, path, value.clone());
        }
    }

    fn assert_same(left: &Value, right: &Value) {
        assert!(key(resolved(left)) == key(resolved(right)));
    }

    #[test]
    fn dns_key_tracks_nested_credentials_but_ignores_client_display_names() {
        let key = |name: &str, password: &str| {
            let mut client = resolved(&source(json!({
                "type":"tls","protocol":{"type":"socks","username":"alice","password":password}
            })));
            client.name = Some(name.into());
            DnsChainKey::new(&[ChainPlan {
                hops: crate::option_util::OneOrSome::One(HopPlan::Single(client)),
            }])
        };
        assert!(key("a", "secret") == key("b", "secret"));
        assert!(key("a", "secret") != key("a", "other"));
    }

    #[test]
    fn dns_key_compares_decoded_ids_and_ciphers() {
        let vmess =
            |id: &str, cipher: &str| source(json!({"type":"vmess","user_id":id,"cipher":cipher}));
        let id = "550e8400-e29b-41d4-a716-446655440000";
        assert_same(
            &vmess(id, "chacha20-poly1305"),
            &vmess(&id.replace('-', ""), "chacha20-ietf-poly1305"),
        );
        assert!(key(resolved(&vmess(id, "none"))) != key(resolved(&vmess(id, "aes-128-gcm"))));

        let other_id = json!("650e8400-e29b-41d4-a716-446655440000");
        assert_field(&vmess(id, "none"), "protocol.user_id", other_id.clone());
        let vless = |id: &str| source(json!({"type":"vless","user_id":id}));
        assert_same(&vless(id), &vless(&id.replace('-', "")));
        assert_field(&vless(id), "protocol.user_id", other_id.clone());
        let tuic = |id: &str| source(json!({"type":"tuic","uuid":id,"password":"secret"}));
        assert_field(&tuic(id), "protocol.uuid", other_id);
        assert_same(&tuic(id), &tuic(&id.replace('-', "")));

        let shadowsocks = |cipher: &str| {
            source(json!({"type":"shadowsocks","cipher":cipher,"password":"secret"}))
        };
        assert_same(
            &shadowsocks("chacha20-poly1305"),
            &shadowsocks("chacha20-ietf-poly1305"),
        );
        assert_field(
            &shadowsocks("aes-128-gcm"),
            "protocol.cipher",
            json!("aes-256-gcm"),
        );

        use base64::Engine as _;
        let zero = base64::engine::general_purpose::STANDARD.encode([0; 16]);
        let one = base64::engine::general_purpose::STANDARD.encode([1; 16]);
        let aead = source(json!({
            "type":"shadowsocks","cipher":"2022-blake3-aes-128-gcm",
            "password":format!("{zero}:{zero}")
        }));
        assert_field(&aead, "protocol.password", json!(format!("{one}:{zero}")));
        assert_field(&aead, "protocol.password", json!(format!("{zero}:{one}")));
    }

    #[test]
    fn disabled_vless_encryption_shares_a_dns_pool() {
        let vless = |encryption: &str| {
            source(json!({
                "type":"vless", "user_id":"550e8400-e29b-41d4-a716-446655440000",
                "encryption":encryption
            }))
        };
        assert_same(&vless(""), &vless("none"));
        assert!(key(resolved(&vless("none"))) != key(resolved(&vless("enabled"))));
    }

    #[test]
    fn dns_key_ignores_runtime_identity_but_retains_selection_policy() {
        let base = resolved(&source(json!({"type":"direct"})));
        let mut renamed = base.clone();
        renamed.name = Some("display".into());
        renamed.control = Some(crate::control::catalog::MemberOrigin {
            name: "origin".into(),
            path: vec![],
            selection: std::sync::Arc::default(),
        });
        assert!(key(base.clone()) == key(renamed));

        let owner = crate::control::selection::SelectionOwner::new(None).unwrap();
        let selection = owner
            .prepare(std::collections::BTreeMap::from([(
                "group".into(),
                crate::control::selection::SelectorDefinition {
                    members: vec!["first".into(), "second".into()],
                    default: Some("first".into()),
                },
            )]))
            .unwrap();
        let mut selected = base.clone();
        selected.control = Some(crate::control::catalog::MemberOrigin {
            name: "origin".into(),
            path: vec![("group".into(), "first".into())],
            selection,
        });
        assert!(key(base) != key(selected.clone()));
        let first = key(selected.clone());
        selected.control.as_mut().unwrap().path[0].1 = "second".into();
        assert!(first != key(selected));
    }

    #[test]
    fn dns_key_compares_transport_tls_and_websocket_settings() {
        let mut base = source(json!({"type":"socks"}));
        base["quic_settings"] = json!({});
        assert_fields(
            &base,
            &[
                ("address", json!("other.example:80")),
                ("bind_interface", json!("eth0")),
                ("transport", json!("quic")),
                ("tcp_settings", json!({"no_delay":false})),
                ("quic_settings.verify", json!(false)),
            ],
        );

        let tls = source(json!({
            "type":"tls","alpn_protocols":["h2","http/1.1"],"protocol":{"type":"socks"}
        }));
        assert_fields(
            &tls,
            &[
                ("protocol.verify", json!(false)),
                ("protocol.server_fingerprints", json!(["aa"])),
                ("protocol.sni_hostname", json!("tls.example")),
                ("protocol.alpn_protocols", json!(["http/1.1", "h2"])),
                ("protocol.cert", json!("tls-cert")),
                ("protocol.protocol", json!({"type":"http"})),
            ],
        );
        assert_same(
            &changed(&tls, "protocol.server_fingerprints", json!("aa")),
            &changed(&tls, "protocol.server_fingerprints", json!(["aa"])),
        );
        assert_field(&tls, "protocol.server_fingerprints", Value::Null);
        assert_field(&tls, "protocol.sni_hostname", Value::Null);

        let websocket = source(
            json!({"type":"websocket","matching_headers":{"Authorization":"Bearer a"},"protocol":{"type":"socks"}}),
        );
        assert_field(
            &websocket,
            "protocol.matching_headers.Authorization",
            json!("Bearer b"),
        );
        let xhttp = source(
            json!({"type":"xhttp","headers":{"Authorization":"Bearer a"},"protocol":{"type":"socks"}}),
        );
        assert_field(&xhttp, "protocol.headers.Authorization", json!("Bearer b"));
    }

    #[test]
    fn dns_key_compares_wireguard_settings_but_ignores_runtime_devices() {
        let zero = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
        let one = "AQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
        let wireguard = source(json!({
            "type":"wireguard","private_key":zero,"public_key":zero,
            "addresses":["10.0.0.1/32"]
        }));
        assert_field(&wireguard, "protocol.private_key", json!(one));
        assert_field(&wireguard, "protocol.public_key", json!(one));
        assert_field(&wireguard, "protocol.pre_shared_key", json!(one));
        let with_peer = changed(
            &wireguard,
            "protocol.peer_client_chain",
            json!({"address":"first.example:80","protocol":{"type":"socks"}}),
        );
        assert_field(
            &with_peer,
            "protocol.peer_client_chain.address",
            json!("second.example:80"),
        );

        let base = resolved(&wireguard);
        let mut runtime = base.clone();
        let ResolvedClientProxyConfig::Wireguard(settings) = &mut runtime.protocol else {
            unreachable!()
        };
        #[cfg(unix)]
        {
            settings.endpoint_id = "another-generation".into();
        }
        settings.connector = Some(std::sync::Arc::new(
            crate::tcp_factory::socket_connector_impl::SocketConnectorImpl::from_config(
                &ResolvedClientConfig::default(),
                None,
            )
            .unwrap(),
        ));
        assert!(key(base) == key(runtime));
    }

    #[test]
    fn dns_key_compares_decoded_reality_settings() {
        let (_, public_key) = crate::reality::generate_keypair().unwrap();
        let (_, other_public_key) = crate::reality::generate_keypair().unwrap();
        let (_, mldsa65_verify) = crate::reality::generate_mldsa65_keypair().unwrap();
        let reality = source(json!({
            "type":"reality","public_key":public_key,"short_id":"ab",
            "protocol":{"type":"socks"}
        }));
        assert_fields(
            &reality,
            &[
                ("protocol.mldsa65_verify", json!(mldsa65_verify)),
                ("protocol.public_key", json!(other_public_key)),
                ("protocol.short_id", json!("cd")),
                ("protocol.sni_hostname", json!("reality.example")),
                ("protocol.protocol", json!({"type":"http"})),
            ],
        );
        assert_same(
            &reality,
            &changed(&reality, "protocol.short_id", json!("ab00000000000000")),
        );
    }

    #[test]
    fn dns_key_distinguishes_protocols() {
        assert!(
            key(resolved(&source(json!({"type":"direct"}))))
                != key(resolved(&source(json!({"type":"portforward"}))))
        );
        assert!(
            key(resolved(&source(json!({"type":"direct"}))))
                != key(resolved(&source(json!({"type":"socks"}))))
        );
    }

    #[test]
    fn dns_key_compares_choice_structure() {
        let client = resolved(&source(json!({"type":"direct"})));
        let member = ChainPlan {
            hops: crate::option_util::OneOrSome::One(HopPlan::Single(client.clone())),
        };
        let singleton = ChainPlan {
            hops: crate::option_util::OneOrSome::Some(vec![HopPlan::Single(client.clone())]),
        };
        assert!(member == singleton);
        let choice = ChoicePlan {
            name: "group".into(),
            group_type: GroupType::RoundRobin,
            labels: vec![],
            members: vec![member.clone()],
        };
        let chain = ChainPlan {
            hops: crate::option_util::OneOrSome::One(HopPlan::Choice(Box::new(choice.clone()))),
        };
        let base = DnsChainKey::new(std::slice::from_ref(&chain));
        for changed in [
            ChoicePlan {
                name: "other".into(),
                ..choice.clone()
            },
            ChoicePlan {
                group_type: GroupType::Selector,
                ..choice.clone()
            },
            ChoicePlan {
                labels: vec!["label".into()],
                ..choice.clone()
            },
            ChoicePlan {
                members: vec![member.clone(), member.clone()],
                ..choice.clone()
            },
        ] {
            let other = ChainPlan {
                hops: crate::option_util::OneOrSome::One(HopPlan::Choice(Box::new(changed))),
            };
            assert!(base != DnsChainKey::new(&[other]));
        }
        assert!(base != DnsChainKey::new(std::slice::from_ref(&member)));
        assert!(base != DnsChainKey::new(&[chain.clone(), chain]));
        let two_hops = ChainPlan {
            hops: crate::option_util::OneOrSome::Some(vec![
                HopPlan::Single(client.clone()),
                HopPlan::Single(client),
            ]),
        };
        assert!(member != two_hops);
        assert!(DnsChainKey::new(std::slice::from_ref(&member)) != DnsChainKey::new(&[two_hops]));
    }
}
