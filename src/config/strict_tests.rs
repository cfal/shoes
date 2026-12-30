use super::parse_config_yaml;
use serde_yaml::Value;

// Exhaustive matches require a fixture for each newly added protocol.
macro_rules! protocol_coverage {
    ($config:ident, $($variant:ident),+ $(,)?) => {{
        use super::$config;
        let identify = |value: $config| match value {
            $($config::$variant { .. } => stringify!($variant)),+
        };
        (identify, std::collections::BTreeSet::from([$(stringify!($variant)),+]))
    }};
}

fn check_fields(
    entry: &Value,
    path: &mut Vec<Value>,
    failures: &mut Vec<String>,
    visit: &mut impl FnMut(&Value, bool),
) {
    // Predicate maps are expressions with exactly one operator, not config records.
    if matches!(
        path.last().and_then(Value::as_str),
        Some("conditions" | "mask" | "masks")
    ) {
        return;
    }
    let mut changed = entry.clone();
    let mut node = &mut changed;
    for key in path.iter() {
        node = if let Some(index) = key.as_u64() {
            &mut node[index as usize]
        } else {
            &mut node[key.clone()]
        };
    }
    let keys = match node {
        Value::Mapping(map) => {
            let keys = map.keys().cloned().collect::<Vec<_>>();
            let field = path.last().and_then(Value::as_str);
            if field == Some("protocol") {
                let client = path.iter().any(|key| {
                    matches!(
                        key.as_str(),
                        Some(
                            "client_chain"
                                | "client_chains"
                                | "peer_client_chain"
                                | "dest_client_chain"
                        )
                    )
                });
                visit(&Value::Mapping(map.clone()), client);
            }
            if !matches!(
                field,
                Some(
                    "matching_headers"
                        | "headers"
                        | "hosts"
                        | "tls_targets"
                        | "shadowtls_targets"
                        | "reality_targets"
                )
            ) {
                map.insert("misspelled_setting".into(), true.into());
                let yaml = serde_yaml::to_string(&[changed]).unwrap();
                let error = parse_config_yaml(&yaml)
                    .err()
                    .map(|e| e.to_string())
                    .unwrap_or_default();
                // Errors inside tendns name no fields, because a misplaced key could be one.
                let expected = if path.contains(&Value::from("tendns")) {
                    "invalid tendns settings"
                } else {
                    "misspelled_setting"
                };
                if !error.contains(expected) {
                    failures.push(format!("{path:?}: {error}"));
                }
            }
            keys
        }
        Value::Sequence(seq) => (0..seq.len()).map(Value::from).collect(),
        _ => return,
    };
    for key in keys {
        path.push(key);
        check_fields(entry, path, failures, visit);
        path.pop();
    }
}

#[test]
fn release_unknown_fields() {
    let mut failures = Vec::new();
    let (client, mut clients) = protocol_coverage!(
        ClientProxyConfig,
        SudokuMask,
        Direct,
        Masque,
        Wireguard,
        Hysteria2,
        Tuic,
        Http,
        Socks,
        Shadowsocks,
        Snell,
        Vless,
        Trojan,
        Reality,
        ShadowTls,
        Tls,
        Vmess,
        Websocket,
        Xhttp,
        PortForward,
        Anytls,
        Naiveproxy
    );
    let (server, mut servers) = protocol_coverage!(
        ServerProxyConfig,
        SudokuMask,
        Masque,
        Wireguard,
        Xhttp,
        Http,
        Socks,
        Shadowsocks,
        Snell,
        Vless,
        Trojan,
        Tls,
        Vmess,
        Anytls,
        Websocket,
        PortForward,
        Hysteria2,
        TuicV5,
        Mixed,
        Naiveproxy
    );
    let mut check = |name: &str, yaml: &str| {
        parse_config_yaml(yaml).unwrap_or_else(|e| panic!("{name}: {e}"));
        for entry in serde_yaml::from_str::<Vec<Value>>(yaml).unwrap() {
            let mut errors = Vec::new();
            check_fields(&entry, &mut vec![], &mut errors, &mut |value, is_client| {
                if is_client {
                    clients.remove(client(serde_yaml::from_value(value.clone()).unwrap()));
                } else {
                    servers.remove(server(serde_yaml::from_value(value.clone()).unwrap()));
                }
            });
            failures.extend(errors.into_iter().map(|e| format!("{name} {e}")));
        }
    };
    for file in std::fs::read_dir(concat!(env!("CARGO_MANIFEST_DIR"), "/examples")).unwrap() {
        let path = file.unwrap().path();
        if path.extension().is_some_and(|ext| ext == "yaml") {
            check(
                path.to_str().unwrap(),
                &std::fs::read_to_string(&path).unwrap(),
            );
        }
    }
    check(
        "nested",
        r#"
- address: "127.0.0.1:443"
  protocol: {type: masque, users: [{bearer_token: secret}]}
- address: '127.0.0.1:80'
  protocol: {type: trojan, password: p, shadowsocks: {cipher: aes-128-gcm, password: p}}
  rules: [{mask: '0.0.0.0/0', client_chain: {chain: [{pool: [direct]}]}}]
- client_group: local
  client_chain: {protocol: {type: portforward}}
- dns_group: test
  fake_ip: {max_entries: 100}
  dns_servers: [{url: system}]
- clash_api_address: '127.0.0.1:9090'
  secret: pass
- cache_file_path: cache.db
- rule_group: local
  rules: [{mask: example.org}]
- rule_source_group: sites
  rules:
    - url: https://example.org/rules.json
      download: {client_chain: direct, bootstrap_url: system}
- device_name: tun0
  linux: {}
  resource_limits: {}
- address: '127.0.0.1:80'
  protocol: {type: portforward, targets: ['127.0.0.1:80']}
- address: '127.0.0.1:80'
  tcp_settings: {}
  protocol: {type: sudoku_mask, protocol: {type: socks}}
- client_group: variants
  client_chains:
    - chain: [{address: "192.0.2.1:443", protocol: {type: masque, private_key: key, peer_public_key: peer, addresses: ["10.0.0.1"]}}]
    - chain: [{protocol: {type: sudoku_mask, protocol: {type: socks}}}]
    - chain: [{protocol: {type: snell, cipher: aes-128-gcm, password: pass}}]
    - chain: [{protocol: {type: shadowtls, password: pass, protocol: {type: socks}}}]
    - chain: [{protocol: {type: trojan, password: pass, shadowsocks: {cipher: aes-128-gcm, password: pass}}}]
    - chain: [{protocol: {type: hysteria2, password: pass, hopping: {ports: '8000:8100'}, obfs: {type: salamander, password: pass}}}]
    - chain: [{protocol: {type: xhttp, path: /, pool: {}, limits: {}, protocol: {type: socks}}}]
"#,
    );
    #[cfg(unix)]
    check(
        "permissions",
        "- {path: /tmp/test.sock, path_permissions: {}, protocol: {type: socks}}",
    );
    assert!(clients.is_empty(), "missing client fixtures: {clients:?}");
    assert!(servers.is_empty(), "missing server fixtures: {servers:?}");
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

#[test]
fn release_non_string_server_key() {
    assert!(
        parse_config_yaml("- {address: '127.0.0.1:80', protocol: {type: socks}, 7: true}").is_err()
    );
    for key in [
        "{password: canary-password}",
        "!custom canary-password",
        "!custom rules",
    ] {
        let error = parse_config_yaml(&format!(
            "- address: '127.0.0.1:80'\n  protocol: {{type: socks}}\n  ? {key}\n  : block-all"
        ))
        .err()
        .unwrap()
        .to_string();
        assert!(
            error.contains("expected a string server field"),
            "{key}: {error}"
        );
        assert!(!error.contains("canary-password"));
    }
}

#[test]
fn release_non_string_keys_beside_chain_wrappers() {
    for key in ["{password: canary-password}", "!custom canary-password"] {
        let extra = format!("? {key}\n: true\n");
        for error in [
            serde_yaml::from_str::<super::ClientChain>(&format!("chain: [direct]\n{extra}"))
                .unwrap_err(),
            serde_yaml::from_str::<super::ClientChainHop>(&format!("pool: [direct]\n{extra}"))
                .unwrap_err(),
        ] {
            let error = error.to_string();
            assert!(
                error.contains("unknown field `<non-string key>` beside "),
                "{error}"
            );
            assert!(!error.contains("canary-password"));
        }
    }
}

#[test]
fn release_optional_shapes_and_errors() {
    use super::TcpConfig;
    use crate::option_util::{NoneOrOne, NoneOrSome, OneOrSome};
    #[derive(serde::Deserialize, Default)]
    #[serde(default)]
    struct Fields {
        single: NoneOrOne<TcpConfig>,
        many: NoneOrSome<TcpConfig>,
    }
    let omitted: Fields = serde_yaml::from_str("{}").unwrap();
    assert!(omitted.single.is_unspecified() && omitted.many.is_unspecified());
    let nulls: Fields = serde_yaml::from_str("{single: null, many: null}").unwrap();
    assert!(matches!(nulls.single, NoneOrOne::None) && matches!(nulls.many, NoneOrSome::None));
    let values: Fields = serde_yaml::from_str("{single: {}, many: []}").unwrap();
    assert!(values.single.is_one() && matches!(values.many,NoneOrSome::Some(v) if v.is_empty()));
    assert!(
        serde_yaml::from_str::<OneOrSome<TcpConfig>>("[]")
            .unwrap_err()
            .to_string()
            .contains("need at least one element")
    );
    assert!(
        matches!(serde_yaml::from_str::<NoneOrSome<Vec<String>>>("[]").unwrap(), NoneOrSome::Some(items) if items.is_empty())
    );
    for yaml in [
        "single: {typo: true}",
        "many: {typo: true}",
        "many: [{}, {typo: true}]",
    ] {
        let error = serde_yaml::from_str::<Fields>(yaml).err().unwrap();
        assert!(error.to_string().contains("typo"), "{error}");
    }
}

#[test]
fn credential_type_errors_do_not_echo_values() {
    let mut failures = Vec::new();
    for protocol in [
        "{type: anytls, users: {password: 7654321}}",
        "{type: anytls, users: [{password: 7654321}]}",
        "{type: naiveproxy, users: [{username: test, password: 7654321}]}",
        "{type: vmess, cipher: auto, user_id: 7654321}",
        "{type: tls, default_tls_target: {key: 7654321, protocol: {type: socks}}}",
        "{type: sudoku_mask, password: 7654321, protocol: {type: socks}}",
    ] {
        let yaml = format!("- address: '127.0.0.1:8080'\n  protocol: {protocol}");
        let error = parse_config_yaml(&yaml).err().unwrap().to_string();
        if error.contains("7654321") || !error.contains("string") {
            failures.push(error);
        }
    }
    for protocol in [
        "{type: websocket, matching_headers: {Authorization: 7654321}, protocol: {type: socks}}",
        "{type: xhttp, path: /, headers: {Authorization: 7654321}, protocol: {type: socks}}",
        "{type: socks, password: 7654321}",
        "{type: trojan, password: 7654321}",
        "{type: tuic, uuid: 7654321, password: pass}",
        "{type: vless, user_id: test, encryption: 7654321}",
    ] {
        let yaml = format!(
            "- client_group: test\n  client_chain: [{{protocol: {{type: tls, protocol: {protocol}}}}}]"
        );
        let error = parse_config_yaml(&yaml).err().unwrap().to_string();
        if error.contains("7654321") || !error.contains("string") {
            failures.push(error);
        }
    }
    let error = parse_config_yaml("- clash_api_address: '127.0.0.1:9090'\n  secret: 7654321")
        .err()
        .unwrap()
        .to_string();
    if error.contains("7654321") || !error.contains("string") {
        failures.push(error);
    }
    assert!(failures.is_empty(), "{failures:?}");
}

#[test]
fn user_shape_errors_do_not_echo_passwords() {
    for kind in ["anytls", "naiveproxy"] {
        for users in ["hunter2", "[hunter2]"] {
            let yaml = format!(
                "- address: '127.0.0.1:8080'\n  protocol: {{type: {kind}, users: {users}}}"
            );
            let error = parse_config_yaml(&yaml).err().unwrap().to_string();
            assert!(
                !error.contains("hunter2") && error.contains("mapping"),
                "{error}"
            );
        }
    }
}

#[test]
fn trojan_shadowsocks_shape_errors_do_not_echo_passwords() {
    for prefix in [
        "- address: '127.0.0.1:8080'\n  protocol:",
        "- client_group: test\n  client_chain:\n    protocol:",
    ] {
        let yaml = format!("{prefix} {{type: trojan, password: test, shadowsocks: hunter2}}");
        let error = parse_config_yaml(&yaml).err().unwrap().to_string();
        assert!(
            !error.contains("hunter2") && error.contains("mapping"),
            "{error}"
        );
        let bad_key = yaml.replace(
            "hunter2",
            "{cipher: aes-128-gcm, password: test, typo: true}",
        );
        let error = parse_config_yaml(&bad_key).err().unwrap().to_string();
        assert!(error.contains("typo"), "{error}");
    }
}
