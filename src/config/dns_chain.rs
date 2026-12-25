//! DNS connection reuse depends on the route, selection policy and effective credentials.
use super::*;
use crate::option_util::{NoneOrOne, NoneOrSome};
use std::sync::Arc;

#[derive(Clone)]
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

impl PartialEq for DnsChainKey {
    fn eq(&self, other: &Self) -> bool {
        self.selection == other.selection && chains(&self.chains, &other.chains)
    }
}

fn chains(a: &[ResolvedClientChain], b: &[ResolvedClientChain]) -> bool {
    a.len() == b.len() && a.iter().zip(b).all(|(a, b)| chain(a, b))
}

fn chain(a: &ResolvedClientChain, b: &ResolvedClientChain) -> bool {
    a.hops.len() == b.hops.len()
        && a.hops.iter().zip(b.hops.iter()).all(|pair| match pair {
            (HopPlan::Single(a), HopPlan::Single(b)) => client(a, b),
            (HopPlan::Choice(a), HopPlan::Choice(b)) => {
                let ChoicePlan {
                    name,
                    group_type,
                    labels,
                    members,
                } = a.as_ref();
                name == &b.name
                    && group_type == &b.group_type
                    && labels == &b.labels
                    && chains(members, &b.members)
            }
            (HopPlan::Single(_), HopPlan::Choice(_)) | (HopPlan::Choice(_), HopPlan::Single(_)) => {
                false
            }
        })
}

fn single<T>(v: &NoneOrOne<T>) -> Option<Option<&T>> {
    match v {
        NoneOrOne::Unspecified => None,
        NoneOrOne::None => Some(None),
        NoneOrOne::One(v) => Some(Some(v)),
    }
}

fn list<T>(v: &NoneOrSome<T>) -> Option<Option<&[T]>> {
    match v {
        NoneOrSome::Unspecified => None,
        NoneOrSome::None => Some(None),
        NoneOrSome::One(v) => Some(Some(std::slice::from_ref(v))),
        NoneOrSome::Some(v) => Some(Some(v)),
    }
}

fn client(a: &ResolvedClientConfig, b: &ResolvedClientConfig) -> bool {
    // Display names do not affect dialing. Selection paths are captured separately.
    let ResolvedClientConfig {
        name: _,
        control: _,
        address,
        bind_interface,
        transport,
        tcp_settings,
        quic_settings,
        protocol: proxy,
    } = a;
    address == &b.address
        && single(bind_interface) == single(&b.bind_interface)
        && transport == &b.transport
        && tcp_settings == &b.tcp_settings
        && quic_settings.as_ref().map(quic) == b.quic_settings.as_ref().map(quic)
        && protocol(proxy, &b.protocol)
}

fn quic(c: &ClientQuicConfig) -> impl PartialEq + '_ {
    let ClientQuicConfig {
        key_exchange_groups,
        verify,
        server_fingerprints,
        sni_hostname,
        alpn_protocols,
        key,
        cert,
    } = c;
    (
        key_exchange_groups,
        verify,
        list(server_fingerprints),
        single(sni_hostname),
        list(alpn_protocols),
        key,
        cert,
    )
}

fn wireguard(
    c: &ResolvedWireguardClientConfig,
) -> &types::wireguard::WireguardClientRecord<ResolvedClientChain> {
    // Device IDs and prepared socket connectors belong to one running generation.
    let ResolvedWireguardClientConfig {
        settings,
        #[cfg(unix)]
            endpoint_id: _,
        connector: _,
    } = c;
    settings
}

#[derive(PartialEq)]
enum Shadowsocks<'a> {
    Legacy(&'static str, &'a str),
    Aead2022(&'static str, &'a [u8], &'a [Box<[u8]>]),
}

fn shadowsocks_key(c: &ShadowsocksConfig) -> Shadowsocks<'_> {
    match c {
        ShadowsocksConfig::Legacy { cipher, password } => {
            Shadowsocks::Legacy(cipher.name(), password)
        }
        ShadowsocksConfig::Aead2022 {
            cipher,
            key_bytes,
            identity_keys,
        } => Shadowsocks::Aead2022(cipher.name(), key_bytes, identity_keys),
    }
}

fn tls(a: &ResolvedTlsClientConfig, b: &ResolvedTlsClientConfig) -> bool {
    let ResolvedTlsClientConfig {
        key_exchange_groups,
        verify,
        server_fingerprints,
        sni_hostname,
        alpn_protocols,
        tls_buffer_size,
        key,
        cert,
        vision,
        protocol: inner,
    } = a;
    key_exchange_groups == &b.key_exchange_groups
        && verify == &b.verify
        && list(server_fingerprints) == list(&b.server_fingerprints)
        && single(sni_hostname) == single(&b.sni_hostname)
        && list(alpn_protocols) == list(&b.alpn_protocols)
        && tls_buffer_size == &b.tls_buffer_size
        && key == &b.key
        && cert == &b.cert
        && vision == &b.vision
        && protocol(inner, &b.protocol)
}

fn websocket(a: &ResolvedWebsocketClientConfig, b: &ResolvedWebsocketClientConfig) -> bool {
    let ResolvedWebsocketClientConfig {
        matching_path,
        matching_headers,
        max_early_data,
        early_data_header_name,
        ping_type,
        protocol: inner,
    } = a;
    matching_path == &b.matching_path
        && matching_headers == &b.matching_headers
        && max_early_data == &b.max_early_data
        && early_data_header_name == &b.early_data_header_name
        && ping_type == &b.ping_type
        && protocol(inner, &b.protocol)
}

fn xhttp_settings(a: &ResolvedXhttpClientConfig, b: &ResolvedXhttpClientConfig) -> bool {
    let ResolvedXhttpClientConfig {
        path,
        host,
        mode,
        http_version,
        x_padding_bytes,
        sc_max_each_post_bytes,
        sc_min_posts_interval_ms,
        no_grpc_header,
        x_padding_obfs_mode,
        x_padding_key,
        x_padding_header,
        x_padding_placement,
        x_padding_method,
        uplink_http_method,
        session_id_placement,
        session_id_key,
        session_id_table,
        session_id_length,
        seq_placement,
        seq_key,
        uplink_data_placement,
        uplink_data_key,
        uplink_chunk_size,
        download_idle_timeout_secs,
        packet_pipeline_depth,
        headers,
        limits,
        pool,
        protocol: inner,
    } = a;
    path == &b.path
        && host == &b.host
        && mode == &b.mode
        && http_version == &b.http_version
        && x_padding_bytes == &b.x_padding_bytes
        && sc_max_each_post_bytes == &b.sc_max_each_post_bytes
        && sc_min_posts_interval_ms == &b.sc_min_posts_interval_ms
        && no_grpc_header == &b.no_grpc_header
        && x_padding_obfs_mode == &b.x_padding_obfs_mode
        && x_padding_key == &b.x_padding_key
        && x_padding_header == &b.x_padding_header
        && x_padding_placement == &b.x_padding_placement
        && x_padding_method == &b.x_padding_method
        && uplink_http_method == &b.uplink_http_method
        && session_id_placement == &b.session_id_placement
        && session_id_key == &b.session_id_key
        && session_id_table == &b.session_id_table
        && session_id_length == &b.session_id_length
        && seq_placement == &b.seq_placement
        && seq_key == &b.seq_key
        && uplink_data_placement == &b.uplink_data_placement
        && uplink_data_key == &b.uplink_data_key
        && uplink_chunk_size == &b.uplink_chunk_size
        && download_idle_timeout_secs == &b.download_idle_timeout_secs
        && packet_pipeline_depth == &b.packet_pipeline_depth
        && headers == &b.headers
        && limits == &b.limits
        && pool == &b.pool
        && protocol(inner, &b.protocol)
}

fn sudoku(
    a: &crate::sudoku_mask::SudokuMaskConfig<ResolvedClientProxyConfig>,
    b: &crate::sudoku_mask::SudokuMaskConfig<ResolvedClientProxyConfig>,
) -> bool {
    let crate::sudoku_mask::SudokuMaskConfig {
        password,
        ascii,
        custom_table,
        custom_tables,
        padding_min,
        padding_max,
        protocol: inner,
    } = a;
    password == &b.password
        && ascii == &b.ascii
        && custom_table == &b.custom_table
        && custom_tables == &b.custom_tables
        && padding_min == &b.padding_min
        && padding_max == &b.padding_max
        && protocol(inner, &b.protocol)
}

fn carrier(
    a: &types::wireguard::WireguardClientRecord<ResolvedClientChain>,
    b: &types::wireguard::WireguardClientRecord<ResolvedClientChain>,
) -> bool {
    let types::wireguard::WireguardClientRecord {
        private_key,
        public_key,
        pre_shared_key,
        addresses,
        allowed_ips,
        persistent_keepalive,
        mtu,
        resource_limits,
        peer_client_chain,
    } = a;
    private_key == &b.private_key
        && public_key == &b.public_key
        && pre_shared_key == &b.pre_shared_key
        && addresses == &b.addresses
        && allowed_ips == &b.allowed_ips
        && persistent_keepalive == &b.persistent_keepalive
        && mtu == &b.mtu
        && resource_limits == &b.resource_limits
        && match (peer_client_chain, &b.peer_client_chain) {
            (Some(a), Some(b)) => chain(a, b),
            (None, None) => true,
            _ => false,
        }
}

fn protocol(a: &ResolvedClientProxyConfig, b: &ResolvedClientProxyConfig) -> bool {
    use ResolvedClientProxyConfig as P;
    match a {
        P::Direct => matches!(b, P::Direct),
        P::PortForward => matches!(b, P::PortForward),
        P::Wireguard(a) => matches!(b, P::Wireguard(b) if carrier(wireguard(a), wireguard(b))),
        P::SudokuMask(a) => matches!(b, P::SudokuMask(b) if sudoku(a, b)),
        P::Tls(a) => matches!(b, P::Tls(b) if tls(a, b)),
        P::Websocket(a) => matches!(b, P::Websocket(b) if websocket(a, b)),
        P::Xhttp(a) => matches!(b, P::Xhttp(b) if xhttp_settings(a, b)),
        P::Hysteria2(a) => matches!(b, P::Hysteria2(b) if a == b),
        P::Tuic(a) => matches!(b, P::Tuic(b) if a == b),
        P::Http {
            username,
            password,
            resolve_hostname,
            http_version,
        } => {
            let left = (username, password, resolve_hostname, http_version);
            let P::Http {
                username,
                password,
                resolve_hostname,
                http_version,
            } = b
            else {
                return false;
            };
            left == (username, password, resolve_hostname, http_version)
        }
        P::Socks { username, password } => {
            let left = (username, password);
            let P::Socks { username, password } = b else {
                return false;
            };
            left == (username, password)
        }
        P::Shadowsocks {
            config,
            udp_enabled,
        } => {
            let left = (shadowsocks_key(config), udp_enabled);
            let P::Shadowsocks {
                config,
                udp_enabled,
            } = b
            else {
                return false;
            };
            left == (shadowsocks_key(config), udp_enabled)
        }
        P::Snell {
            config,
            udp_enabled,
        } => {
            let left = (shadowsocks_key(config), udp_enabled);
            let P::Snell {
                config,
                udp_enabled,
            } = b
            else {
                return false;
            };
            left == (shadowsocks_key(config), udp_enabled)
        }
        P::Vless {
            user_id,
            encryption,
            _invalid_decryption,
            vision,
            udp_enabled,
            h2mux,
        } => {
            let left = (
                user_id,
                (!encryption.is_disabled()).then_some(encryption.as_str()),
                vision,
                udp_enabled,
                h2mux,
            );
            let P::Vless {
                user_id,
                encryption,
                _invalid_decryption,
                vision,
                udp_enabled,
                h2mux,
            } = b
            else {
                return false;
            };
            left == (
                user_id,
                (!encryption.is_disabled()).then_some(encryption.as_str()),
                vision,
                udp_enabled,
                h2mux,
            )
        }
        P::Trojan {
            password,
            shadowsocks,
            h2mux,
        } => {
            let left = (password, shadowsocks.as_ref().map(shadowsocks_key), h2mux);
            let P::Trojan {
                password,
                shadowsocks,
                h2mux,
            } = b
            else {
                return false;
            };
            left == (password, shadowsocks.as_ref().map(shadowsocks_key), h2mux)
        }
        P::Reality {
            mldsa65_verify,
            public_key,
            short_id,
            sni_hostname,
            cipher_suites,
            vision,
            protocol,
        } => {
            let left = (
                mldsa65_verify,
                public_key,
                short_id,
                sni_hostname,
                list(cipher_suites),
                vision,
            );
            let inner = protocol;
            let P::Reality {
                mldsa65_verify,
                public_key,
                short_id,
                sni_hostname,
                cipher_suites,
                vision,
                protocol,
            } = b
            else {
                return false;
            };
            left == (
                mldsa65_verify,
                public_key,
                short_id,
                sni_hostname,
                list(cipher_suites),
                vision,
            ) && self::protocol(inner, protocol)
        }
        P::ShadowTls {
            password,
            sni_hostname,
            protocol,
        } => {
            let left = (password, sni_hostname);
            let inner = protocol;
            let P::ShadowTls {
                password,
                sni_hostname,
                protocol,
            } = b
            else {
                return false;
            };
            left == (password, sni_hostname) && self::protocol(inner, protocol)
        }
        P::Vmess {
            cipher,
            user_id,
            udp_enabled,
            h2mux,
        } => {
            let left = (cipher, user_id, udp_enabled, h2mux);
            let P::Vmess {
                cipher,
                user_id,
                udp_enabled,
                h2mux,
            } = b
            else {
                return false;
            };
            left == (cipher, user_id, udp_enabled, h2mux)
        }
        P::Anytls {
            password,
            udp_enabled,
            padding_scheme,
            idle_session_check_interval_secs,
            idle_session_timeout_secs,
            min_idle_session,
            disable_reuse,
        } => {
            let left = (
                password,
                udp_enabled,
                padding_scheme,
                idle_session_check_interval_secs,
                idle_session_timeout_secs,
                min_idle_session,
                disable_reuse,
            );
            let P::Anytls {
                password,
                udp_enabled,
                padding_scheme,
                idle_session_check_interval_secs,
                idle_session_timeout_secs,
                min_idle_session,
                disable_reuse,
            } = b
            else {
                return false;
            };
            left == (
                password,
                udp_enabled,
                padding_scheme,
                idle_session_check_interval_secs,
                idle_session_timeout_secs,
                min_idle_session,
                disable_reuse,
            )
        }
        P::Naiveproxy {
            username,
            password,
            padding,
        } => {
            let left = (username, password, padding);
            let P::Naiveproxy {
                username,
                password,
                padding,
            } = b
            else {
                return false;
            };
            left == (username, password, padding)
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

        let tuic = |id: &str| source(json!({"type":"tuic","uuid":id,"password":"secret"}));
        assert_same(&tuic(id), &tuic(&id.replace('-', "")));

        let shadowsocks = |cipher: &str| {
            source(json!({"type":"shadowsocks","cipher":cipher,"password":"secret"}))
        };
        assert_same(
            &shadowsocks("chacha20-poly1305"),
            &shadowsocks("chacha20-ietf-poly1305"),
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
                ("quic_settings.key_exchange_groups", json!(["X25519"])),
                ("quic_settings.verify", json!(false)),
                ("quic_settings.server_fingerprints", json!(["aa"])),
                ("quic_settings.sni_hostname", json!("quic.example")),
                ("quic_settings.alpn_protocols", json!(["h2"])),
                ("quic_settings.key", json!("quic-key")),
                ("quic_settings.cert", json!("quic-cert")),
            ],
        );

        let tls = source(json!({
            "type":"tls","alpn_protocols":["h2","http/1.1"],"protocol":{"type":"socks"}
        }));
        assert_fields(
            &tls,
            &[
                ("protocol.key_exchange_groups", json!(["X25519"])),
                ("protocol.verify", json!(false)),
                ("protocol.server_fingerprints", json!(["aa"])),
                ("protocol.sni_hostname", json!("tls.example")),
                ("protocol.alpn_protocols", json!(["http/1.1", "h2"])),
                ("protocol.tls_buffer_size", json!(1024)),
                ("protocol.key", json!("tls-key")),
                ("protocol.cert", json!("tls-cert")),
                ("protocol.vision", json!(true)),
                ("protocol.protocol", json!({"type":"http"})),
            ],
        );
        assert_same(
            &changed(&tls, "protocol.server_fingerprints", json!("aa")),
            &changed(&tls, "protocol.server_fingerprints", json!(["aa"])),
        );
        assert_field(&tls, "protocol.server_fingerprints", Value::Null);
        assert_field(&tls, "protocol.sni_hostname", Value::Null);

        let websocket = source(json!({"type":"websocket","protocol":{"type":"socks"}}));
        assert_fields(
            &websocket,
            &[
                ("protocol.matching_path", json!("/dns")),
                (
                    "protocol.matching_headers",
                    json!({"Authorization":"Bearer a"}),
                ),
                ("protocol.max_early_data", json!(1024)),
                (
                    "protocol.early_data_header_name",
                    json!("Sec-WebSocket-Protocol"),
                ),
                ("protocol.ping_type", json!("empty")),
                ("protocol.protocol", json!({"type":"http"})),
            ],
        );
    }

    #[test]
    fn dns_key_compares_xhttp_and_wireguard_settings() {
        let xhttp = source(json!({"type":"xhttp","protocol":{"type":"socks"}}));
        assert_fields(
            &xhttp,
            &[
                ("protocol.path", json!("/dns")),
                ("protocol.host", json!("example.com")),
                ("protocol.mode", json!("packet-up")),
                ("protocol.http_version", json!("h2")),
                ("protocol.x_padding_bytes", json!(10)),
                ("protocol.sc_max_each_post_bytes", json!(1000)),
                ("protocol.sc_min_posts_interval_ms", json!(20)),
                ("protocol.no_grpc_header", json!(true)),
                ("protocol.x_padding_obfs_mode", json!(true)),
                ("protocol.x_padding_key", json!("padding")),
                ("protocol.x_padding_header", json!("X-Pad")),
                ("protocol.x_padding_placement", json!("header")),
                ("protocol.x_padding_method", json!("tokenish")),
                ("protocol.uplink_http_method", json!("PUT")),
                ("protocol.session_id_placement", json!("query")),
                ("protocol.session_id_key", json!("session")),
                ("protocol.session_id_table", json!("hex")),
                ("protocol.session_id_length", json!(8)),
                ("protocol.seq_placement", json!("query")),
                ("protocol.seq_key", json!("sequence")),
                ("protocol.uplink_data_placement", json!("body")),
                ("protocol.uplink_data_key", json!("data")),
                ("protocol.uplink_chunk_size", json!(3000)),
                ("protocol.download_idle_timeout_secs", json!(60)),
                ("protocol.packet_pipeline_depth", json!(4)),
                ("protocol.headers", json!({"Authorization":"Bearer a"})),
                ("protocol.limits", json!({"max_requests":10})),
                ("protocol.pool", json!({"max_connections":9})),
                ("protocol.protocol", json!({"type":"http"})),
            ],
        );

        let zero = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
        let one = "AQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
        let wireguard = source(json!({
            "type":"wireguard","private_key":zero,"public_key":zero,
            "addresses":["10.0.0.1/32"]
        }));
        assert_fields(
            &wireguard,
            &[
                ("protocol.private_key", json!(one)),
                ("protocol.public_key", json!(one)),
                ("protocol.pre_shared_key", json!(one)),
                ("protocol.addresses", json!(["10.0.0.2/32"])),
                ("protocol.allowed_ips", json!(["10.0.0.0/24"])),
                ("protocol.persistent_keepalive", json!(30)),
                ("protocol.mtu", json!(1400)),
                ("protocol.resource_limits", json!({"tcp_buffer_size":4096})),
                (
                    "protocol.peer_client_chain",
                    json!({"address":"other.example:80","protocol":{"type":"http"}}),
                ),
            ],
        );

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
    fn dns_key_compares_protocol_settings() {
        assert_fields(
            &source(json!({"type":"sudoku_mask","protocol":{"type":"socks"}})),
            &[
                ("protocol.password", json!("secret")),
                ("protocol.ascii", json!("ascii")),
                ("protocol.custom_table", json!("abc")),
                ("protocol.custom_tables", json!(["abc"])),
                ("protocol.padding_min", json!(1)),
                ("protocol.padding_max", json!(2)),
                ("protocol.protocol", json!({"type":"http"})),
            ],
        );
        assert_fields(
            &source(json!({"type":"hysteria2","password":"secret"})),
            &[
                ("protocol.password", json!("other")),
                (
                    "protocol.obfs",
                    json!({"type":"salamander","password":"obfs"}),
                ),
                ("protocol.hopping", json!({"ports":"80"})),
                ("protocol.udp_enabled", json!(false)),
            ],
        );
        assert_fields(
            &source(
                json!({"type":"tuic","uuid":"550e8400-e29b-41d4-a716-446655440000","password":"secret"}),
            ),
            &[
                (
                    "protocol.uuid",
                    json!("650e8400-e29b-41d4-a716-446655440000"),
                ),
                ("protocol.password", json!("other")),
                ("protocol.udp_relay_mode", json!("quic")),
                ("protocol.heartbeat_interval_secs", json!(20)),
                ("protocol.udp_enabled", json!(false)),
            ],
        );
        assert_fields(
            &source(json!({"type":"http"})),
            &[
                ("protocol.username", json!("alice")),
                ("protocol.password", json!("secret")),
                ("protocol.resolve_hostname", json!(true)),
                ("protocol.http_version", json!("h2")),
            ],
        );
        assert_field(
            &source(json!({"type":"socks","username":"alice"})),
            "protocol.username",
            json!("bob"),
        );
        assert_fields(
            &source(json!({"type":"shadowsocks","cipher":"aes-128-gcm","password":"secret"})),
            &[
                ("protocol.cipher", json!("aes-256-gcm")),
                ("protocol.password", json!("other")),
                ("protocol.udp_enabled", json!(false)),
            ],
        );
        assert_fields(
            &source(json!({"type":"snell","cipher":"aes-128-gcm","password":"secret"})),
            &[
                ("protocol.cipher", json!("aes-256-gcm")),
                ("protocol.password", json!("other")),
                ("protocol.udp_enabled", json!(false)),
            ],
        );
        assert_fields(
            &source(
                json!({"type":"vmess","user_id":"550e8400-e29b-41d4-a716-446655440000","cipher":"aes-128-gcm"}),
            ),
            &[
                (
                    "protocol.user_id",
                    json!("650e8400-e29b-41d4-a716-446655440000"),
                ),
                ("protocol.udp_enabled", json!(false)),
                ("protocol.h2mux", json!({"padding":true})),
            ],
        );
        assert_fields(
            &source(json!({"type":"vless","user_id":"550e8400-e29b-41d4-a716-446655440000"})),
            &[
                (
                    "protocol.user_id",
                    json!("650e8400-e29b-41d4-a716-446655440000"),
                ),
                ("protocol.encryption", json!("enabled")),
                ("protocol.vision", json!(true)),
                ("protocol.udp_enabled", json!(false)),
                ("protocol.h2mux", json!({"padding":true})),
            ],
        );
        assert_fields(
            &source(json!({"type":"trojan","password":"secret"})),
            &[
                ("protocol.password", json!("other")),
                (
                    "protocol.shadowsocks",
                    json!({"cipher":"aes-128-gcm","password":"nested"}),
                ),
                ("protocol.h2mux", json!({"padding":true})),
            ],
        );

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
                ("protocol.cipher_suites", json!(["TLS_AES_128_GCM_SHA256"])),
                ("protocol.vision", json!(true)),
                ("protocol.protocol", json!({"type":"http"})),
            ],
        );
        assert_same(
            &reality,
            &changed(&reality, "protocol.short_id", json!("ab00000000000000")),
        );

        assert_fields(
            &source(json!({"type":"shadowtls","password":"secret","protocol":{"type":"socks"}})),
            &[
                ("protocol.password", json!("other")),
                ("protocol.sni_hostname", json!("shadow.example")),
                ("protocol.protocol", json!({"type":"http"})),
            ],
        );
        assert_fields(
            &source(json!({"type":"anytls","password":"secret"})),
            &[
                ("protocol.password", json!("other")),
                ("protocol.udp_enabled", json!(false)),
                ("protocol.padding_scheme", json!(["stop=8"])),
                ("protocol.idle_session_check_interval_secs", json!(20)),
                ("protocol.idle_session_timeout_secs", json!(40)),
                ("protocol.min_idle_session", json!(2)),
                ("protocol.disable_reuse", json!(true)),
            ],
        );
        assert_fields(
            &source(json!({"type":"naive","username":"alice","password":"secret"})),
            &[
                ("protocol.username", json!("bob")),
                ("protocol.password", json!("other")),
                ("protocol.padding", json!(false)),
            ],
        );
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
        assert!(!super::chain(&member, &two_hops));
        assert!(DnsChainKey::new(std::slice::from_ref(&member)) != DnsChainKey::new(&[two_hops]));
    }
}
