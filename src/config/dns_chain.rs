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

    #[test]
    fn dns_key_tracks_nested_credentials_but_ignores_client_display_names() {
        let key = |name: &str, password: &str| {
            let mut client: ResolvedClientConfig = crate::config::test_support::from_json(serde_json::json!({
                "address":"localhost:443","protocol":{"type":"tls","protocol":{"type":"socks","username":"alice","password":password}}
            })).unwrap();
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
        let key = |id: &str, cipher: &str| {
            let client: ResolvedClientConfig = crate::config::test_support::from_json(serde_json::json!({
                "address":"localhost:443","protocol":{"type":"vmess","user_id":id,"cipher":cipher}
            })).unwrap();
            DnsChainKey::new(&[ChainPlan {
                hops: crate::option_util::OneOrSome::One(HopPlan::Single(client)),
            }])
        };
        let id = "550e8400-e29b-41d4-a716-446655440000";
        assert!(
            key(id, "chacha20-poly1305") == key(&id.replace('-', ""), "chacha20-ietf-poly1305")
        );
        assert!(key(id, "none") != key(id, "aes-128-gcm"));
    }

    #[test]
    fn disabled_vless_encryption_shares_a_dns_pool() {
        let key = |encryption: &str| {
            let protocol = serde_json::json!({
                "type":"vless", "user_id":"550e8400-e29b-41d4-a716-446655440000",
                "encryption":encryption
            });
            let client = crate::config::test_support::from_json(serde_json::json!({
                "address":"localhost:443","protocol":protocol
            }))
            .unwrap();
            DnsChainKey::new(&[ChainPlan {
                hops: crate::option_util::OneOrSome::One(HopPlan::Single(client)),
            }])
        };
        assert!(key("") == key("none"));
        assert!(key("none") != key("enabled"));
    }
}
