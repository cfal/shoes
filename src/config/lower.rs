//! Validates each client layer before lowering its children.
use std::{collections::HashMap, io};

use super::resolved::*;
use super::{ClientConfig, ClientProxyConfig};

pub(super) fn client(
    source: ClientConfig,
    carrier: Option<ResolvedClientChain>,
    pems: Option<&HashMap<String, String>>,
) -> io::Result<ResolvedClientConfig> {
    let protocol = client_protocol(
        source.protocol,
        carrier,
        pems,
        source.address.address().hostname(),
    )?;
    Ok(ResolvedClientConfig {
        name: source.name,
        control: source.control,
        bind_interface: source.bind_interface,
        address: source.address,
        protocol,
        transport: source.transport,
        tcp_settings: source.tcp_settings,
        quic_settings: source.quic_settings,
    })
}

pub(super) fn client_protocol(
    mut source: ClientProxyConfig,
    carrier: Option<ResolvedClientChain>,
    pems: Option<&HashMap<String, String>>,
    default_sni: Option<&str>,
) -> io::Result<ResolvedClientProxyConfig> {
    if let Some(pems) = pems {
        super::validate::validate_client_layer(&mut source, pems, default_sni)?;
    }
    let inner = |protocol| client_protocol(protocol, None, pems, None);
    Ok(match source {
        ClientProxyConfig::SudokuMask(config) => {
            ResolvedClientProxyConfig::SudokuMask(crate::sudoku_mask::SudokuMaskConfig {
                password: config.password,
                ascii: config.ascii,
                custom_table: config.custom_table,
                custom_tables: config.custom_tables,
                padding_min: config.padding_min,
                padding_max: config.padding_max,
                protocol: Box::new(client_protocol(*config.protocol, None, pems, default_sni)?),
            })
        }
        ClientProxyConfig::Direct {} => ResolvedClientProxyConfig::Direct,
        ClientProxyConfig::Hysteria2(config) => ResolvedClientProxyConfig::Hysteria2(config),
        ClientProxyConfig::Tuic(config) => ResolvedClientProxyConfig::Tuic(config.resolve()?),
        ClientProxyConfig::Masque(config) => {
            ResolvedClientProxyConfig::Masque(Box::new(ResolvedMasqueClientConfig {
                settings: super::MasqueClientConfig {
                    private_key: config.private_key,
                    peer_public_key: config.peer_public_key,
                    protocol_mode: config.protocol_mode,
                    verify: config.verify,
                    key_exchange_groups: config.key_exchange_groups,
                    ca_certs: config.ca_certs,
                    server_fingerprints: config.server_fingerprints,
                    cert: config.cert,
                    key: config.key,
                    disable_capsule_context_id: config.disable_capsule_context_id,
                    username: config.username,
                    password: config.password,
                    bearer_token: config.bearer_token,
                    headers: config.headers,
                    keepalive_secs: config.keepalive_secs,
                    idle_timeout_secs: config.idle_timeout_secs,
                    connection_rotation_secs: config.connection_rotation_secs,
                    network: config.network,
                    handshake_timeout_secs: config.handshake_timeout_secs,
                    uri: config.uri,
                    addresses: config.addresses,
                    dns: config.dns,
                    sni: config.sni,
                    mtu: config.mtu,
                    resource_limits: config.resource_limits,
                    congestion_controller: config.congestion_controller,
                    cwnd: config.cwnd,
                    peer_client_chain: carrier,
                },
                endpoint_id: String::new(),
                connector: None,
            }))
        }
        ClientProxyConfig::Wireguard(config) => {
            ResolvedClientProxyConfig::Wireguard(Box::new(ResolvedWireguardClientConfig {
                settings: super::types::wireguard::WireguardClientRecord {
                    private_key: config.private_key,
                    public_key: config.public_key,
                    pre_shared_key: config.pre_shared_key,
                    addresses: config.addresses,
                    allowed_ips: config.allowed_ips,
                    persistent_keepalive: config.persistent_keepalive,
                    mtu: config.mtu,
                    resource_limits: config.resource_limits,
                    peer_client_chain: carrier,
                },
                #[cfg(unix)]
                endpoint_id: String::new(),
                connector: None,
            }))
        }
        ClientProxyConfig::Http {
            username,
            password,
            resolve_hostname,
            http_version,
        } => ResolvedClientProxyConfig::Http {
            username,
            password,
            resolve_hostname,
            http_version,
        },
        ClientProxyConfig::Socks { username, password } => {
            ResolvedClientProxyConfig::Socks { username, password }
        }
        ClientProxyConfig::Shadowsocks {
            config,
            udp_enabled,
            h2mux,
        } => ResolvedClientProxyConfig::Shadowsocks {
            config,
            udp_enabled,
            h2mux,
        },
        ClientProxyConfig::Snell {
            config,
            udp_enabled,
        } => ResolvedClientProxyConfig::Snell {
            config,
            udp_enabled,
        },
        ClientProxyConfig::Vless {
            user_id,
            encryption,
            _invalid_decryption: _,
            vision,
            udp_enabled,
            h2mux,
        } => {
            let user_id = Compiled::uuid(user_id)?;
            if pems.is_some() {
                if encryption.is_disabled() {
                    if vision {
                        return Err(std::io::Error::new(
                            std::io::ErrorKind::InvalidInput,
                            "VLESS-level vision: true requires native encryption; for legacy Vision move vision: true to TLS/REALITY (older versions ignored it on VLESS)",
                        ));
                    }
                } else {
                    if vision && h2mux.is_some() {
                        return Err(std::io::Error::new(
                            std::io::ErrorKind::InvalidInput,
                            "Native VLESS Vision does not support H2MUX",
                        ));
                    }
                    crate::vless::encryption::ClientEncryption::new(encryption.as_str())?;
                }
            }
            ResolvedClientProxyConfig::Vless {
                user_id,
                encryption,
                vision,
                udp_enabled,
                h2mux,
            }
        }
        ClientProxyConfig::Trojan {
            password,
            shadowsocks,
            h2mux,
        } => ResolvedClientProxyConfig::Trojan {
            password,
            shadowsocks,
            h2mux,
        },
        ClientProxyConfig::Reality {
            mldsa65_verify,
            public_key,
            short_id,
            sni_hostname,
            cipher_suites,
            vision,
            protocol,
        } => {
            let decoded =
                crate::reality::decode_public_key(&public_key).map_err(io::Error::other)?;
            let mldsa65_verify = mldsa65_verify
                .map(|text| {
                    crate::reality::decode_mldsa65_verify(&text).map(|key| Compiled::new(text, key))
                })
                .transpose()?;
            if pems.is_some() {
                let sni = sni_hostname.as_deref().or(default_sni).ok_or_else(|| {
                    std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        "REALITY client requires sni_hostname",
                    )
                })?;
                crate::reality::parse_server_name(sni)?;

                if short_id == super::types::DEFAULT_REALITY_SHORT_ID {
                    log::warn!(
                        "Reality client using default short_id (all zeros). \
                     For better security in production, configure an explicit short_id that matches your server."
                    );
                }
            }
            let id = super::validate::validate_reality_client_short_id(&short_id)?;
            ResolvedClientProxyConfig::Reality {
                mldsa65_verify,
                public_key: Compiled::new(public_key, decoded),
                short_id: Compiled::new(short_id, id),
                sni_hostname,
                cipher_suites,
                vision,
                protocol: Box::new(inner(*protocol)?),
            }
        }
        ClientProxyConfig::ShadowTls {
            password,
            sni_hostname,
            protocol,
        } => ResolvedClientProxyConfig::ShadowTls {
            password,
            sni_hostname,
            protocol: Box::new(inner(*protocol)?),
        },
        ClientProxyConfig::Tls(config) => ResolvedClientProxyConfig::Tls(ResolvedTlsClientConfig {
            key_exchange_groups: config.key_exchange_groups,
            verify: config.verify,
            server_fingerprints: config.server_fingerprints,
            sni_hostname: config.sni_hostname,
            alpn_protocols: config.alpn_protocols,
            tls_buffer_size: config.tls_buffer_size,
            key: config.key,
            cert: config.cert,
            vision: config.vision,
            protocol: Box::new(inner(*config.protocol)?),
        }),
        ClientProxyConfig::Vmess {
            cipher,
            user_id,
            udp_enabled,
            h2mux,
        } => ResolvedClientProxyConfig::Vmess {
            user_id: Compiled::uuid(user_id)?,
            cipher: cipher.try_into()?,
            udp_enabled,
            h2mux,
        },
        ClientProxyConfig::Websocket(config) => {
            ResolvedClientProxyConfig::Websocket(ResolvedWebsocketClientConfig {
                matching_path: config.matching_path,
                matching_headers: config.matching_headers,
                max_early_data: config.max_early_data,
                early_data_header_name: config.early_data_header_name,
                ping_type: config.ping_type,
                protocol: Box::new(inner(*config.protocol)?),
            })
        }
        ClientProxyConfig::Xhttp(config) => {
            ResolvedClientProxyConfig::Xhttp(Box::new(xhttp_client(*config, inner)?))
        }
        ClientProxyConfig::PortForward {} => ResolvedClientProxyConfig::PortForward,
        ClientProxyConfig::Anytls {
            password,
            udp_enabled,
            padding_scheme,
            idle_session_check_interval_secs,
            idle_session_timeout_secs,
            min_idle_session,
            disable_reuse,
        } => ResolvedClientProxyConfig::Anytls {
            password,
            udp_enabled,
            padding_scheme,
            idle_session_check_interval_secs,
            idle_session_timeout_secs,
            min_idle_session,
            disable_reuse,
        },
        ClientProxyConfig::Naiveproxy {
            username,
            password,
            padding,
        } => ResolvedClientProxyConfig::Naiveproxy {
            username,
            password,
            padding,
        },
    })
}

pub(super) fn xhttp_client(
    config: super::xhttp::XhttpClientConfig,
    resolve: impl FnOnce(ClientProxyConfig) -> io::Result<ResolvedClientProxyConfig>,
) -> io::Result<ResolvedXhttpClientConfig> {
    Ok(ResolvedXhttpClientConfig {
        path: config.path,
        host: config.host,
        mode: config.mode,
        http_version: config.http_version,
        x_padding_bytes: config.x_padding_bytes,
        sc_max_each_post_bytes: config.sc_max_each_post_bytes,
        sc_min_posts_interval_ms: config.sc_min_posts_interval_ms,
        no_grpc_header: config.no_grpc_header,
        x_padding_obfs_mode: config.x_padding_obfs_mode,
        x_padding_key: config.x_padding_key,
        x_padding_header: config.x_padding_header,
        x_padding_placement: config.x_padding_placement,
        x_padding_method: config.x_padding_method,
        uplink_http_method: config.uplink_http_method,
        session_id_placement: config.session_id_placement,
        session_id_key: config.session_id_key,
        session_id_table: config.session_id_table,
        session_id_length: config.session_id_length,
        seq_placement: config.seq_placement,
        seq_key: config.seq_key,
        uplink_data_placement: config.uplink_data_placement,
        uplink_data_key: config.uplink_data_key,
        uplink_chunk_size: config.uplink_chunk_size,
        download_idle_timeout_secs: config.download_idle_timeout_secs,
        packet_pipeline_depth: config.packet_pipeline_depth,
        headers: config.headers,
        limits: config.limits,
        pool: config.pool,
        protocol: Box::new(resolve(*config.protocol)?),
    })
}
