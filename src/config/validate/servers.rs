use super::*;

pub(super) fn resolve_server_config(
    mut server_config: ServerConfig,
    client_groups: &compiler::Groups,
    rule_groups: &HashMap<String, Vec<RuleConfig>>,
    named_pems: &HashMap<String, String>,
    global_limits: GlobalLimits,
) -> std::io::Result<ResolvedServerConfig> {
    if server_config.path_permissions.is_some() {
        ServerConfig::check_permission_context(
            &server_config.bind_location,
            &server_config.transport,
            &server_config.protocol,
        )?;
    }
    crate::sudoku_mask::validate_server(&server_config.protocol, &server_config.transport)?;
    if let ServerProxyConfig::Wireguard(config) = &server_config.protocol {
        if server_config.transport != Transport::Udp
            || server_config.tcp_settings.is_some()
            || server_config.quic_settings.is_some()
        {
            return Err(crate::config::types::wireguard::invalid(
                "WireGuard requires UDP transport without TCP/QUIC socket settings",
            ));
        }
        config.validate_device(&server_config.bind_location, server_config.rules.is_empty())?;
        let ServerProxyConfig::Wireguard(config) = server_config.protocol else {
            unreachable!()
        };
        let peer_client_chain = config
            .peer_client_chain
            .map(|chain| {
                compiler::compile_chain(chain.hops, client_groups, named_pems, global_limits)
            })
            .transpose()?;
        if let Some(chain) = &peer_client_chain
            && !crate::tcp_factory::chain_builder::supports_udp_offline(chain)?
        {
            return Err(crate::config::types::wireguard::invalid(
                "WireGuard peer_client_chain does not support UDP",
            ));
        }
        ConfigSelection::replace_none_or_some_groups(&mut server_config.rules, rule_groups)?;
        if server_config.rules.is_empty() {
            return Err(crate::config::types::wireguard::invalid(
                "WireGuard server requires nonempty explicit rules",
            ));
        }
        let rules = plan_ops::map_some(server_config.rules, &mut |rule| {
            resolve_rule_config(
                rule.unwrap_config(),
                client_groups,
                named_pems,
                global_limits,
            )
        })?;
        let protocol =
            ResolvedServerProxyConfig::Wireguard(Box::new(ResolvedWireguardServerConfig {
                wireguard_name: config.wireguard_name,
                private_key: config.private_key,
                addresses: config.addresses,
                peers: config.peers,
                mtu: config.mtu,
                resource_limits: config.resource_limits,
                bind_interface: config.bind_interface,
                peer_client_chain,
            }));
        return Ok(ResolvedServerConfig {
            name: server_config.name,
            sniff: server_config.sniff,
            bind_location: server_config.bind_location,
            path_permissions: None,
            protocol,
            transport: server_config.transport,
            tcp_settings: server_config.tcp_settings,
            quic_settings: server_config.quic_settings,
            rules,
            dns: resolve_dns_binding(server_config.dns),
        });
    }
    if matches!(
        server_config.bind_location,
        crate::config::BindLocation::Unspecified {}
    ) {
        return Err(crate::config::types::wireguard::invalid(
            "server requires an address or path",
        ));
    }
    crate::config::types::xhttp::validate_server_transport(
        &server_config.protocol,
        &server_config.transport,
    )?;
    if matches!(server_config.protocol, ServerProxyConfig::Xhttp(_))
        && server_config.transport == Transport::Quic
        && server_config.quic_settings.as_ref().is_some_and(|quic| {
            !quic.alpn_protocols.is_unspecified()
                && quic.alpn_protocols.clone().into_vec() != ["h3"]
        })
    {
        return Err(crate::config::types::xhttp::invalid(
            "QUIC XHTTP ALPN must be h3",
        ));
    }
    if server_config.transport == Transport::Udp {
        return Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "UDP listener transport is not supported",
        ));
    }
    // First handle QUIC settings certificates
    if let Some(ref mut quic_settings) = server_config.quic_settings {
        if let ServerProxyConfig::TuicV5 {
            zero_rtt_handshake, ..
        } = &server_config.protocol
        {
            quic_settings
                .key_exchange_groups
                .validate_zero_rtt(*zero_rtt_handshake)?;
        }
        embed_pem_from_map(&mut quic_settings.cert, named_pems);
        embed_pem_from_map(&mut quic_settings.key, named_pems);
        for cert in quic_settings.client_ca_certs.iter_mut() {
            embed_pem_from_map(cert, named_pems);
        }
        validate_server_certificates(
            &quic_settings.cert,
            &quic_settings.key,
            &quic_settings.client_ca_certs,
            quic_settings.certificate_binding.as_ref(),
        )?;
    }
    if server_config.transport != Transport::Tcp && server_config.tcp_settings.is_some() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "TCP transport is not selected but TCP settings specified",
        ));
    }

    if server_config.transport == Transport::Quic {
        match server_config.quic_settings {
            Some(ServerQuicConfig {
                ref mut client_fingerprints,
                ref mut num_endpoints,
                ..
            }) => {
                normalize_fingerprints(client_fingerprints, "Client")?;

                if *num_endpoints == 0 {
                    *num_endpoints = get_num_threads();
                }
            }
            None => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "QUIC transport is selected but QUIC settings not specified",
                ));
            }
        }
    } else if server_config.quic_settings.is_some() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "QUIC transport is not selected but QUIC settings specified",
        ));
    }

    if let crate::config::types::BindLocation::Path(_) = server_config.bind_location
        && server_config.transport != Transport::Tcp
    {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "Unix domain socket support only available for TCP transport",
        ));
    }

    ConfigSelection::replace_none_or_some_groups(&mut server_config.rules, rule_groups)?;

    if server_config.rules.is_empty() {
        server_config.rules = direct_allow_rule();
    }

    let rules = plan_ops::map_some(server_config.rules, &mut |rule| {
        resolve_rule_config(
            rule.unwrap_config(),
            client_groups,
            named_pems,
            global_limits,
        )
    })?;
    let protocol = resolve_server_proxy_config(
        server_config.protocol,
        client_groups,
        rule_groups,
        named_pems,
        global_limits,
        if server_config.transport == Transport::Quic {
            ServerProtocolContext::Quic
        } else {
            ServerProtocolContext::Stream
        },
    )?;
    Ok(ResolvedServerConfig {
        name: server_config.name,
        sniff: server_config.sniff,
        bind_location: server_config.bind_location,
        path_permissions: server_config
            .path_permissions
            .filter(|p| p.user.is_some() || p.group.is_some() || p.mode.is_some())
            .map(crate::config::PathPermissions::resolve)
            .transpose()?,
        protocol,
        transport: server_config.transport,
        tcp_settings: server_config.tcp_settings,
        quic_settings: server_config.quic_settings,
        rules,
        dns: resolve_dns_binding(server_config.dns),
    })
}

pub(super) fn validate_server_certificates(
    cert: &str,
    key: &str,
    ca: &NoneOrSome<String>,
    source: Option<&std::sync::Arc<crate::certificates::Source>>,
) -> std::io::Result<()> {
    crate::rustls_config_util::try_create_server_config_with_source(
        cert.as_bytes(),
        key.as_bytes(),
        ca.iter().map(|pem| pem.as_bytes().to_vec()).collect(),
        &[],
        &[],
        &Default::default(),
        source,
    )
    .map(|_| ())
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum ServerProtocolContext {
    Stream,
    Tls,
    Quic,
}

pub(super) fn validate_server_auth(protocol: &ServerProxyConfig) -> std::io::Result<()> {
    match protocol {
        ServerProxyConfig::Http { username, password } => {
            if username.is_some() || password.is_some() {
                validate_nonempty_secret(password.as_deref().unwrap_or_default(), "HTTP")?;
            }
        }
        ServerProxyConfig::Socks {
            username, password, ..
        }
        | ServerProxyConfig::Mixed {
            username, password, ..
        } => {
            if username.is_none() && password.is_none() {
                return Ok(());
            }

            let username_len = username.as_deref().unwrap_or_default().len();
            let password_len = password.as_deref().unwrap_or_default().len();
            if !(1..=255).contains(&username_len) || !(1..=255).contains(&password_len) {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "SOCKS/mixed server authentication requires a username and password of 1-255 bytes each",
                ));
            }
        }
        ServerProxyConfig::Trojan {
            password,
            shadowsocks,
        } => {
            validate_nonempty_secret(password, "Trojan")?;
            if let Some(ShadowsocksConfig::Legacy { password, .. }) = shadowsocks {
                validate_nonempty_secret(password, "Trojan Shadowsocks")?;
            }
        }
        ServerProxyConfig::Snell { password, .. }
        | ServerProxyConfig::Hysteria2 { password, .. }
        | ServerProxyConfig::TuicV5 { password, .. } => {
            validate_nonempty_secret(password, &protocol.to_string())?;
        }
        ServerProxyConfig::Shadowsocks { config, .. } => {
            if let ShadowsocksConfig::Legacy { password, .. } = config {
                validate_nonempty_secret(password, "Shadowsocks")?;
            }
            config.validate_server_key()?;
        }
        ServerProxyConfig::Anytls { users, .. } => {
            for user in users.iter() {
                validate_nonempty_secret(&user.password, "AnyTLS")?;
            }
        }
        ServerProxyConfig::Naiveproxy { users, .. } => {
            for user in users.iter() {
                validate_nonempty_secret(&user.password, "NaiveProxy")?;
            }
        }
        _ => {}
    }
    Ok(())
}

pub(super) fn validate_server_proxy_scalars(
    server_proxy_config: &mut ServerProxyConfig,
    context: ServerProtocolContext,
) -> std::io::Result<()> {
    validate_server_auth(server_proxy_config)?;
    match server_proxy_config {
        ServerProxyConfig::SudokuMask(config) => {
            config.prepare()?;
        }
        ServerProxyConfig::Wireguard(_) => {
            return Err(crate::config::types::wireguard::invalid(
                "WireGuard requires a top-level server protocol",
            ));
        }
        ServerProxyConfig::Hysteria2 { .. } | ServerProxyConfig::TuicV5 { .. }
            if context != ServerProtocolContext::Quic =>
        {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("{server_proxy_config} requires a top-level QUIC listener"),
            ));
        }
        ServerProxyConfig::Xhttp(config) => {
            config.validate()?;
        }
        ServerProxyConfig::Anytls {
            padding_scheme: Some(lines),
            ..
        } => {
            crate::anytls::PaddingFactory::new(lines.join("\n").as_bytes())
                .map_err(std::io::Error::other)?;
        }
        ServerProxyConfig::Naiveproxy { .. } if context != ServerProtocolContext::Tls => {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "NaiveProxy must be used inside a TLS or Reality protocol. \
                 Configure it as the inner protocol of tls: or reality: targets.",
            ));
        }
        ServerProxyConfig::Trojan { shadowsocks, .. } => {
            if matches!(shadowsocks, Some(ShadowsocksConfig::Aead2022 { .. })) {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "Trojan does not support shadowsocks 2022 ciphers",
                ));
            }
        }
        ServerProxyConfig::Snell { cipher, .. } if cipher.starts_with("2022-blake3-") => {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "Snell does not support shadowsocks 2022 ciphers",
            ));
        }
        _ => (),
    }
    Ok(())
}

pub(super) fn resolve_server_proxy_config(
    mut source: ServerProxyConfig,
    groups: &compiler::Groups,
    rules: &HashMap<String, Vec<RuleConfig>>,
    pems: &HashMap<String, String>,
    limits: GlobalLimits,
    context: ServerProtocolContext,
) -> std::io::Result<ResolvedServerProxyConfig> {
    validate_server_proxy_scalars(&mut source, context)?;
    Ok(match source {
        ServerProxyConfig::Wireguard(_) => {
            unreachable!("nested WireGuard rejected by structure validation")
        }
        ServerProxyConfig::SudokuMask(config) => {
            let protocol = Box::new(resolve_server_proxy_config(
                *config.protocol,
                groups,
                rules,
                pems,
                limits,
                ServerProtocolContext::Stream,
            )?);
            ResolvedServerProxyConfig::SudokuMask(crate::sudoku_mask::SudokuMaskConfig {
                password: config.password,
                ascii: config.ascii,
                custom_table: config.custom_table,
                custom_tables: config.custom_tables,
                padding_min: config.padding_min,
                padding_max: config.padding_max,
                protocol,
            })
        }
        ServerProxyConfig::Xhttp(config) => {
            let protocol = Box::new(resolve_server_proxy_config(
                *config.protocol,
                groups,
                rules,
                pems,
                limits,
                ServerProtocolContext::Stream,
            )?);
            ResolvedServerProxyConfig::Xhttp(ResolvedXhttpServerConfig {
                path: config.path,
                host: config.host,
                matching_headers: config.matching_headers,
                mode: config.mode,
                http_version: config.http_version,
                x_padding_bytes: config.x_padding_bytes,
                sc_max_each_post_bytes: config.sc_max_each_post_bytes,
                sc_max_buffered_posts: config.sc_max_buffered_posts,
                sc_stream_up_server_secs: config.sc_stream_up_server_secs,
                server_max_header_bytes: config.server_max_header_bytes,
                no_sse_header: config.no_sse_header,
                limits: config.limits,
                protocol,
            })
        }
        ServerProxyConfig::Websocket { targets } => {
            let targets = plan_ops::map_one(*targets, &mut |config| {
                crate::websocket::validate_early_data(
                    config.matching_path.as_deref(),
                    config.matching_headers.as_ref(),
                    config.max_early_data,
                    config.early_data_header_name.as_deref(),
                    true,
                )?;
                let protocol = resolve_server_proxy_config(
                    config.protocol,
                    groups,
                    rules,
                    pems,
                    limits,
                    ServerProtocolContext::Stream,
                )?;
                let override_rules =
                    resolve_rules(config.override_rules, groups, rules, pems, limits)?;
                Ok::<_, std::io::Error>(ResolvedWebsocketServerConfig {
                    matching_path: config.matching_path,
                    matching_headers: config.matching_headers,
                    max_early_data: config.max_early_data,
                    early_data_header_name: config.early_data_header_name,
                    protocol,
                    ping_type: config.ping_type,
                    override_rules,
                })
            })?;
            ResolvedServerProxyConfig::Websocket {
                targets: Box::new(targets),
            }
        }
        ServerProxyConfig::Tls {
            tls_targets,
            default_tls_target,
            shadowtls_targets,
            reality_targets,
            tls_buffer_size,
        } => {
            if tls_targets.is_empty()
                && default_tls_target.is_none()
                && shadowtls_targets.is_empty()
                && reality_targets.is_empty()
            {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "TLS server has no entries",
                ));
            }
            let tls_targets: HashMap<_, _> = tls_targets
                .into_iter()
                .map(|(name, config)| {
                    Ok((
                        name,
                        resolve_tls_server(config, groups, rules, pems, limits)?,
                    ))
                })
                .collect::<std::io::Result<_>>()?;
            let default_tls_target = default_tls_target
                .map(|config| {
                    resolve_tls_server(*config, groups, rules, pems, limits).map(Box::new)
                })
                .transpose()?;
            let mut shadow_targets = HashMap::with_capacity(shadowtls_targets.len());
            for (name, config) in shadowtls_targets {
                validate_nonempty_secret(&config.password, "ShadowTLS")?;
                if tls_targets.contains_key(&name) {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        format!(
                            "duplicated SNI hostname between TLS and ShadowTLS targets: {name}"
                        ),
                    ));
                }
                let handshake = match config.handshake {
                    ShadowTlsServerHandshakeConfig::Local(mut local) => {
                        embed_pem_from_map(&mut local.cert, pems);
                        embed_pem_from_map(&mut local.key, pems);
                        for cert in local.client_ca_certs.iter_mut() {
                            embed_pem_from_map(cert, pems);
                        }
                        validate_server_certificates(
                            &local.cert,
                            &local.key,
                            &local.client_ca_certs,
                            None,
                        )?;
                        normalize_fingerprints(&mut local.client_fingerprints, "Client")?;
                        ResolvedShadowTlsServerHandshakeConfig::Local(local)
                    }
                    ShadowTlsServerHandshakeConfig::Remote(remote) => {
                        let chain =
                            compiler::compile_chain(remote.client_chain, groups, pems, limits)?;
                        ResolvedShadowTlsServerHandshakeConfig::Remote(
                            ResolvedShadowTlsRemoteHandshake {
                                address: remote.address,
                                client_chain: chain.hops,
                            },
                        )
                    }
                };
                let protocol = resolve_server_proxy_config(
                    config.protocol,
                    groups,
                    rules,
                    pems,
                    limits,
                    ServerProtocolContext::Stream,
                )?;
                let override_rules =
                    resolve_rules(config.override_rules, groups, rules, pems, limits)?;
                shadow_targets.insert(
                    name,
                    ResolvedShadowTlsServerConfig {
                        password: config.password,
                        handshake,
                        protocol,
                        override_rules,
                    },
                );
            }
            let mut reality = HashMap::with_capacity(reality_targets.len());
            for (name, config) in reality_targets {
                validate_server_vision(config.vision, &config.protocol)?;
                if tls_targets.contains_key(&name) {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        format!("duplicated SNI hostname between TLS and REALITY targets: {name}"),
                    ));
                }
                if shadow_targets.contains_key(&name) {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        format!(
                            "duplicated SNI hostname between ShadowTLS and REALITY targets: {name}"
                        ),
                    ));
                }
                let private_key = validate_reality_private_key(&config.private_key, &name)?;
                let mldsa65_seed = config
                    .mldsa65_seed
                    .map(|seed| {
                        crate::reality::mldsa65_signing_key(&seed)
                            .map(|key| Compiled::new(seed, key))
                    })
                    .transpose()?;
                let short_ids = validate_reality_server_short_ids(config.short_ids, &name)?;
                let dest_client_chain = if config.dest_client_chain.is_empty() {
                    match config.dest_client_chain {
                        NoneOrSome::Unspecified => NoneOrSome::Unspecified,
                        _ => NoneOrSome::None,
                    }
                } else {
                    let chain = compiler::compile_chain(
                        OneOrSome::Some(config.dest_client_chain.into_vec()),
                        groups,
                        pems,
                        limits,
                    )?;
                    NoneOrSome::Some(chain.hops.into_vec())
                };
                let protocol = resolve_server_proxy_config(
                    config.protocol,
                    groups,
                    rules,
                    pems,
                    limits,
                    ServerProtocolContext::Tls,
                )?;
                let override_rules =
                    resolve_rules(config.override_rules, groups, rules, pems, limits)?;
                reality.insert(
                    name,
                    ResolvedRealityServerConfig {
                        mldsa65_seed,
                        private_key: Compiled::new(config.private_key, private_key),
                        short_ids,
                        dest: config.dest,
                        max_time_diff: config.max_time_diff,
                        min_client_version: config.min_client_version,
                        max_client_version: config.max_client_version,
                        cipher_suites: config.cipher_suites,
                        vision: config.vision,
                        protocol,
                        dest_client_chain,
                        override_rules,
                    },
                );
            }
            if let Some(size) = tls_buffer_size
                && size < MIN_TLS_BUFFER_SIZE
            {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    format!("TLS buffer size must be at least {MIN_TLS_BUFFER_SIZE}"),
                ));
            }
            ResolvedServerProxyConfig::Tls {
                tls_targets,
                default_tls_target,
                shadowtls_targets: shadow_targets,
                reality_targets: reality,
                tls_buffer_size,
            }
        }
        ServerProxyConfig::Http { username, password } => {
            ResolvedServerProxyConfig::Http { username, password }
        }
        ServerProxyConfig::Socks {
            username,
            password,
            udp_enabled,
        } => ResolvedServerProxyConfig::Socks {
            username,
            password,
            udp_enabled,
        },
        ServerProxyConfig::Shadowsocks {
            config,
            udp_enabled,
        } => ResolvedServerProxyConfig::Shadowsocks {
            config,
            udp_enabled,
        },
        ServerProxyConfig::Snell {
            cipher,
            password,
            udp_enabled,
        } => ResolvedServerProxyConfig::Snell {
            cipher: Compiled::new(cipher.clone(), cipher.as_str().try_into()?),
            password,
            udp_enabled,
        },
        ServerProxyConfig::Vless {
            user_id,
            decryption,
            _invalid_encryption,
            vision,
            encryption_limits,
            udp_enabled,
            fallback,
        } => {
            let user_id = Compiled::uuid(user_id)?;
            if decryption.is_disabled() {
                if vision || encryption_limits.is_some() {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        "VLESS-level vision and encryption_limits require native decryption; for legacy Vision move vision: true to TLS/REALITY (older versions ignored it on VLESS)",
                    ));
                }
            } else {
                if fallback.is_some() {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        "Native VLESS decryption does not support fallback",
                    ));
                }
                crate::vless::encryption::ServerEncryption::new(
                    decryption.as_str(),
                    encryption_limits.unwrap_or_default(),
                )?;
            }
            ResolvedServerProxyConfig::Vless {
                user_id,
                decryption,
                _invalid_encryption,
                vision,
                encryption_limits,
                udp_enabled,
                fallback,
            }
        }
        ServerProxyConfig::Trojan {
            password,
            shadowsocks,
        } => ResolvedServerProxyConfig::Trojan {
            password,
            shadowsocks,
        },
        ServerProxyConfig::Vmess {
            cipher,
            user_id,
            udp_enabled,
        } => ResolvedServerProxyConfig::Vmess {
            user_id: Compiled::uuid(user_id)?,
            cipher: cipher.try_into()?,
            udp_enabled,
        },
        ServerProxyConfig::Anytls {
            users,
            padding_scheme,
            udp_enabled,
            fallback,
        } => ResolvedServerProxyConfig::Anytls {
            users,
            padding_scheme,
            udp_enabled,
            fallback,
        },
        ServerProxyConfig::PortForward { targets } => {
            ResolvedServerProxyConfig::PortForward { targets }
        }
        ServerProxyConfig::Hysteria2 {
            password,
            udp_enabled,
        } => ResolvedServerProxyConfig::Hysteria2 {
            password,
            udp_enabled,
        },
        ServerProxyConfig::TuicV5 {
            uuid,
            password,
            zero_rtt_handshake,
        } => ResolvedServerProxyConfig::TuicV5 {
            uuid: Compiled::uuid(uuid)?,
            password,
            zero_rtt_handshake,
        },
        ServerProxyConfig::Mixed {
            username,
            password,
            udp_enabled,
        } => ResolvedServerProxyConfig::Mixed {
            username,
            password,
            udp_enabled,
        },
        ServerProxyConfig::Naiveproxy {
            users,
            padding,
            fallback,
            udp_enabled,
        } => ResolvedServerProxyConfig::Naiveproxy {
            users,
            padding,
            fallback,
            udp_enabled,
        },
    })
}

pub(super) fn resolve_tls_server(
    mut config: TlsServerConfig,
    groups: &compiler::Groups,
    rules: &HashMap<String, Vec<RuleConfig>>,
    pems: &HashMap<String, String>,
    limits: GlobalLimits,
) -> std::io::Result<ResolvedTlsServerConfig> {
    config.key_exchange_groups.validate_vision(config.vision)?;
    validate_server_vision(config.vision, &config.protocol)?;
    embed_pem_from_map(&mut config.cert, pems);
    embed_pem_from_map(&mut config.key, pems);
    for cert in config.client_ca_certs.iter_mut() {
        embed_pem_from_map(cert, pems);
    }
    validate_server_certificates(
        &config.cert,
        &config.key,
        &config.client_ca_certs,
        config.certificate_binding.as_ref(),
    )?;
    normalize_fingerprints(&mut config.client_fingerprints, "Client")?;
    let protocol = resolve_server_proxy_config(
        config.protocol,
        groups,
        rules,
        pems,
        limits,
        ServerProtocolContext::Tls,
    )?;
    let override_rules = resolve_rules(config.override_rules, groups, rules, pems, limits)?;
    Ok(ResolvedTlsServerConfig {
        certificate_source: config.certificate_source,
        certificate_binding: config.certificate_binding,
        key_exchange_groups: config.key_exchange_groups,
        cert: config.cert,
        key: config.key,
        alpn_protocols: config.alpn_protocols,
        client_ca_certs: config.client_ca_certs,
        client_fingerprints: config.client_fingerprints,
        vision: config.vision,
        protocol,
        override_rules,
    })
}

/// Validates a TUN configuration.
pub(super) fn resolve_tun_config(
    config: TunConfig,
    client_groups: &compiler::Groups,
    rule_groups: &HashMap<String, Vec<RuleConfig>>,
    named_pems: &HashMap<String, String>,
    global_limits: GlobalLimits,
) -> std::io::Result<ResolvedTunConfig> {
    config.resource_limits.validate()?;
    if config.segmentation_offload == Some(true)
        && (!cfg!(target_os = "linux")
            || config.device_fd.is_some()
            || config.packet_information == Some(true))
    {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "TUN segmentation offload requires a created Linux device without packet information",
        ));
    }
    // Validate ICMP requires TCP
    if !config.tcp_enabled && config.icmp_enabled {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "TUN: TCP must be enabled for ICMP",
        ));
    }

    // Validate that we have either Linux config (device_name/address) or mobile config (device_fd)
    #[cfg(target_os = "linux")]
    {
        if !config.auto_route
            && config.device_fd.is_none()
            && (config.device_name.is_none() || config.address.is_none())
        {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "TUN on Linux requires either 'device_fd' or both 'device_name' and 'address'",
            ));
        }
    }
    #[cfg(target_os = "android")]
    {
        if config.device_fd.is_none() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "TUN on Android requires 'device_fd' from VpnService.Builder.establish()",
            ));
        }
    }
    #[cfg(target_os = "ios")]
    {
        if config.device_fd.is_none() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "TUN on iOS requires 'device_fd' from NEPacketTunnelProvider.packetFlow",
            ));
        }
    }

    let rules = resolve_rules(
        config.rules,
        client_groups,
        rule_groups,
        named_pems,
        global_limits,
    )?;
    Ok(ResolvedTunConfig {
        auto_route: config.auto_route,
        auto_redirect: config.auto_redirect,
        auto_dns: config.auto_dns,
        addresses: config.addresses,
        route_address: config.route_address,
        route_exclude_address: config.route_exclude_address,
        bootstrap_dns: config.bootstrap_dns,
        linux: config.linux,
        dns_hijack: config.dns_hijack,
        name: config.name,
        sniff: config.sniff,
        segmentation_offload: config.segmentation_offload,
        resource_limits: config.resource_limits,
        packet_information: config.packet_information,
        device_name: config.device_name,
        device_fd: config.device_fd,
        address: config.address,
        netmask: config.netmask,
        destination: config.destination,
        mtu: config.mtu,
        tcp_enabled: config.tcp_enabled,
        udp_enabled: config.udp_enabled,
        icmp_enabled: config.icmp_enabled,
        rules,
        dns: resolve_dns_binding(config.dns),
    })
}

pub(super) fn compile_inbounds(
    inputs: &mut Collected,
    group_names: &HashSet<&str>,
) -> std::io::Result<Vec<ResolvedConfig>> {
    let Collected {
        server_configs,
        tun_configs,
        control,
        ntp,
        private_dns,
        client_groups,
        rule_groups,
        named_pems,
        global_limits,
        ..
    } = inputs;
    let mut result = Vec::new();
    for config in server_configs.drain(..) {
        let dns = config.dns.clone();
        let config = resolve_server_config(
            config,
            client_groups,
            rule_groups,
            named_pems,
            *global_limits,
        )?;
        validate_dns_group_ref(&dns, group_names, "server config")?;
        result.push(ResolvedConfig::Server(config));
    }
    for config in tun_configs.drain(..) {
        let dns = config.dns.clone();
        let config = resolve_tun_config(
            config,
            client_groups,
            rule_groups,
            named_pems,
            *global_limits,
        )?;
        validate_dns_group_ref(&dns, group_names, "TUN config")?;
        result.push(ResolvedConfig::TunServer(config));
    }
    crate::desktop::validate_config(&result)?;
    let binds = result
        .iter()
        .filter_map(|config| match config {
            ResolvedConfig::Server(server) => Some((&server.bind_location, "server address")),
            _ => None,
        })
        .chain(
            control
                .listeners
                .iter()
                .map(|listener| (&listener.bind, "clash_api controller")),
        );
    if result
        .iter()
        .any(|config| matches!(config, ResolvedConfig::TunServer(tun) if tun.auto_route))
    {
        for (bind, _) in binds.clone() {
            if let BindLocation::Address(addresses) = bind
                && addresses.iter().any(|address| !address.is_literal())
            {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "managed TUN requires literal listener addresses; native hostname lookup is disabled",
                ));
            }
        }
    }

    if let Some(dns) = private_dns {
        let check = |address: &Address, setting: &str| match address.hostname() {
            Some(host) if !matches!(classify(&dns.policy, host), Ok(None)) => Err(
                crate::rules::invalid(format!("{setting} requires an ordinary name or IP address")),
            ),
            _ => Ok(()),
        };
        if let Some(ntp) = ntp {
            check(ntp.server.address(), "global_settings.ntp.server")?;
        }
        for (bind, setting) in binds {
            if let BindLocation::Address(addresses) = bind {
                for a in addresses.iter() {
                    check(a.address(), setting)?;
                }
            }
        }
    }
    let mut evaluation_work = 0usize;
    for rule in crate::config::resolved_visit::rules(&result) {
        let predicate = rule
            .criteria
            .compiled
            .as_ref()
            .ok_or_else(|| crate::rules::invalid("rule is missing its compiled predicate"))?;
        evaluation_work = evaluation_work.saturating_add(predicate.evaluation_work);
        if evaluation_work > crate::rules::MAX_ENTRIES {
            return Err(crate::rules::invalid(
                "expanded rule evaluation budget exceeded",
            ));
        }
    }
    Ok(result)
}
