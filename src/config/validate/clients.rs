use super::*;

pub(in crate::config) fn source_contains_xhttp(protocol: &ClientProxyConfig) -> bool {
    matches!(protocol, crate::config::ClientProxyConfig::Xhttp(_))
        || protocol
            .layers()
            .is_some_and(|layer| source_contains_xhttp(layer.inner))
}

/// Recursive validation of client proxy config structure (Vision rules, etc.)
pub(super) fn validate_client_proxy_structure(config: &ClientProxyConfig) -> std::io::Result<()> {
    if let ClientProxyConfig::Tls(t) = config {
        t.key_exchange_groups.validate_vision(t.vision)?;
        validate_client_vision_protocol(t.vision, &t.protocol, "TLS")?;
    }
    if let ClientProxyConfig::Reality {
        vision, protocol, ..
    } = config
    {
        validate_client_vision_protocol(*vision, protocol, "Reality")?;
    }
    if let ClientProxyConfig::Xhttp(t) = config {
        t.validate()?;
    }
    if let Some(layer) = config.layers() {
        let inner = layer.inner;
        if inner.is_direct() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "direct cannot be used as an inner proxy protocol",
            ));
        }
        if inner.is_native_quic() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "native QUIC cannot be used as an inner proxy protocol",
            ));
        }
        if inner.is_wireguard() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "WireGuard cannot be used as an inner proxy protocol",
            ));
        }
        validate_client_proxy_structure(inner)?;
    }
    Ok(())
}

pub(in crate::config) fn resolve_client_config(
    mut client_config: ClientConfig,
    carrier: Option<ChainPlan<DraftClient>>,
    named_pems: &HashMap<String, String>,
    global_limits: GlobalLimits,
) -> std::io::Result<ResolvedClientConfig> {
    #[cfg(test)]
    tests::CLIENT_VALIDATIONS.with(|count| count.set(count.get() + 1));
    crate::sudoku_mask::validate_client(&client_config.protocol, &client_config.transport)?;
    client_config.validate_quic_key_exchange(true)?;
    crate::quic_client::validate(&client_config, true)?;
    let mut resolved_carrier = None;
    if let ClientProxyConfig::Wireguard(config) = &mut client_config.protocol {
        if client_config.transport != Transport::Udp
            || client_config.tcp_settings.is_some()
            || client_config.quic_settings.is_some()
        {
            return Err(crate::config::types::wireguard::invalid(
                "WireGuard requires UDP transport without TCP/QUIC socket settings",
            ));
        }
        config.validate_device(
            &client_config.address,
            client_config
                .bind_interface
                .clone()
                .into_option()
                .as_deref(),
        )?;
        if let Some(chain) = carrier {
            let chain = compiler::lower_chain(chain, named_pems, global_limits)?;
            if !crate::tcp_factory::chain_builder::supports_udp_offline(&chain)? {
                return Err(crate::config::types::wireguard::invalid(
                    "WireGuard peer_client_chain does not support UDP",
                ));
            }
            resolved_carrier = Some(chain);
        }
    }
    if client_config.transport != Transport::Tcp && client_config.tcp_settings.is_some() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "TCP transport is not selected but TCP settings specified",
        ));
    }

    if let Some(ref mut quic_config) = client_config.quic_settings {
        if client_config.transport != Transport::Quic {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "QUIC transport is not selected but QUIC settings specified",
            ));
        }

        embed_optional_pem_from_map(&mut quic_config.cert, named_pems);
        embed_optional_pem_from_map(&mut quic_config.key, named_pems);

        let crate::config::types::ClientQuicConfig {
            cert,
            key,
            server_fingerprints,
            ..
        } = quic_config;
        if cert.is_none() != key.is_none() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "Both client cert and key have to be specified, or both have to be omitted",
            ));
        }
        normalize_fingerprints(server_fingerprints, "Server")?;
        validate_client_certificates(cert.as_deref(), key.as_deref())?;
    }

    #[cfg(not(any(target_os = "android", target_os = "fuchsia", target_os = "linux")))]
    if client_config.bind_interface.is_one() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "bind_interface is only available on Android, Fuchsia, or Linux.",
        ));
    }

    validate_client_proxy_structure(&client_config.protocol)?;
    let client_config =
        crate::config::lower::client(client_config, resolved_carrier, Some(named_pems))?;
    if crate::xhttp::connector::contains(&client_config.protocol) {
        crate::xhttp::connector::build_with_limits(
            &client_config,
            std::sync::Arc::new(crate::resolver::NativeResolver::new()),
            global_limits,
        )?;
    }

    Ok(client_config)
}

#[cfg(test)]
pub(super) fn validate_client_proxy_config(
    config: &mut ClientProxyConfig,
    pems: &HashMap<String, String>,
    default_sni: Option<&str>,
) -> std::io::Result<()> {
    crate::config::lower::client_protocol(config.clone(), None, Some(pems), default_sni).map(drop)
}

pub(in crate::config) fn validate_client_layer(
    client_proxy_config: &mut ClientProxyConfig,
    named_pems: &HashMap<String, String>,
    default_sni: Option<&str>,
) -> std::io::Result<()> {
    match client_proxy_config {
        ClientProxyConfig::SudokuMask(config) => {
            config.prepare()?;
        }
        ClientProxyConfig::Shadowsocks { config, .. } => config.validate_keys()?,
        ClientProxyConfig::Snell {
            config: crate::config::types::ShadowsocksConfig::Aead2022 { .. },
            ..
        } => {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "Snell does not support shadowsocks 2022 ciphers",
            ));
        }
        ClientProxyConfig::Tls(tls_config) => {
            let sni = match &tls_config.sni_hostname {
                NoneOrOne::Unspecified => default_sni,
                NoneOrOne::None => None,
                NoneOrOne::One(sni) => Some(sni.as_str()),
            };
            if let Some(sni) = sni {
                validate_sni(sni)?;
            }
            embed_optional_pem_from_map(&mut tls_config.cert, named_pems);
            embed_optional_pem_from_map(&mut tls_config.key, named_pems);

            if tls_config.cert.is_none() != tls_config.key.is_none() {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "Both client cert and key have to be specified, or both have to be omitted",
                ));
            }
            normalize_fingerprints(&mut tls_config.server_fingerprints, "Server")?;
            validate_client_certificates(tls_config.cert.as_deref(), tls_config.key.as_deref())?;
        }

        ClientProxyConfig::ShadowTls { sni_hostname, .. } => {
            if let Some(sni) = sni_hostname.as_deref().or(default_sni) {
                validate_sni(sni)?;
            }
        }

        ClientProxyConfig::Websocket(ws_config) => {
            crate::websocket::validate_early_data(
                ws_config.matching_path.as_deref(),
                ws_config.matching_headers.as_ref(),
                ws_config.max_early_data,
                ws_config.early_data_header_name.as_deref(),
                false,
            )?;
        }

        ClientProxyConfig::Xhttp(config) => {
            config.validate()?;
        }

        ClientProxyConfig::Anytls {
            padding_scheme: Some(lines),
            ..
        } => {
            crate::anytls::PaddingFactory::new(lines.join("\n").as_bytes())
                .map_err(std::io::Error::other)?;
        }

        ClientProxyConfig::Reality { .. }
        | ClientProxyConfig::Vless { .. }
        | ClientProxyConfig::Vmess { .. }
        | ClientProxyConfig::Direct {}
        | ClientProxyConfig::Wireguard(_)
        | ClientProxyConfig::Hysteria2(_)
        | ClientProxyConfig::Tuic(_)
        | ClientProxyConfig::Http { .. }
        | ClientProxyConfig::Socks { .. }
        | ClientProxyConfig::Trojan { .. }
        | ClientProxyConfig::Snell { .. }
        | ClientProxyConfig::PortForward {}
        | ClientProxyConfig::Anytls { .. }
        | ClientProxyConfig::Naiveproxy { .. } => {}
    }
    Ok(())
}

pub(super) fn validate_client_certificates(
    cert: Option<&str>,
    key: Option<&str>,
) -> std::io::Result<()> {
    if let (Some(cert), Some(key)) = (cert, key) {
        crate::rustls_config_util::try_create_client_config(
            false,
            vec![],
            vec![],
            true,
            Some((key.as_bytes().to_vec(), cert.as_bytes().to_vec())),
            false,
            &Default::default(),
        )?;
    }
    Ok(())
}
