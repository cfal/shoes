use super::*;

pub(in crate::config) fn source_contains_xhttp(protocol: &ClientProxyConfig) -> bool {
    matches!(protocol, crate::config::ClientProxyConfig::Xhttp(_))
        || protocol.inner().is_some_and(source_contains_xhttp)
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
    if let Some(inner) = config.inner() {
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
        if matches!(inner, ClientProxyConfig::Masque(_)) {
            return Err(crate::config::composition::invalid(
                "MASQUE cannot be used as an inner proxy protocol",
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
    if let ClientProxyConfig::Masque(config) = &mut client_config.protocol {
        use crate::config::composition::invalid;
        if !cfg!(unix) {
            return Err(invalid("MASQUE requires Unix"));
        }
        if client_config.transport != config.network.transport()
            || client_config.tcp_settings.is_some()
            || client_config.quic_settings.is_some()
        {
            return Err(invalid(
                "MASQUE requires UDP for HTTP/3 or TCP for HTTP/2 without TCP/QUIC settings",
            ));
        }
        if let crate::option_util::NoneOrOne::One(name) = &client_config.bind_interface
            && (name.is_empty() || name.contains('\0'))
        {
            return Err(invalid("invalid MASQUE bind_interface"));
        }
        if config.peer_client_chain.is_some() && client_config.bind_interface.is_one() {
            return Err(invalid(
                "set bind_interface on the MASQUE peer_client_chain instead",
            ));
        }
        let endpoint = &client_config.address;
        if endpoint.port() == 0
            || match endpoint.address().hostname() {
                Some(host) => crate::dns::canonical_hostname(host).is_none(),
                None => endpoint
                    .to_socket_addr_nonblocking()
                    .is_none_or(|a| a.ip().is_unspecified() || a.ip().is_multicast()),
            }
        {
            return Err(invalid(
                "MASQUE address requires a hostname or unicast IP and nonzero port",
            ));
        }
        if config.sni().is_empty() && config.sni.is_none() {
            config.sni = Some(endpoint.address().to_string());
        }
        if rustls::pki_types::ServerName::try_from(config.sni()).is_err() {
            return Err(invalid("invalid MASQUE sni"));
        }
        if config.cert.is_some() != config.key.is_some()
            || (config.key.is_some() && config.private_key.is_some())
        {
            return Err(invalid(
                "MASQUE cert and key must be paired and cannot be used with private_key",
            ));
        }
        if config.username.is_some() != config.password.is_some()
            || (config.username.is_some() && config.bearer_token.is_some())
        {
            return Err(invalid(
                "MASQUE requires username and password together or bearer_token",
            ));
        }
        if config.connection_rotation_secs == Some(0) {
            return Err(invalid("MASQUE connection_rotation_secs must be positive"));
        }
        if config.network.transport() == Transport::Tcp
            && (config.congestion_controller.is_some() || config.cwnd.is_some())
        {
            return Err(invalid(
                "MASQUE congestion_controller and cwnd require HTTP/3",
            ));
        }
        if config.network.is_ip_tunnel() {
            config.connect_uri()?;
        } else if config.network == crate::config::MasqueNetwork::H3L4Proxy && config.uri.is_some()
        {
            return Err(invalid("h3-l4proxy does not use uri"));
        }
        if config.handshake_timeout_secs == 0 {
            return Err(invalid("MASQUE handshake_timeout_secs must be positive"));
        }
        if config.cwnd.is_some_and(|n| !(2..=1024).contains(&n)) {
            return Err(invalid("MASQUE cwnd must be between 2 and 1024 packets"));
        }
        if !config.network.is_ip_tunnel() {
            if config.addresses.is_some()
                || config.dns.is_some()
                || config.mtu.is_some()
                || config.resource_limits.is_some()
            {
                return Err(invalid(
                    "MASQUE addresses, dns, mtu and resource_limits require an IP tunnel",
                ));
            }
        } else {
            let limits = crate::config::types::wireguard::device_limits(
                &config.resource_limits.take().unwrap_or_default(),
            );
            limits.validate()?;
            config.resource_limits = Some(limits);
            let addresses = config.addresses();
            if let Some(servers) = &config.dns
                && (servers
                    .iter()
                    .any(|ip| ip.is_unspecified() || ip.is_multicast())
                    || servers.is_empty()
                    || (!addresses.is_empty()
                        && !servers
                            .iter()
                            .any(|ip| addresses.iter().any(|a| a.is_ipv4() == ip.is_ipv4()))))
            {
                return Err(invalid(
                    "MASQUE dns requires unicast IPs including at least one reachable address family",
                ));
            }
            if (addresses.is_empty() && (config.is_warp() || config.addresses.is_some()))
                || addresses.iter().enumerate().any(|(i, ip)| {
                    ip.is_unspecified()
                        || ip.is_multicast()
                        || ip.is_loopback()
                        || addresses[..i]
                            .iter()
                            .any(|other| other.is_ipv4() == ip.is_ipv4())
                })
            {
                return Err(invalid(
                    "MASQUE requires one assigned IPv4 and/or IPv6 address",
                ));
            }
            let max_mtu = if config.network == crate::config::MasqueNetwork::H2 {
                1500
            } else {
                1400
            };
            if !(1280..=max_mtu).contains(&config.mtu()) {
                return Err(invalid(format!(
                    "MASQUE mtu must be between 1280 and {max_mtu}"
                )));
            }
        }
        for pem in config
            .peer_public_key
            .iter_mut()
            .chain(config.cert.iter_mut())
            .chain(config.key.iter_mut())
            .chain(config.ca_certs.iter_mut())
        {
            if let Some(data) = named_pems.get(pem) {
                *pem = data.clone();
            }
        }
        normalize_fingerprints(&mut config.server_fingerprints, "Server")?;
        #[cfg(unix)]
        crate::masque::validate_config(config)?;
    }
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
    }
    if let Some(chain) = carrier {
        let chain = compiler::lower_chain(chain, named_pems, global_limits)?;
        if client_config.transport == Transport::Udp
            && !crate::tcp_factory::chain_builder::supports_udp_offline(&chain)?
        {
            let protocol = if client_config.protocol.is_wireguard() {
                "WireGuard"
            } else {
                "MASQUE"
            };
            return Err(crate::config::composition::invalid(format!(
                "{protocol} peer_client_chain does not support UDP"
            )));
        }
        resolved_carrier = Some(chain);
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

        validate_client_certificates(
            &mut quic_config.cert,
            &mut quic_config.key,
            &mut quic_config.server_fingerprints,
            named_pems,
        )?;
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
            validate_client_certificates(
                &mut tls_config.cert,
                &mut tls_config.key,
                &mut tls_config.server_fingerprints,
                named_pems,
            )?;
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

        ClientProxyConfig::Anytls {
            padding_scheme: Some(lines),
            ..
        } => {
            crate::anytls::PaddingFactory::new(lines.join("\n").as_bytes())
                .map_err(std::io::Error::other)?;
        }

        ClientProxyConfig::Vless {
            h2mux: Some(h2mux), ..
        }
        | ClientProxyConfig::Vmess {
            h2mux: Some(h2mux), ..
        }
        | ClientProxyConfig::Trojan {
            h2mux: Some(h2mux), ..
        } => {
            h2mux.reuse_limits()?;
        }

        ClientProxyConfig::Xhttp(_)
        | ClientProxyConfig::Reality { .. }
        | ClientProxyConfig::Vless { .. }
        | ClientProxyConfig::Vmess { .. }
        | ClientProxyConfig::Direct {}
        | ClientProxyConfig::Masque(_)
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

fn validate_client_certificates(
    cert: &mut Option<String>,
    key: &mut Option<String>,
    server_fingerprints: &mut NoneOrSome<String>,
    named_pems: &HashMap<String, String>,
) -> std::io::Result<()> {
    embed_optional_pem_from_map(cert, named_pems);
    embed_optional_pem_from_map(key, named_pems);
    if cert.is_none() != key.is_none() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "Both client cert and key have to be specified, or both have to be omitted",
        ));
    }
    normalize_fingerprints(server_fingerprints, "Server")?;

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

#[cfg(all(test, unix))]
mod masque_client_tests {
    use super::*;
    use serde_json::{Value, json};

    fn compile(
        mut protocol: Value,
        pems: &HashMap<String, String>,
    ) -> std::io::Result<ResolvedClientConfig> {
        protocol["type"] = json!("masque");
        let source =
            serde_json::from_value(json!({"address":"edge.test:443", "protocol":protocol}))
                .unwrap();
        crate::config::compiler::compile_client(
            source,
            &Default::default(),
            pems,
            Default::default(),
        )
    }

    #[test]
    fn generic_defaults_and_named_identity() {
        let identity = rcgen::generate_simple_self_signed(vec!["edge.test".into()]).unwrap();
        let pems = HashMap::from([
            ("cert".into(), identity.cert.pem()),
            ("key".into(), identity.signing_key.serialize_pem()),
        ]);
        let result = compile(
            json!({"network":"h2","ca_certs":"cert","cert":"cert","key":"key",
            "username":"test","password":"secret","keepalive_secs":0,"dns":["1.1.1.1"]}),
            &pems,
        )
        .unwrap();
        let ResolvedClientProxyConfig::Masque(c) = result.protocol else {
            panic!()
        };
        assert!(c.verify && !c.is_warp() && c.include_context_id());
        assert_eq!(c.sni(), "edge.test");
        assert_eq!(
            c.connect_uri().unwrap(),
            "https://edge.test/.well-known/masque/ip/*/*/"
        );
        assert_eq!(c.keepalive(), None);
        assert_eq!(c.cert.as_deref(), Some(pems["cert"].as_str()));
        assert_eq!(c.key.as_deref(), Some(pems["key"].as_str()));
        assert_eq!(c.ca_certs.iter().next(), Some(&pems["cert"]));
        assert!(!format!("{c:?}").contains("secret"));
        let result = compile(
            json!({"network":"h2", "uri":"https://proxy.test/ip/{target}/{ipproto}/?key=1"}),
            &pems,
        )
        .unwrap();
        let ResolvedClientProxyConfig::Masque(c) = result.protocol else {
            panic!()
        };
        assert_eq!(c.connect_uri().unwrap(), "https://proxy.test/ip/*/*/?key=1");
    }

    #[test]
    fn rejects_ambiguous_credentials_and_invalid_headers() {
        for value in [
            json!({"username":"test"}),
            json!({"password":"p"}),
            json!({"username":"test","password":"p","bearer_token":"t"}),
            json!({"cert":"cert"}),
            json!({"key":"key"}),
            json!({"private_key":"key","cert":"cert","key":"key"}),
            json!({"bearer_token":"token\r\nspoof: 1"}),
            json!({"headers":{"x-invalid":"bad\nvalue"}}),
            json!({"server_fingerprints":"not-hex"}),
            json!({"protocol_mode":"cf-connect-ip"}),
        ] {
            assert!(compile(value, &Default::default()).is_err());
        }
        for name in [
            ":method",
            "Proxy-Authorization",
            "capsule-protocol",
            "connection",
            "host",
            "transfer-encoding",
            "upgrade",
            "bad name",
        ] {
            assert!(compile(json!({"headers":{(name):"bad"}}), &Default::default()).is_err());
        }
    }

    #[test]
    fn proxy_network_transport_and_fields() {
        for network in [
            "connect-udp",
            "h2-connect-udp",
            "connect-tcp",
            "h2-connect-tcp",
            "h3-proxy",
            "h2-proxy",
        ] {
            let compile_proxy = |mut fields: Value| {
                fields["network"] = json!(network);
                compile(fields, &Default::default())
            };
            let h2 = network.starts_with("h2-");
            let resolved = compile_proxy(json!({})).unwrap();
            assert_eq!(
                resolved.transport,
                if h2 { Transport::Tcp } else { Transport::Udp }
            );
            for fields in [
                json!({"addresses":["192.0.2.1"]}),
                json!({"dns":["192.0.2.2"]}),
                json!({"mtu":1280}),
                json!({"resource_limits":{}}),
            ] {
                assert!(compile_proxy(fields).is_err(), "{network}");
            }
            for fields in [json!({"congestion_controller":"cubic"}), json!({"cwnd":10})] {
                assert_eq!(compile_proxy(fields).is_err(), h2, "{network}");
            }
            let template = "https://proxy.test:8443/t/{target_host}?port={target_port}";
            compile_proxy(json!({"uri":template})).unwrap();
            assert_eq!(
                compile_proxy(json!({"uri":"https://proxy.test:8443"})).is_ok(),
                network.ends_with("-proxy")
            );
            for uri in [
                "http://proxy.test/{target_host}/{target_port}",
                "https://proxy.test/{target_host}",
                "https://proxy.test/{target_host}/{target_port}/{unknown}",
                "https://{target_host}.test/{target_host}/{target_port}",
                "https://user@proxy.test/{target_host}/{target_port}",
                "https://proxy.test/{target_host}/{target_port}#frag",
                "https://proxy.test/%XX/{target_host}/{target_port}",
                "https://proxy.test/{target_host}/{target_port",
            ] {
                assert!(
                    compile_proxy(json!({"uri":uri})).is_err(),
                    "{network}: {uri}"
                );
            }
        }
    }
}
