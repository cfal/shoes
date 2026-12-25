//! Factory functions for creating TCP client handlers from config.

use std::sync::Arc;

use log::debug;

use crate::address::NetLocation;
use crate::anytls::{AnyTlsClientHandler, PaddingFactory};
use crate::client_proxy_selector::{ClientProxySelector, ConnectAction, ConnectRule};
use crate::config::{
    Compiled, H2MuxConfig, HttpVersion, ResolvedClientProxyConfig, ResolvedRuleActionConfig,
    ResolvedRuleConfig, ResolvedTlsClientConfig, ResolvedWebsocketClientConfig, ShadowsocksConfig,
};
use crate::h2mux::H2MuxClientHandler;
use crate::http_handler::HttpTcpClientHandler;
use crate::naiveproxy::NaiveProxyTcpClientHandler;
use crate::option_util::NoneOrSome;
use crate::port_forward_handler::PortForwardClientHandler;
use crate::reality::RealityClientHandler;
use crate::resolver::Resolver;
use crate::rustls_config_util::try_create_client_config;
use crate::shadow_tls::ShadowTlsClientHandler;
use crate::shadowsocks::ShadowsocksTcpClientHandler;
use crate::snell::snell_handler::SnellClientHandler;
use crate::socks_handler::SocksTcpClientHandler;
use crate::tcp::tcp_handler::TcpClientHandler;
use crate::tcp_factory::chain_builder::try_build_client_chain_group;
use crate::tls_client_handler::TlsClientHandler;
use crate::trojan_handler::TrojanTcpClientHandler;
use crate::vless::vless_client_handler::VlessTcpClientHandler;
use crate::vmess::VmessTcpClientHandler;
use crate::websocket::WebsocketTcpClientHandler;

fn create_auth_credentials(
    username: Option<String>,
    password: Option<String>,
) -> Option<(String, String)> {
    match (&username, &password) {
        (None, None) => None,
        _ => Some((username.unwrap_or_default(), password.unwrap_or_default())),
    }
}

pub fn create_tcp_client_handler(
    client_proxy_config: ResolvedClientProxyConfig,
    hop_location: &NetLocation,
    resolver: Arc<dyn Resolver>,
) -> std::io::Result<Box<dyn TcpClientHandler>> {
    let default_sni_hostname = hop_location.address().hostname().map(str::to_owned);
    create_with_hop_context(
        client_proxy_config,
        hop_location,
        default_sni_hostname,
        resolver,
    )
}

pub(crate) fn tls_verification_name(
    sni: Option<String>,
    hop: &NetLocation,
) -> std::io::Result<rustls::pki_types::ServerName<'static>> {
    let identity = sni.unwrap_or_else(|| hop.address().to_string());
    rustls::pki_types::ServerName::try_from(identity).map_err(std::io::Error::other)
}

struct HopContext<'a> {
    hop_location: &'a NetLocation,
    default_sni_hostname: Option<String>,
    resolver: Arc<dyn Resolver>,
}

struct RealityHandlerArgs {
    public_key: Compiled<[u8; 32]>,
    mldsa65_verify: Option<Compiled<crate::reality::Mldsa65VerifyKey>>,
    short_id: Compiled<[u8; 8]>,
    sni_hostname: Option<String>,
    cipher_suites: NoneOrSome<crate::reality::CipherSuite>,
    vision: bool,
    protocol: Box<ResolvedClientProxyConfig>,
}

pub(crate) fn create_with_hop_context(
    client_proxy_config: ResolvedClientProxyConfig,
    hop_location: &NetLocation,
    default_sni_hostname: Option<String>,
    resolver: Arc<dyn Resolver>,
) -> std::io::Result<Box<dyn TcpClientHandler>> {
    let context = HopContext {
        hop_location,
        default_sni_hostname,
        resolver,
    };
    match client_proxy_config {
        ResolvedClientProxyConfig::Hysteria2(_) | ResolvedClientProxyConfig::Tuic(_) => {
            Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "native QUIC requires an outermost first-hop connector",
            ))
        }
        ResolvedClientProxyConfig::SudokuMask(config) => {
            create_sudoku_mask_handler(config, context)
        }
        ResolvedClientProxyConfig::Xhttp(_) => Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "XHTTP requires a connector-level carrier dialer",
        )),
        ResolvedClientProxyConfig::Wireguard(_) => Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "WireGuard is a network connector and is only supported at hop 0",
        )),
        ResolvedClientProxyConfig::Direct => Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "direct cannot be used as an inner proxy protocol",
        )),
        ResolvedClientProxyConfig::Http {
            username,
            password,
            resolve_hostname,
            http_version,
        } => create_http_handler(username, password, resolve_hostname, http_version, context),
        ResolvedClientProxyConfig::Socks { username, password } => {
            create_socks_handler(username, password)
        }
        ResolvedClientProxyConfig::Shadowsocks {
            config,
            udp_enabled,
        } => create_shadowsocks_handler(config, udp_enabled),
        ResolvedClientProxyConfig::Snell {
            config,
            udp_enabled,
        } => create_snell_handler(config, udp_enabled),
        ResolvedClientProxyConfig::Vless {
            user_id,
            udp_enabled,
            h2mux,
            encryption,
            vision,
            ..
        } => {
            if vision && h2mux.is_some() {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "Native VLESS Vision does not support H2MUX",
                ));
            }
            let encryption = if encryption.is_disabled() {
                None
            } else {
                Some(crate::vless::encryption::ClientEncryption::new(
                    encryption.as_str(),
                )?)
            };
            create_vless_handler(user_id, udp_enabled, h2mux, encryption, vision)
        }
        ResolvedClientProxyConfig::Trojan {
            password,
            shadowsocks,
            h2mux,
        } => create_trojan_handler(password, shadowsocks, h2mux),
        ResolvedClientProxyConfig::Tls(config) => create_tls_handler(config, context),
        ResolvedClientProxyConfig::Reality {
            public_key,
            mldsa65_verify,
            short_id,
            sni_hostname,
            cipher_suites,
            vision,
            protocol,
        } => create_reality_handler(
            RealityHandlerArgs {
                public_key,
                mldsa65_verify,
                short_id,
                sni_hostname,
                cipher_suites,
                vision,
                protocol,
            },
            context,
        ),
        ResolvedClientProxyConfig::ShadowTls {
            password,
            sni_hostname,
            protocol,
        } => create_shadow_tls_handler(password, sni_hostname, *protocol, context),
        ResolvedClientProxyConfig::Vmess {
            cipher,
            user_id,
            udp_enabled,
            h2mux,
        } => create_vmess_handler(cipher, user_id, udp_enabled, h2mux),
        ResolvedClientProxyConfig::Websocket(config) => create_websocket_handler(config, context),
        ResolvedClientProxyConfig::PortForward => Ok(Box::new(PortForwardClientHandler)),
        ResolvedClientProxyConfig::Anytls {
            password,
            udp_enabled,
            padding_scheme,
            idle_session_check_interval_secs,
            idle_session_timeout_secs,
            min_idle_session,
            disable_reuse,
        } => create_anytls_handler(
            password,
            udp_enabled,
            padding_scheme,
            idle_session_check_interval_secs,
            idle_session_timeout_secs,
            min_idle_session,
            disable_reuse,
        ),
        ResolvedClientProxyConfig::Naiveproxy {
            username,
            password,
            padding,
        } => create_naive_handler(username, password, padding),
    }
}

fn create_sudoku_mask_handler(
    config: crate::sudoku_mask::SudokuMaskConfig<ResolvedClientProxyConfig>,
    context: HopContext<'_>,
) -> std::io::Result<Box<dyn TcpClientHandler>> {
    let prepared = config.prepare()?;
    Ok(Box::new(crate::sudoku_mask::handler::ClientHandler {
        config: prepared,
        inner: create_with_hop_context(
            *config.protocol,
            context.hop_location,
            context.default_sni_hostname,
            context.resolver,
        )?,
    }))
}

fn create_http_handler(
    username: Option<String>,
    password: Option<String>,
    resolve_hostname: bool,
    http_version: HttpVersion,
    context: HopContext<'_>,
) -> std::io::Result<Box<dyn TcpClientHandler>> {
    let http_resolver = if resolve_hostname {
        Some(context.resolver)
    } else {
        None
    };
    Ok(Box::new(HttpTcpClientHandler::new(
        create_auth_credentials(username, password),
        http_resolver,
        http_version,
    )))
}

fn create_socks_handler(
    username: Option<String>,
    password: Option<String>,
) -> std::io::Result<Box<dyn TcpClientHandler>> {
    Ok(Box::new(SocksTcpClientHandler::new(
        create_auth_credentials(username, password),
    )))
}

fn create_shadowsocks_handler(
    config: ShadowsocksConfig,
    udp_enabled: bool,
) -> std::io::Result<Box<dyn TcpClientHandler>> {
    let handler: Box<dyn TcpClientHandler> = match config {
        ShadowsocksConfig::Legacy { cipher, password } => Box::new(
            ShadowsocksTcpClientHandler::new_client(cipher, &password, udp_enabled),
        ),
        ShadowsocksConfig::Aead2022 {
            cipher,
            key_bytes,
            identity_keys,
        } => Box::new(ShadowsocksTcpClientHandler::new_aead2022_client(
            cipher,
            &key_bytes,
            identity_keys,
            udp_enabled,
        )),
    };
    Ok(handler)
}

fn create_snell_handler(
    config: ShadowsocksConfig,
    udp_enabled: bool,
) -> std::io::Result<Box<dyn TcpClientHandler>> {
    match config {
        ShadowsocksConfig::Legacy { cipher, password } => Ok(Box::new(SnellClientHandler::new(
            cipher,
            &password,
            udp_enabled,
        ))),
        ShadowsocksConfig::Aead2022 { .. } => {
            panic!(
                "Snell does not support shadowsocks 2022 ciphers (checked during config validation)"
            )
        }
    }
}

fn create_vless_handler(
    user_id: Compiled<[u8; 16]>,
    udp_enabled: bool,
    h2mux: Option<H2MuxConfig>,
    encryption: Option<crate::vless::encryption::ClientEncryption>,
    vision: bool,
) -> std::io::Result<Box<dyn TcpClientHandler>> {
    let handler: Box<dyn TcpClientHandler> = Box::new(VlessTcpClientHandler::from_uuid(
        Box::new(user_id.value),
        udp_enabled,
        encryption,
        vision,
    )?);
    if let Some(config) = h2mux {
        Ok(Box::new(H2MuxClientHandler::new(
            Arc::from(handler),
            config.to_options(),
        )))
    } else {
        Ok(handler)
    }
}

fn create_trojan_handler(
    password: String,
    shadowsocks: Option<ShadowsocksConfig>,
    h2mux: Option<H2MuxConfig>,
) -> std::io::Result<Box<dyn TcpClientHandler>> {
    let handler: Box<dyn TcpClientHandler> =
        Box::new(TrojanTcpClientHandler::new_client(&password, &shadowsocks));
    if let Some(config) = h2mux {
        Ok(Box::new(H2MuxClientHandler::new(
            Arc::from(handler),
            config.to_options(),
        )))
    } else {
        Ok(handler)
    }
}

fn create_tls_handler(
    tls_client_config: ResolvedTlsClientConfig,
    context: HopContext<'_>,
) -> std::io::Result<Box<dyn TcpClientHandler>> {
    let ResolvedTlsClientConfig {
        key_exchange_groups,
        verify,
        server_fingerprints,
        sni_hostname,
        alpn_protocols,
        tls_buffer_size,
        protocol,
        key,
        cert,
        vision,
    } = tls_client_config;
    key_exchange_groups.validate_vision(vision)?;
    crate::config::validate_resolved_client_vision_protocol(vision, &protocol, "TLS")?;

    let sni_hostname = if sni_hostname.is_unspecified() {
        if let Some(ref hostname) = context.default_sni_hostname {
            debug!(
                "Using default sni hostname for TLS client connection: {}",
                hostname
            );
        }
        context.default_sni_hostname
    } else {
        sni_hostname.into_option()
    };

    let key_and_cert_bytes = key.zip(cert).map(|(key, cert)| {
        // Certificates are already embedded as PEM data during config validation
        let cert_bytes = cert.as_bytes().to_vec();
        let key_bytes = key.as_bytes().to_vec();
        (key_bytes, cert_bytes)
    });

    let client_config = Arc::new(try_create_client_config(
        verify,
        server_fingerprints.into_vec(),
        alpn_protocols.into_vec(),
        sni_hostname.is_some(),
        key_and_cert_bytes,
        false,
        &key_exchange_groups,
    )?);

    let server_name = tls_verification_name(sni_hostname, context.hop_location)?;

    if vision {
        let ResolvedClientProxyConfig::Vless {
            user_id,
            udp_enabled,
            ..
        } = protocol.as_ref()
        else {
            unreachable!();
        };
        let user_id_bytes = Box::new(user_id.value);
        Ok(Box::new(TlsClientHandler::new_vision_vless(
            client_config,
            tls_buffer_size,
            server_name,
            user_id_bytes,
            *udp_enabled,
        )))
    } else {
        let handler =
            create_with_hop_context(*protocol, context.hop_location, None, context.resolver)?;
        Ok(Box::new(TlsClientHandler::new(
            client_config,
            tls_buffer_size,
            server_name,
            handler,
        )))
    }
}

fn create_reality_handler(
    args: RealityHandlerArgs,
    context: HopContext<'_>,
) -> std::io::Result<Box<dyn TcpClientHandler>> {
    let RealityHandlerArgs {
        public_key,
        mldsa65_verify,
        short_id,
        sni_hostname,
        cipher_suites,
        vision,
        protocol,
    } = args;
    crate::config::validate_resolved_client_vision_protocol(vision, &protocol, "REALITY")?;
    let public_key_bytes = public_key.value;
    let short_id_bytes = short_id.value;
    let mldsa65_verify = mldsa65_verify.map(|key| key.value);
    let Some(sni_hostname) = sni_hostname.or(context.default_sni_hostname) else {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "REALITY client requires sni_hostname",
        ));
    };
    let server_name = crate::reality::parse_server_name(&sni_hostname)?;
    let cipher_suites = cipher_suites.into_vec();

    if vision {
        let ResolvedClientProxyConfig::Vless {
            user_id,
            udp_enabled,
            ..
        } = protocol.as_ref()
        else {
            unreachable!("Vision requires VLESS (should be validated during config load)")
        };
        let user_id_bytes = Box::new(user_id.value);
        Ok(Box::new(
            RealityClientHandler::new_vision_vless(
                public_key_bytes,
                short_id_bytes,
                server_name,
                cipher_suites,
                user_id_bytes,
                *udp_enabled,
            )
            .with_mldsa65_verify(mldsa65_verify),
        ))
    } else {
        let inner_handler =
            create_with_hop_context(*protocol, context.hop_location, None, context.resolver)?;
        Ok(Box::new(
            RealityClientHandler::new(
                public_key_bytes,
                short_id_bytes,
                server_name,
                cipher_suites,
                inner_handler,
            )
            .with_mldsa65_verify(mldsa65_verify),
        ))
    }
}

fn create_shadow_tls_handler(
    password: String,
    sni_hostname: Option<String>,
    protocol: ResolvedClientProxyConfig,
    context: HopContext<'_>,
) -> std::io::Result<Box<dyn TcpClientHandler>> {
    let sni_hostname = sni_hostname.or(context.default_sni_hostname);
    let enable_sni = sni_hostname.is_some();
    let server_name = match sni_hostname {
        Some(s) => rustls::pki_types::ServerName::try_from(s).map_err(std::io::Error::other)?,
        None => "example.com".try_into().unwrap(),
    };

    // ShadowTLS v3 requires TLS 1.3: the ClientHello session_id carries an HMAC tag, and
    // rustls does not validate its echo for TLS 1.3 ServerHello.
    let client_config = Arc::new(try_create_client_config(
        false,
        Vec::new(),
        Vec::new(),
        enable_sni,
        None,
        true,
        &Default::default(),
    )?);

    let handler = create_with_hop_context(protocol, context.hop_location, None, context.resolver)?;
    Ok(Box::new(ShadowTlsClientHandler::new(
        password,
        client_config,
        server_name,
        handler,
    )))
}

fn create_vmess_handler(
    cipher: crate::config::VmessCipher,
    user_id: Compiled<[u8; 16]>,
    udp_enabled: bool,
    h2mux: Option<H2MuxConfig>,
) -> std::io::Result<Box<dyn TcpClientHandler>> {
    let handler: Box<dyn TcpClientHandler> = Box::new(VmessTcpClientHandler::from_uuid(
        cipher.0.value,
        user_id.value.to_vec(),
        udp_enabled,
    ));
    if let Some(config) = h2mux {
        Ok(Box::new(H2MuxClientHandler::new(
            Arc::from(handler),
            config.to_options(),
        )))
    } else {
        Ok(handler)
    }
}

fn create_websocket_handler(
    websocket_client_config: ResolvedWebsocketClientConfig,
    context: HopContext<'_>,
) -> std::io::Result<Box<dyn TcpClientHandler>> {
    crate::websocket::validate_early_data(
        websocket_client_config.matching_path.as_deref(),
        websocket_client_config.matching_headers.as_ref(),
        websocket_client_config.max_early_data,
        websocket_client_config.early_data_header_name.as_deref(),
        false,
    )?;
    let authority = crate::http2::client::format_authority(context.hop_location);
    let ResolvedWebsocketClientConfig {
        matching_path,
        matching_headers,
        max_early_data,
        early_data_header_name,
        ping_type,
        protocol,
    } = websocket_client_config;

    let handler = create_with_hop_context(*protocol, context.hop_location, None, context.resolver)?;
    Ok(Box::new(
        WebsocketTcpClientHandler::new(
            authority,
            matching_path,
            matching_headers.map(|h| h.into_iter().collect()),
            ping_type,
            handler,
        )
        .with_early_data(max_early_data, early_data_header_name.as_deref()),
    ))
}

fn create_anytls_handler(
    password: String,
    udp_enabled: bool,
    padding_scheme: Option<Vec<String>>,
    idle_session_check_interval_secs: u32,
    idle_session_timeout_secs: u32,
    min_idle_session: usize,
    disable_reuse: bool,
) -> std::io::Result<Box<dyn TcpClientHandler>> {
    let padding = match padding_scheme {
        Some(lines) => {
            let scheme = lines.join("\n");
            Arc::new(PaddingFactory::new(scheme.as_bytes()).map_err(std::io::Error::other)?)
        }
        None => PaddingFactory::default_factory(),
    };
    Ok(Box::new(AnyTlsClientHandler::with_options(
        password,
        padding,
        udp_enabled,
        crate::anytls::PoolOptions {
            idle_session_check_interval_secs,
            idle_session_timeout_secs,
            min_idle_session,
            disable_reuse,
        },
    )))
}

fn create_naive_handler(
    username: String,
    password: String,
    padding: bool,
) -> std::io::Result<Box<dyn TcpClientHandler>> {
    Ok(Box::new(NaiveProxyTcpClientHandler::new(
        &username, &password, padding,
    )))
}

pub fn create_tcp_client_proxy_selector(
    rules: Vec<ResolvedRuleConfig>,
    resolver: Arc<dyn Resolver>,
) -> std::io::Result<ClientProxySelector> {
    let rules = rules
        .into_iter()
        .map(|rule_config| {
            let ResolvedRuleConfig {
                criteria, action, ..
            } = rule_config;
            let connect_action = match action {
                ResolvedRuleActionConfig::Allow {
                    override_address,
                    client_chains,
                } => {
                    let chain_group =
                        try_build_client_chain_group(client_chains, resolver.clone())?
                            .with_description(criteria.description.clone());
                    ConnectAction::new_allow(override_address, chain_group)
                }
                ResolvedRuleActionConfig::Block => ConnectAction::new_block(),
            };
            Ok(ConnectRule::compiled(
                criteria.compiled.ok_or_else(|| {
                    std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        "routing predicates must be compiled during config preparation",
                    )
                })?,
                criteria.no_resolve,
                connect_action,
            ))
        })
        .collect::<std::io::Result<Vec<_>>>()?;
    ClientProxySelector::new(rules).with_fake_dns_context(resolver.fake_dns_context())
}

#[cfg(test)]
pub(crate) fn create_test_selector(
    mut rules: Vec<ResolvedRuleConfig>,
    resolver: Arc<dyn Resolver>,
) -> std::io::Result<ClientProxySelector> {
    for rule in &mut rules {
        rule.compile(&mut crate::rules::Compiler::default())?;
    }
    create_tcp_client_proxy_selector(rules, resolver)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn selector_requires_precompiled_rules() {
        let resolver: Arc<dyn Resolver> = Arc::new(crate::resolver::NativeResolver::new());
        let mut rule = ResolvedRuleConfig::default();
        let error =
            create_tcp_client_proxy_selector(vec![rule.clone()], resolver.clone()).unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput);
        assert_eq!(
            error.to_string(),
            "routing predicates must be compiled during config preparation"
        );
        rule.compile(&mut crate::rules::Compiler::default())
            .unwrap();
        create_tcp_client_proxy_selector(vec![rule], resolver).unwrap();
    }
}
