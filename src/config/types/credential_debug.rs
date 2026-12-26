use super::*;
use crate::client_proxy_selector::ClientProxySelector;
use crate::resolver::NativeResolver;
use std::sync::Arc;

const PASSWORD: &str = "canary-password";
const UUID: &str = "abababab-abab-4bab-abab-abababababab";
const UUID_BYTES: [u8; 16] = [
    0xab, 0xab, 0xab, 0xab, 0xab, 0xab, 0x4b, 0xab, 0xab, 0xab, 0xab, 0xab, 0xab, 0xab, 0xab, 0xab,
];

fn check(value: &impl std::fmt::Debug, secrets: &[&[u8]]) {
    for output in [format!("{value:?}"), format!("{value:#?}")] {
        let compact = output
            .split_whitespace()
            .collect::<String>()
            .to_ascii_lowercase();
        for bytes in secrets {
            let decimal = bytes
                .iter()
                .map(u8::to_string)
                .collect::<Vec<_>>()
                .join(",");
            let hex = bytes.iter().map(|b| format!("{b:02x}")).collect::<String>();
            let list = bytes
                .iter()
                .map(|b| format!("{b:x}"))
                .collect::<Vec<_>>()
                .join(",");
            for pattern in [decimal, hex, list] {
                assert!(
                    !compact.contains(&pattern),
                    "credential bytes in {}",
                    std::any::type_name_of_val(value)
                );
            }
            if let Ok(text) = std::str::from_utf8(bytes) {
                assert!(
                    !output.contains(text),
                    "credential in {}",
                    std::any::type_name_of_val(value)
                );
            }
        }
    }
}

#[test]
fn credential_records() {
    fn yaml<T: serde::de::DeserializeOwned + std::fmt::Debug>(fields: &str) {
        let value: T = serde_yaml::from_str(&fields.replace("CANARY", PASSWORD)).unwrap();
        check(&value, &[PASSWORD.as_bytes()]);
    }
    yaml::<server::AnyTlsUserConfig>("name: alice\npassword: CANARY");
    yaml::<server::NaiveUserConfig>("username: alice\npassword: CANARY");
    yaml::<server::RealityServerConfig>(
        "private_key: CANARY\nshort_ids: [CANARY]\nmldsa65_seed: CANARY\ndest: example.org:443\nprotocol: {type: socks}",
    );
    yaml::<server::ShadowTlsLocalHandshake>("cert: CANARY\nkey: CANARY");
    yaml::<server::ShadowTlsServerRecord<(), (), ()>>(
        "password: CANARY\nhandshake: null\nprotocol: null",
    );
    yaml::<server::TlsServerRecord<(), ()>>("key: CANARY\ncert: CANARY\nprotocol: null");
    yaml::<client::TlsClientRecord<()>>("key: CANARY\ncert: CANARY\nprotocol: null");
    yaml::<transport::ServerQuicConfig>("key: CANARY\ncert: CANARY");
    yaml::<transport::ClientQuicConfig>("key: CANARY\ncert: CANARY");
    yaml::<server::WebsocketServerRecord<(), ()>>(
        "matching_headers: {Authorization: CANARY}\nprotocol: null",
    );
    yaml::<client::WebsocketClientRecord<()>>(
        "matching_headers: {Authorization: CANARY}\nprotocol: null",
    );
    yaml::<xhttp::XhttpClientRecord<()>>(
        "path: /\nheaders: {Authorization: CANARY}\nprotocol: null",
    );
    yaml::<xhttp::XhttpServerRecord<()>>(
        "path: /\nmatching_headers: {Authorization: CANARY}\nprotocol: null",
    );
    yaml::<quic_client::TuicClientConfig>("uuid: CANARY\npassword: CANARY");
    yaml::<quic_client::Hysteria2ClientConfig>(
        "password: CANARY\nobfs: {type: salamander, password: CANARY}",
    );
    yaml::<ClashApiConfig>("clash_api_address: '127.0.0.1:9090'\nsecret: CANARY");
    yaml::<vless::VlessEncryptionSetting>("CANARY");
    check(&wireguard::WireguardKey([0xab; 32]), &[&[0xab; 32]]);
    check(
        &NamedPem {
            pem: "test".into(),
            source: PemSource::Data(PASSWORD.into()),
        },
        &[PASSWORD.as_bytes()],
    );
}

#[test]
fn protocols() {
    let secrets = &[PASSWORD.as_bytes()];
    let ss_config = || ShadowsocksConfig::from_fields("aes-128-gcm", PASSWORD).unwrap();
    check(
        &ClientProxyConfig::Shadowsocks {
            config: ss_config(),
            udp_enabled: true,
            h2mux: Some(H2MuxConfig::default()),
        },
        secrets,
    );
    check(
        &client::ResolvedClientProxyConfig::Shadowsocks {
            config: ss_config(),
            udp_enabled: true,
            h2mux: Some(H2MuxConfig::default()),
        },
        secrets,
    );
    check(
        &ClientProxyConfig::Trojan {
            password: PASSWORD.into(),
            shadowsocks: None,
            h2mux: None,
        },
        secrets,
    );
    check(
        &client::ResolvedClientProxyConfig::Trojan {
            password: PASSWORD.into(),
            shadowsocks: None,
            h2mux: None,
        },
        secrets,
    );
    check(
        &ServerProxyConfig::Trojan {
            password: PASSWORD.into(),
            shadowsocks: None,
        },
        secrets,
    );
    check(
        &server::ResolvedServerProxyConfig::Trojan {
            password: PASSWORD.into(),
            shadowsocks: None,
        },
        secrets,
    );
}

#[test]
fn basic_and_socks() {
    use crate::{http_handler::*, mixed_handler::MixedTcpServerHandler, socks_handler::*};
    use base64::Engine;
    let auth = Some(("alice".into(), PASSWORD.into()));
    let token = base64::engine::general_purpose::STANDARD.encode(format!("alice:{PASSWORD}"));
    let token_hash = blake3::hash(token.as_bytes());
    let secrets = &[
        PASSWORD.as_bytes(),
        token.as_bytes(),
        &token_hash.as_bytes()[..],
    ];
    check(
        &crate::naiveproxy::NaiveProxyTcpClientHandler::new("alice", PASSWORD, false),
        secrets,
    );
    check(
        &crate::naiveproxy::UserLookup::new(vec![("name".into(), "alice".into(), PASSWORD.into())]),
        secrets,
    );
    let selector = Arc::new(ClientProxySelector::new(vec![]));
    let resolver = Arc::new(NativeResolver::new());
    let ip = "127.0.0.1".parse().unwrap();
    check(
        &HttpTcpClientHandler::new(auth.clone(), None, HttpVersion::H1),
        secrets,
    );
    check(
        &HttpTcpServerHandler::new(auth.clone(), selector.clone(), resolver.clone()),
        secrets,
    );
    check(&SocksTcpClientHandler::new(auth.clone()), secrets);
    check(
        &SocksTcpServerHandler::new(auth.clone(), false, ip, selector.clone(), resolver.clone()),
        secrets,
    );
    check(
        &MixedTcpServerHandler::new(auth, false, ip, selector, resolver),
        secrets,
    );
}

#[test]
fn derived_keys() {
    use crate::{
        anytls::*, shadowsocks::*, snell::snell_handler::*, trojan_handler::TrojanTcpClientHandler,
    };
    use aws_lc_rs::digest::{SHA224, SHA256, digest};
    use md5::{Digest, Md5};
    let key = Md5::digest(PASSWORD.as_bytes());
    let cipher = "aes-128-gcm".parse::<ShadowsocksCipher>().unwrap();
    let hash = digest(&SHA256, PASSWORD.as_bytes());
    let trojan = digest(&SHA224, PASSWORD.as_bytes())
        .as_ref()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<String>();
    let secrets = &[
        PASSWORD.as_bytes(),
        &key[..],
        hash.as_ref(),
        &hash.as_ref()[..8],
        trojan.as_bytes(),
    ];
    let selector = Arc::new(ClientProxySelector::new(vec![]));
    let resolver = Arc::new(NativeResolver::new());
    check(
        &AnyTlsClientHandler::with_options(
            PASSWORD.into(),
            PaddingFactory::default_factory(),
            false,
            PoolOptions::default(),
        ),
        secrets,
    );
    check(
        &ShadowsocksTcpClientHandler::new_aead2022_client(
            cipher,
            &[0xab; 16],
            vec![Box::new([0xcd; 16])],
            false,
        ),
        &[&[0xab; 16], &[0xcd; 16]],
    );
    check(&DefaultKey::new(PASSWORD, 16), secrets);
    check(
        &ShadowsocksTcpClientHandler::new_client(cipher, PASSWORD, false),
        secrets,
    );
    check(&SnellClientHandler::new(cipher, PASSWORD, false), secrets);
    check(
        &SnellServerHandler::new(cipher, PASSWORD, false, selector.clone(), resolver.clone()),
        secrets,
    );
    check(
        &TrojanTcpClientHandler::new_client(
            PASSWORD,
            &Some(ShadowsocksConfig::Legacy {
                cipher,
                password: PASSWORD.into(),
            }),
        ),
        secrets,
    );
    check(
        &AnyTlsServerHandler::new(
            vec![("alice".into(), PASSWORD.into())],
            PaddingFactory::default_factory(),
            resolver,
            selector,
            false,
            None,
        ),
        secrets,
    );
}

#[test]
fn vision_and_reality() {
    use crate::{
        client_proxy_chain::*,
        reality::{RealityClientHandler, RealityServerTarget},
        tls_server_handler::*,
        vless::{
            vless_client_handler::VlessTcpClientHandler,
            vless_server_handler::VlessTcpServerHandler,
        },
    };
    let selector = Arc::new(ClientProxySelector::new(vec![]));
    let secrets = &[
        UUID.as_bytes(),
        &UUID_BYTES,
        &[0xab; 16],
        &[0xcd; 8],
        &[0xef; 32],
    ];
    check(
        &VlessTcpClientHandler::new(UUID, false, None, false).unwrap(),
        secrets,
    );
    check(
        &VlessTcpServerHandler::new(
            UUID,
            false,
            selector.clone(),
            Arc::new(NativeResolver::new()),
            None,
            None,
            false,
        )
        .unwrap(),
        secrets,
    );
    check(
        &crate::tls_client_handler::VisionVlessClientHandler {
            tls: (),
            uuid: Box::new([0xab; 16]),
            udp_enabled: false,
        },
        secrets,
    );
    check(
        &RealityClientHandler::new_vision_vless(
            crate::reality::RealityClientConfig {
                public_key: [1; 32],
                short_id: [0xcd; 8],
                server_name: "example.org".try_into().unwrap(),
                cipher_suites: vec![],
                mldsa65_verify: None,
            },
            Box::new([0xab; 16]),
            false,
        ),
        secrets,
    );
    let inner_protocol = InnerProtocol::VisionVless(VisionVlessConfig {
        user_id: Box::new([0xab; 16]),
        udp_enabled: false,
        fallback: None,
    });
    check(&inner_protocol, secrets);
    let socket =
        crate::tcp_factory::socket_connector_impl::SocketConnectorImpl::new_tcp(None, true);
    let target = RealityServerTarget {
        mldsa65_key: None,
        private_key: [0xef; 32],
        short_ids: vec![[0xcd; 8]],
        dest: crate::address::NetLocation::from_str("example.org:443", None).unwrap(),
        max_time_diff: None,
        min_client_version: None,
        max_client_version: None,
        cipher_suites: vec![],
        effective_selector: selector,
        inner_protocol,
        dest_client_chain: ClientProxyChain::new(
            vec![InitialHopEntry::Direct(Arc::new(socket))],
            vec![],
        ),
    };
    check(&target, secrets);
    check(
        &TlsServerHandler::new(
            Default::default(),
            Some(TlsServerTarget::Reality(target)),
            None,
            Arc::new(NativeResolver::new()),
        ),
        secrets,
    );
}

#[test]
fn vmess() {
    use crate::vmess::{VmessTcpClientHandler, VmessTcpServerHandler};
    use md5::{Digest, Md5};
    let key = Md5::new()
        .chain_update(UUID_BYTES)
        .chain_update(b"c48619fe-8f02-49e0-b9e9-edf763e17e21")
        .finalize();
    let secrets = &[UUID.as_bytes(), &UUID_BYTES, &key[..]];
    check(
        &VmessTcpClientHandler::new("aes-128-gcm", UUID, false).unwrap(),
        secrets,
    );
    check(
        &VmessTcpServerHandler::new(
            "aes-128-gcm",
            UUID,
            false,
            Arc::new(ClientProxySelector::new(vec![])),
            Arc::new(NativeResolver::new()),
        )
        .unwrap(),
        secrets,
    );
}

#[test]
fn wireguard() {
    use base64::{Engine, engine::general_purpose::STANDARD};
    let private = STANDARD.encode([0xab; 32]);
    let shared = STANDARD.encode([0xcd; 32]);
    let public = STANDARD.encode([1; 32]);
    let secrets = &[
        private.as_bytes(),
        shared.as_bytes(),
        &[0xab; 32],
        &[0xcd; 32],
    ];
    let common = format!("private_key: {private}\naddresses: [10.0.0.1/32]");
    let peer = format!("public_key: {public}, pre_shared_key: {shared}, allowed_ips: [0.0.0.0/0]");
    let client: wireguard::WireguardClientRecord<()> = serde_yaml::from_str(&format!(
        "{common}\npublic_key: {public}\npre_shared_key: {shared}"
    ))
    .unwrap();
    let server: wireguard::WireguardServerRecord<()> =
        serde_yaml::from_str(&format!("{common}\npeers: [{{{peer}}}]")).unwrap();
    check(&client, secrets);
    check(&server, secrets);
}

#[test]
fn tls_handlers() {
    use crate::{
        shadow_tls::*, tls_client_handler::TlsClientHandler, trojan_handler::TrojanTcpServerHandler,
    };
    let config = Arc::new(
        rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(rustls::RootCertStore::empty())
        .with_no_client_auth(),
    );
    let name = rustls::pki_types::ServerName::try_from("example.org").unwrap();
    let vision = TlsClientHandler::new_vision_vless(
        config.clone(),
        None,
        name.clone(),
        Box::new([0xab; 16]),
        false,
    );
    let secrets = &[PASSWORD.as_bytes(), &[0xab; 16]];
    check(&vision, secrets);
    check(
        &ShadowTlsClientHandler::new(PASSWORD.into(), config, name, Box::new(vision)),
        secrets,
    );
    let socket =
        crate::tcp_factory::socket_connector_impl::SocketConnectorImpl::new_tcp(None, true);
    let chain = crate::client_proxy_chain::ClientProxyChain::new(
        vec![crate::client_proxy_chain::InitialHopEntry::Direct(
            Arc::new(socket),
        )],
        vec![],
    );
    let handshake = ShadowTlsServerTargetHandshake::new_remote(
        crate::address::NetLocation::from_str("example.org:443", None).unwrap(),
        chain,
    );
    check(
        &ShadowTlsServerTarget::new(
            PASSWORD.into(),
            handshake,
            Box::new(TrojanTcpServerHandler::new_server(
                PASSWORD,
                &None,
                Arc::new(ClientProxySelector::new(vec![])),
                Arc::new(NativeResolver::new()),
            )),
        ),
        secrets,
    );
}

#[test]
fn websocket_header_names() {
    use crate::websocket::{
        EarlyData, WebsocketServerTarget, WebsocketTcpClientHandler, WebsocketTcpServerHandler,
    };
    use base64::Engine;

    let token = base64::engine::general_purpose::STANDARD.encode(format!("alice:{PASSWORD}"));
    let mut headers = rustc_hash::FxHashMap::default();
    headers.insert("Authorization".into(), format!("Basic {token}"));
    headers.insert("X-Private".into(), PASSWORD.into());
    let client = WebsocketTcpClientHandler::new(
        "example.org".into(),
        None,
        Some(headers.clone()),
        WebsocketPingType::Disabled,
        Box::new(crate::socks_handler::SocksTcpClientHandler::new(None)),
    );
    let server = WebsocketTcpServerHandler::new(vec![WebsocketServerTarget {
        matching_path: None,
        matching_headers: Some(headers),
        early_data: EarlyData::default(),
        ping_type: WebsocketPingType::Disabled,
        handler: Box::new(crate::http_handler::HttpTcpServerHandler::new(
            None,
            Arc::new(ClientProxySelector::new(vec![])),
            Arc::new(NativeResolver::new()),
        )),
    }]);
    for handler in [&client as &dyn std::fmt::Debug, &server] {
        check(&handler, &[PASSWORD.as_bytes(), token.as_bytes()]);
        for output in [format!("{handler:?}"), format!("{handler:#?}")] {
            assert!(output.contains("Authorization"));
            assert!(output.contains("X-Private"));
            assert!(!output.contains("Basic "));
        }
    }
}
