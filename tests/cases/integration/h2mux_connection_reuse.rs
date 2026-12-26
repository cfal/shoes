//! Counts the TCP connections that the H2MUX client opens to Shoes and sing-box servers.

use futures::future::try_join_all;
use serde_json::{Value, json};
use shoes_test_support::HANG_LIMIT;
use shoes_test_support::certs::generate_test_cert_files;
use shoes_test_support::port_helper::PortHelper;
use shoes_test_support::socks5::{Socks5UdpAssociation, SocksDestination, connect};
use shoes_test_support::test_fixture::{
    SingBoxCapability, generate_reality_keypair, start_shoes_server, start_singbox_server_with,
};
use shoes_test_support::test_servers::{
    start_reality_tls_template, start_tcp_stream_echo_server, start_udp_echo_server,
};
use std::error::Error;
use std::io;
use std::net::Ipv4Addr;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinSet;
use tokio::time::timeout;

const UUID: &str = "a3482e88-686a-4a58-8126-99c9034e4b09";
const PASSWORD: &str = "secret";
const SS_2022_KEY: &str = "AQIDBAUGBwgJCgsMDQ4PEA==";
const SS_2022_SERVER_KEY: &str = "ERITFBUWFxgZGhscHR4fIA==";
const SS_2022_USER_KEY: &str = "ISIjJCUmJygpKissLS4vMA==";

/// Forwards connections to a server port and counts them.
struct Relay {
    port: u16,
    connections: Arc<AtomicUsize>,
    _task: JoinSet<()>,
}

impl Relay {
    async fn start(server: u16) -> io::Result<Self> {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
        let port = listener.local_addr()?.port();
        let connections = Arc::new(AtomicUsize::new(0));
        let count = connections.clone();
        let mut task = JoinSet::new();
        task.spawn(async move {
            let mut relays = JoinSet::new();
            while let Ok((mut client, _)) = listener.accept().await {
                count.fetch_add(1, Ordering::SeqCst);
                relays.spawn(async move {
                    let mut server = TcpStream::connect((Ipv4Addr::LOCALHOST, server)).await?;
                    tokio::io::copy_bidirectional(&mut client, &mut server).await
                });
            }
        });
        Ok(Self {
            port,
            connections,
            _task: task,
        })
    }
}

struct Case {
    name: &'static str,
    /// The server port, client protocol and expected connections of each hop
    hops: Vec<(u16, Value, usize)>,
    streams: usize,
    udp: bool,
}

fn vless(h2mux: Value) -> Value {
    json!({"type": "vless", "user_id": UUID, "h2mux": h2mux})
}

fn vmess(h2mux: Value) -> Value {
    json!({"type": "vmess", "cipher": "aes-128-gcm", "user_id": UUID, "h2mux": h2mux})
}

fn trojan(h2mux: Value) -> Value {
    json!({"type": "trojan", "password": PASSWORD, "h2mux": h2mux})
}

fn ss(cipher: &str, password: &str, h2mux: Value) -> Value {
    json!({"type": "shadowsocks", "cipher": cipher, "password": password, "h2mux": h2mux})
}

fn tls(protocol: Value) -> Value {
    json!({"type": "tls", "verify": false, "sni_hostname": "test.local", "protocol": protocol})
}

fn cases(
    vless_tls: u16,
    vmess_plain: u16,
    trojan_tls: u16,
    ss_legacy: u16,
    ss_2022: u16,
    trojan_udp: bool,
) -> Vec<Case> {
    vec![
        Case {
            name: "VLESS over TLS with the default limits",
            hops: vec![(vless_tls, tls(vless(json!({}))), 4)],
            streams: 16,
            udp: true,
        },
        Case {
            name: "padded VMess on one connection",
            hops: vec![(
                vmess_plain,
                vmess(json!({"max_connections": 1, "padding": true})),
                1,
            )],
            streams: 20,
            udp: true,
        },
        Case {
            name: "Trojan over TLS with a stream limit",
            hops: vec![(trojan_tls, tls(trojan(json!({"max_streams": 8}))), 3)],
            streams: 17,
            udp: trojan_udp,
        },
        Case {
            name: "Shadowsocks with the default limits",
            hops: vec![(ss_legacy, ss("aes-128-gcm", PASSWORD, json!({})), 4)],
            streams: 16,
            udp: true,
        },
        Case {
            name: "Shadowsocks 2022 with padding and a stream limit",
            hops: vec![(
                ss_2022,
                ss(
                    "2022-blake3-aes-128-gcm",
                    SS_2022_KEY,
                    json!({"max_streams": 8, "padding": true}),
                ),
                3,
            )],
            streams: 17,
            udp: true,
        },
        Case {
            name: "a chain that multiplexes at both hops",
            hops: vec![
                (vless_tls, tls(vless(json!({"max_connections": 1}))), 1),
                (
                    vmess_plain,
                    vmess(json!({"max_streams": 8, "padding": true})),
                    2,
                ),
            ],
            streams: 9,
            udp: true,
        },
    ]
}

async fn check(mut ports: PortHelper, cases: Vec<Case>) -> Result<(), Box<dyn Error>> {
    // A reserved port is free until its process binds it, so the relays start between the servers
    // and the reservations for the client. They could take one of those ports otherwise.
    ports.wait_for_all_ports().await?;
    let tcp_echo = start_tcp_stream_echo_server("127.0.0.1", 0).await?;
    let udp_echo = start_udp_echo_server("127.0.0.1", 0).await?;
    let mut relayed = Vec::new();
    for case in cases {
        let mut relays = Vec::new();
        let mut chain = Vec::new();
        for (server, protocol, _) in &case.hops {
            let relay = Relay::start(*server).await?;
            chain.push(json!({
                "address": format!("127.0.0.1:{}", relay.port),
                "protocol": protocol,
            }));
            relays.push(relay);
        }
        relayed.push((case, relays, chain));
    }
    let mut config = Vec::new();
    let mut running = Vec::new();
    for (case, relays, chain) in relayed {
        let (_, socks) = ports.get_localhost_listener_port();
        config.push(json!({
            "address": format!("127.0.0.1:{socks}"),
            "protocol": {"type": "socks", "udp_enabled": true},
            "rules": [{
                "masks": "0.0.0.0/0", "action": "allow", "client_chain": {"chain": chain},
            }],
        }));
        running.push((case, socks, relays));
    }
    let (_client, _config) = start_shoes_server(&json!(config).to_string())?;
    ports.wait_for_all_ports().await?;
    let tcp_echo_addr = tcp_echo.local_addr();

    for (case, socks, relays) in running {
        let name = case.name;
        timeout(HANG_LIMIT, async {
            let open = |index: usize| async move {
                let mut stream = connect(socks, SocksDestination::Ip(tcp_echo_addr)).await?;
                let request = format!("stream {index:06}");
                stream.write_all(request.as_bytes()).await?;
                let mut reply = vec![0; request.len()];
                stream.read_exact(&mut reply).await?;
                assert_eq!(reply, request.as_bytes(), "{name}");
                Ok::<_, io::Error>(stream)
            };
            let check_connections = |step: &str| {
                for ((_, _, expected), relay) in case.hops.iter().zip(&relays) {
                    let opened = relay.connections.load(Ordering::SeqCst);
                    assert_eq!(opened, *expected, "{name}: {step}");
                }
            };

            // Stays open so that UDP and TCP share connections.
            let _association = if case.udp {
                let association = Socks5UdpAssociation::connect("127.0.0.1", socks).await?;
                let reply = association
                    .send_to(udp_echo.local_addr(), b"packet")
                    .await?;
                assert_eq!(reply, b"packet [ECHO]", "{name}");
                // UDP that bypassed the proxy would leave this at zero.
                for relay in &relays {
                    let opened = relay.connections.load(Ordering::SeqCst);
                    assert_eq!(opened, 1, "{name}: UDP before TCP");
                }
                Some(association)
            } else {
                None
            };
            let concurrent = try_join_all((0..case.streams).map(&open)).await?;
            check_connections("concurrent TCP streams");
            drop(concurrent);
            for index in case.streams..case.streams + 5 {
                open(index).await?;
            }
            check_connections("streams after the burst");
            Ok::<(), Box<dyn Error>>(())
        })
        .await
        .unwrap_or_else(|_| panic!("{name}: timed out after {HANG_LIMIT:?}"))?;
    }
    Ok(())
}

#[tokio::test]
async fn shoes_client_shares_connections_to_shoes() -> Result<(), Box<dyn Error>> {
    let (cert, key) = generate_test_cert_files()?;
    let template = start_reality_tls_template().await?;
    let (private_key, public_key) = generate_reality_keypair();
    let vless_server = json!({"type": "vless", "user_id": UUID, "udp_enabled": true});
    let tls_server = |protocol: Value| {
        json!({"type": "tls", "tls_targets": {"test.local": {
            "cert": AsRef::<Path>::as_ref(&cert),
            "key": AsRef::<Path>::as_ref(&key),
            "protocol": protocol,
        }}})
    };
    let mut ports = PortHelper::new();
    let mut config = Vec::new();
    let mut listen = |protocol: Value| {
        let (_, port) = ports.get_localhost_listener_port();
        config.push(json!({"address": format!("127.0.0.1:{port}"), "protocol": protocol}));
        port
    };
    let vless_tls = listen(tls_server(vless_server.clone()));
    let vmess_plain = listen(json!({
        "type": "vmess", "cipher": "aes-128-gcm", "user_id": UUID, "udp_enabled": true,
    }));
    let trojan_tls = listen(tls_server(json!({"type": "trojan", "password": PASSWORD})));
    let ss_legacy = listen(json!({
        "type": "shadowsocks", "cipher": "aes-128-gcm", "password": PASSWORD, "udp_enabled": true,
    }));
    let ss_2022 = listen(json!({
        "type": "shadowsocks", "cipher": "2022-blake3-aes-128-gcm", "password": SS_2022_KEY,
        "udp_enabled": true,
    }));
    let reality = listen(json!({"type": "tls", "reality_targets": {"localhost": {
        "private_key": private_key,
        "short_ids": ["0123456789abcdef"],
        "dest": format!("localhost:{}", template.local_addr().port()),
        "protocol": vless_server,
    }}}));
    let (_server, _config) = start_shoes_server(&json!(config).to_string())?;

    // Shoes' Trojan server has no UDP support.
    let mut cases = cases(
        vless_tls,
        vmess_plain,
        trojan_tls,
        ss_legacy,
        ss_2022,
        false,
    );
    cases.push(Case {
        name: "VLESS over REALITY",
        hops: vec![(
            reality,
            json!({
                "type": "reality",
                "public_key": public_key,
                "short_id": "0123456789abcdef",
                "sni_hostname": "localhost",
                "protocol": vless(json!({"max_connections": 2, "min_streams": 1})),
            }),
            2,
        )],
        streams: 6,
        udp: true,
    });
    check(ports, cases).await
}

#[tokio::test]
async fn shoes_client_shares_connections_to_sing_box() -> Result<(), Box<dyn Error>> {
    let (cert, key) = generate_test_cert_files()?;
    let tls_server = json!({
        "enabled": true,
        "server_name": "test.local",
        "certificate_path": AsRef::<Path>::as_ref(&cert),
        "key_path": AsRef::<Path>::as_ref(&key),
    });
    let mut ports = PortHelper::new();
    let (_, vless_tls) = ports.get_localhost_listener_port();
    let (_, vmess_plain) = ports.get_localhost_listener_port();
    let (_, trojan_tls) = ports.get_localhost_listener_port();
    let (_, ss_legacy) = ports.get_localhost_listener_port();
    let (_, ss_2022) = ports.get_localhost_listener_port();
    let (_, ss_identity) = ports.get_localhost_listener_port();
    let config = json!({
        "log": {"level": "warn"},
        "inbounds": [
            {
                "type": "vless", "listen": "127.0.0.1", "listen_port": vless_tls,
                "users": [{"uuid": UUID}], "tls": tls_server, "multiplex": {"enabled": true},
            },
            {
                "type": "vmess", "listen": "127.0.0.1", "listen_port": vmess_plain,
                "users": [{"uuid": UUID}],
                "multiplex": {"enabled": true, "padding": true},
            },
            {
                "type": "trojan", "listen": "127.0.0.1", "listen_port": trojan_tls,
                "users": [{"password": PASSWORD}], "tls": tls_server,
                "multiplex": {"enabled": true},
            },
            {
                "type": "shadowsocks", "network": "tcp", "listen": "127.0.0.1", "listen_port": ss_legacy,
                "method": "aes-128-gcm", "password": PASSWORD,
                "multiplex": {"enabled": true},
            },
            {
                "type": "shadowsocks", "network": "tcp", "listen": "127.0.0.1", "listen_port": ss_2022,
                "method": "2022-blake3-aes-128-gcm", "password": SS_2022_KEY,
                "multiplex": {"enabled": true, "padding": true},
            },
            {
                "type": "shadowsocks", "network": "tcp", "listen": "127.0.0.1", "listen_port": ss_identity,
                "method": "2022-blake3-aes-128-gcm", "password": SS_2022_SERVER_KEY,
                "users": [{"name": "identity-user", "password": SS_2022_USER_KEY}],
                "multiplex": {"enabled": true},
            },
        ],
        "outbounds": [{"type": "direct"}],
    });
    let (_server, _config) =
        start_singbox_server_with(&config.to_string(), SingBoxCapability::Standard, &[])?;
    let mut cases = cases(vless_tls, vmess_plain, trojan_tls, ss_legacy, ss_2022, true);
    let mut identity_client = ss(
        "2022-blake3-aes-128-gcm",
        &format!("{SS_2022_SERVER_KEY}:{SS_2022_USER_KEY}"),
        json!({"max_connections": 1}),
    );
    // Applies to UDP over TCP only, which H2MUX replaces.
    identity_client["udp_enabled"] = json!(false);
    cases.push(Case {
        name: "Shadowsocks 2022 with an identity chain",
        hops: vec![(ss_identity, identity_client, 1)],
        streams: 12,
        udp: true,
    });
    check(ports, cases).await
}
