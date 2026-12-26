/// Integration tests for Shadowsocks Client UDP-over-TCP (UoT) support
///
/// These tests verify shoes acting as a Shadowsocks CLIENT with UDP support,
/// which is the newly implemented functionality. The tests cover:
///
/// 1. Shoes as Shadowsocks client connecting to external SS server with UoT
/// 2. Cross-protocol UDP: VLESS server (SessionBased) -> SS client (MultiDirectional)
/// 3. UDP disabled scenarios on client side
/// 4. Various chain configurations with UDP
use shoes_test_support as common;

use common::port_helper::PortHelper;
use common::socks5::Socks5UdpAssociation;
use common::test_fixture::{
    ShadowsocksCipher, start_shoes_server, start_singbox_server as start_singbox_ss_server,
};
use common::test_servers::start_udp_echo_server;

use std::net::SocketAddr;
use std::time::Duration;

// SHOES AS SHADOWSOCKS CLIENT TESTS

type UdpResult = Result<(), Box<dyn std::error::Error>>;

/// Starts sing-box SOCKS5 with UDP-over-TCP, the shoes Shadowsocks server and its
/// Shadowsocks client, a final sing-box Shadowsocks server and a UDP echo server. The first
/// hop is AES-256-GCM with UoT version 1. Hands the association and the echo address to the test.
async fn run_ss_client_udp(
    password_hop1: &str,
    password_hop2: &str,
    outbound_cipher: ShadowsocksCipher,
    outbound_udp: bool,
    log_level: &str,
    run: impl AsyncFnOnce(Socks5UdpAssociation, SocketAddr) -> UdpResult,
) -> UdpResult {
    let mut port_helper = PortHelper::new();
    let (singbox_socks_ip, singbox_socks_port) = port_helper.get_listener_port();
    let (shoes_ss_ip, shoes_ss_port) = port_helper.get_listener_port();
    let (singbox_ss_ip, singbox_ss_port) = port_helper.get_listener_port();
    let (udp_echo_ip, udp_echo_port) = port_helper.get_port();

    eprintln!(
        "[TEST] shoes SS client: SOCKS={}, shoes SS={}, sing-box SS={}, echo={}",
        singbox_socks_port, shoes_ss_port, singbox_ss_port, udp_echo_port
    );

    // Start UDP echo server
    let _echo_server = start_udp_echo_server(&udp_echo_ip, udp_echo_port).await?;

    // Start sing-box as final Shadowsocks SERVER
    let singbox_ss_config = format!(
        r#"{{
  "log": {{ "level": "{}" }},
  "inbounds": [{{
    "type": "shadowsocks",
    "tag": "ss-in",
    "listen": "{}",
    "listen_port": {},
    "method": "{}",
    "password": "{}"
  }}],
  "outbounds": [{{ "type": "direct", "tag": "direct" }}],
  "route": {{ "final": "direct" }}
}}"#,
        log_level,
        singbox_ss_ip,
        singbox_ss_port,
        outbound_cipher.as_str(),
        password_hop2
    );
    let (_singbox_ss_guard, _singbox_ss_cfg) = start_singbox_ss_server(&singbox_ss_config)?;

    // Start shoes with SS server that chains to SS client
    let shoes_config = format!(
        r#"
- address: "{}:{}"
  protocol:
    type: shadowsocks
    cipher: aes-256-gcm
    password: "{}"
    udp_enabled: true
  rules:
    - mask: 0.0.0.0/0
      action: allow
      client_chain:
        address: "{}:{}"
        protocol:
          type: shadowsocks
          cipher: {}
          password: "{}"
          udp_enabled: {}
"#,
        shoes_ss_ip,
        shoes_ss_port,
        password_hop1,
        singbox_ss_ip,
        singbox_ss_port,
        outbound_cipher.as_str(),
        password_hop2,
        outbound_udp
    );
    let (_shoes_guard, _shoes_cfg) = start_shoes_server(&shoes_config)?;

    // Start sing-box as SOCKS5 entry point with SS client (UoT enabled)
    let singbox_socks_config = format!(
        r#"{{
  "log": {{ "level": "{}" }},
  "inbounds": [{{
    "type": "socks",
    "tag": "socks-in",
    "listen": "{}",
    "listen_port": {}
  }}],
  "outbounds": [{{
    "type": "shadowsocks",
    "tag": "ss-out",
    "server": "{}",
    "server_port": {},
    "method": "aes-256-gcm",
    "password": "{}",
    "udp_over_tcp": {{ "enabled": true, "version": 1 }}
  }}],
  "route": {{ "final": "ss-out" }}
}}"#,
        log_level, singbox_socks_ip, singbox_socks_port, shoes_ss_ip, shoes_ss_port, password_hop1
    );
    let (_singbox_socks_guard, _singbox_socks_cfg) =
        start_singbox_ss_server(&singbox_socks_config)?;

    // Wait for servers to start
    port_helper.wait_for_all_ports().await?;

    let association = Socks5UdpAssociation::connect(&singbox_socks_ip, singbox_socks_port).await?;
    let target: SocketAddr = format!("{udp_echo_ip}:{udp_echo_port}").parse()?;
    run(association, target).await
}

/// Test: Shoes SS server + SS client chain with UDP support
///
/// This tests the newly implemented client UDP support in ShadowsocksTcpClientHandler.
#[tokio::test]
async fn test_shoes_ss_client_uot_v1() -> Result<(), Box<dyn std::error::Error>> {
    run_ss_client_udp(
        "password-first-hop",
        "password-second-hop",
        ShadowsocksCipher::Aes256Gcm,
        true,
        "debug",
        async |association, target| {
            let response = association
                .send_to(target, b"Hello from shoes SS client!")
                .await?;

            assert_eq!(response, b"Hello from shoes SS client! [ECHO]");

            eprintln!("[TEST] shoes SS client UoT V1 test passed!");
            Ok(())
        },
    )
    .await
}

/// Test: Shoes SS server + SS client chain with udp_enabled: false on client - should reject UoT
///
/// When shoes SS client has udp_enabled: false, it should reject UoT connections.
#[tokio::test]
async fn test_shoes_ss_client_udp_disabled() -> Result<(), Box<dyn std::error::Error>> {
    run_ss_client_udp(
        "password-first-hop",
        "password-second-hop",
        ShadowsocksCipher::Aes256Gcm,
        false,
        "info",
        async |association, target| {
            let error = association
                .send_to_with_timeout(
                    common::socks5::SocksDestination::Ip(target),
                    b"must not arrive",
                    Duration::from_secs(2),
                )
                .await
                .unwrap_err();
            assert_eq!(error.kind(), std::io::ErrorKind::TimedOut);
            Ok(())
        },
    )
    .await
}

/// Test: Shoes SS server + SS client chain with multiple UDP packets
#[tokio::test]
async fn test_shoes_ss_client_multiple_packets() -> Result<(), Box<dyn std::error::Error>> {
    run_ss_client_udp(
        "password-first-hop",
        "password-second-hop",
        ShadowsocksCipher::Aes256Gcm,
        true,
        "info",
        async |association, target| {
            // Send multiple packets
            for i in 0..5 {
                let msg = format!("Packet #{} from shoes client", i);
                let response = association.send_to(target, msg.as_bytes()).await?;
                assert_eq!(response, format!("{msg} [ECHO]").into_bytes());
                eprintln!("[TEST] Packet {} OK", i);
            }

            eprintln!("[TEST] Multiple packets test passed!");
            Ok(())
        },
    )
    .await
}

/// Test: Shoes SS server + SS client chain with chacha20-ietf-poly1305 cipher
#[tokio::test]
async fn test_shoes_ss_client_chacha20() -> Result<(), Box<dyn std::error::Error>> {
    run_ss_client_udp(
        "password-chacha20-hop1",
        "password-chacha20-hop2",
        ShadowsocksCipher::ChaCha20IetfPoly1305,
        true,
        "info",
        async |association, target| {
            let response = association.send_to(target, b"ChaCha20 test!").await?;
            assert_eq!(response, b"ChaCha20 test! [ECHO]");
            eprintln!("[TEST] ChaCha20 test passed!");
            Ok(())
        },
    )
    .await
}

/// Test: Shoes SS server + SS client chain with 2022-blake3-aes-256-gcm cipher
#[tokio::test]
async fn test_shoes_ss_client_2022_blake3() -> Result<(), Box<dyn std::error::Error>> {
    // 32-byte keys for 2022-blake3-aes-256-gcm, the second one base64 encoded
    run_ss_client_udp(
        "test-blake3-password-hop1-xxxxx",
        "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
        ShadowsocksCipher::Blake3Aes256Gcm,
        true,
        "info",
        async |association, target| {
            let response = association.send_to(target, b"2022-blake3 test!").await?;
            assert_eq!(response, b"2022-blake3 test! [ECHO]");
            eprintln!("[TEST] 2022-blake3 test passed!");
            Ok(())
        },
    )
    .await
}
// UNIT TESTS FOR CONFIG AND HANDLER
