//! Runs sing-box's H2MUX client against Shoes servers.

use super::connection_relay::Relay;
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
    start_reality_tls_template, start_tcp_eof_echo_server, start_tcp_stream_echo_server,
    start_udp_echo_server, start_udp_echo_server_with_suffix,
};
use std::error::Error;
use std::io;
use std::path::Path;
use std::sync::atomic::Ordering;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::oneshot;
use tokio::time::timeout;

const TEST_UUID: &str = "a3482e88-686a-4a58-8126-99c9034e4b09";
const PASSWORD: &str = "secret";

async fn echo_round_trip(stream: &mut TcpStream, payload: &[u8]) -> io::Result<()> {
    stream.write_all(payload).await?;
    let mut received = vec![0; payload.len()];
    stream.read_exact(&mut received).await?;
    assert_eq!(received, payload);
    Ok(())
}

async fn bulk_echo(
    mut stream: TcpStream,
    seed: u8,
    length: usize,
    read_gate: Option<oneshot::Receiver<()>>,
) -> io::Result<()> {
    let payload: Vec<_> = (0..length)
        .map(|index| (index as u8).wrapping_mul(31).wrapping_add(seed))
        .collect();
    let (mut reader, mut writer) = stream.split();
    let send = async {
        writer.write_all(&payload).await?;
        writer.shutdown().await
    };
    let receive = async {
        if let Some(gate) = read_gate {
            gate.await.map_err(io::Error::other)?;
        }
        let mut received = vec![0; payload.len()];
        reader.read_exact(&mut received).await?;
        assert_eq!(received, payload);
        assert_eq!(reader.read(&mut [0]).await?, 0);
        Ok::<_, io::Error>(())
    };
    tokio::try_join!(send, receive)?;
    Ok(())
}

#[tokio::test]
async fn sing_box_uses_each_server_protocol() -> Result<(), Box<dyn Error>> {
    let (cert_path, key_path) = generate_test_cert_files()?;
    let tls_server = |protocol: Value| {
        json!({"type": "tls", "tls_targets": {"test.local": {
            "cert": AsRef::<Path>::as_ref(&cert_path),
            "key": AsRef::<Path>::as_ref(&key_path),
            "protocol": protocol,
        }}})
    };
    let vless_server =
        |udp: bool| tls_server(json!({"type": "vless", "user_id": TEST_UUID, "udp_enabled": udp}));
    let tls = json!({"enabled": true, "server_name": "test.local", "insecure": true});
    let vless = json!({"type": "vless", "uuid": TEST_UUID, "tls": tls});
    // The last field says whether the server relays UDP. Trojan has no option for it.
    let cases = [
        ("VLESS", vless_server(true), vless.clone(), true),
        ("VLESS without UDP", vless_server(false), vless, false),
        (
            "Shadowsocks",
            json!({
                "type": "shadowsocks", "cipher": "aes-128-gcm", "password": PASSWORD,
                "udp_enabled": true,
            }),
            json!({"type": "shadowsocks", "method": "aes-128-gcm", "password": PASSWORD}),
            true,
        ),
        (
            "Trojan",
            tls_server(json!({"type": "trojan", "password": PASSWORD})),
            json!({"type": "trojan", "password": PASSWORD, "tls": tls}),
            false,
        ),
    ];

    let mut ports = PortHelper::new();
    let (mut servers, mut inbounds, mut outbounds, mut rules) = (vec![], vec![], vec![], vec![]);
    let mut entries = Vec::new();
    for (name, server, mut client, udp) in cases {
        let (_, server_port) = ports.get_localhost_listener_port();
        let (_, socks_port) = ports.get_localhost_listener_port();
        servers.push(json!({"address": format!("127.0.0.1:{server_port}"), "protocol": server}));
        inbounds.push(json!({
            "type": "socks", "tag": name, "listen": "127.0.0.1", "listen_port": socks_port,
        }));
        client["tag"] = json!(name);
        client["server"] = json!("127.0.0.1");
        client["server_port"] = json!(server_port);
        client["multiplex"] = json!({"enabled": true, "protocol": "h2mux", "max_connections": 1});
        outbounds.push(client);
        rules.push(json!({"inbound": name, "outbound": name}));
        entries.push((name, socks_port, udp));
    }
    let (_shoes, _shoes_config) = start_shoes_server(&json!(servers).to_string())?;
    let singbox_config = json!({
        "log": {"level": "warn"}, "inbounds": inbounds, "outbounds": outbounds,
        "route": {"rules": rules},
    });
    let (_singbox, _singbox_config) = start_singbox_server_with(
        &singbox_config.to_string(),
        SingBoxCapability::Standard,
        &[],
    )?;
    ports.wait_for_all_ports().await?;

    let tcp_echo = start_tcp_eof_echo_server("127.0.0.1", 0).await?;
    // Shoes may resolve localhost to either address.
    let udp_port = shoes_test_support::free_port();
    let udp_echo = start_udp_echo_server("127.0.0.1", udp_port).await?;
    let _udp_echo6 = start_udp_echo_server("::1", udp_port).await?;
    let other_udp_echo = start_udp_echo_server_with_suffix("127.0.0.1", 0, b" [OTHER]").await?;
    let (tcp_echo, udp_echo) = (tcp_echo.local_addr(), udp_echo.local_addr());
    let other_udp_echo = other_udp_echo.local_addr();
    let large: Vec<_> = (0..64 * 1024).map(|index| (index % 251) as u8).collect();

    let checks = entries.into_iter().map(|(name, socks, udp)| {
        let requests = [b"first".as_slice(), &large, b"last"];
        async move {
            let association = Socks5UdpAssociation::connect("127.0.0.1", socks).await?;
            for (round, request) in requests.into_iter().enumerate() {
                let mut stream = connect(socks, SocksDestination::Ip(tcp_echo)).await?;
                stream.write_all(request).await?;
                // The server answers only when it has seen the end of the request.
                stream.shutdown().await?;
                let mut reply = Vec::new();
                stream.read_to_end(&mut reply).await?;
                assert!(reply == [request, b" [ECHO]"].concat(), "{name}: TCP");

                if udp {
                    for (target, suffix) in [(udp_echo, "ECHO"), (other_udp_echo, "OTHER")] {
                        let packet = format!("packet {round} for {target}");
                        let reply = association.send_to(target, packet.as_bytes()).await?;
                        assert_eq!(reply, format!("{packet} [{suffix}]").as_bytes(), "{name}");
                    }
                    let packet = format!("packet {round} for a hostname");
                    let reply = association
                        .send_to_hostname("localhost", udp_echo.port(), packet.as_bytes())
                        .await?;
                    assert_eq!(reply, format!("{packet} [ECHO]").as_bytes(), "{name}");
                }
            }
            if !udp {
                association
                    .expect_no_reply(udp_echo, b"packet", Duration::from_secs(3))
                    .await?;
            }
            Ok::<_, io::Error>(())
        }
    });
    timeout(HANG_LIMIT, try_join_all(checks)).await??;
    Ok(())
}

#[tokio::test]
async fn sing_box_padded_single_carrier_survives_concurrent_streams() -> Result<(), Box<dyn Error>>
{
    let (cert_path, key_path) = generate_test_cert_files()?;
    let protocol = json!({
        "type": "tls",
        "tls_targets": {"test.local": {
            "cert": AsRef::<Path>::as_ref(&cert_path),
            "key": AsRef::<Path>::as_ref(&key_path),
            "protocol": {"type": "vless", "user_id": TEST_UUID, "udp_enabled": true}
        }}
    });
    let tls = json!({"enabled": true, "server_name": "test.local", "insecure": true});
    exercise_single_carrier(protocol, tls, Duration::ZERO).await
}

#[tokio::test]
async fn sing_box_reality_padded_single_carrier_survives_concurrency_and_idle()
-> Result<(), Box<dyn Error>> {
    let template = start_reality_tls_template().await?;
    let (private_key, public_key) = generate_reality_keypair();
    let short_id = "0123456789abcdef";
    let protocol = json!({
        "type": "tls",
        "reality_targets": {"localhost": {
            "private_key": private_key,
            "short_ids": [short_id],
            "dest": format!("localhost:{}", template.local_addr().port()),
            "protocol": {"type": "vless", "user_id": TEST_UUID, "udp_enabled": true}
        }}
    });
    let tls = json!({
        "enabled": true,
        "server_name": "localhost",
        "utls": {"enabled": true, "fingerprint": "chrome"},
        "reality": {"enabled": true, "public_key": public_key, "short_id": short_id}
    });
    // Exceeds Shoes' 60s idle timeout and its 10s check interval. Sing-box PINGs
    // must keep the original carrier reusable without application traffic.
    exercise_single_carrier(protocol, tls, Duration::from_secs(75)).await
}

async fn exercise_single_carrier(
    protocol: Value,
    tls: Value,
    idle: Duration,
) -> Result<(), Box<dyn Error>> {
    timeout(Duration::from_secs(60) + idle, async {
        let mut ports = PortHelper::new();
        let (_, shoes_port) = ports.get_localhost_listener_port();
        let echo = start_tcp_stream_echo_server("127.0.0.1", 0).await?;
        let udp_echo = start_udp_echo_server("127.0.0.1", 0).await?;
        let config = json!([{"address": format!("0.0.0.0:{shoes_port}"), "protocol": protocol}]);
        let (_shoes, _shoes_config) = start_shoes_server(&config.to_string())?;
        ports.wait_for_all_ports().await?;
        let relay = Relay::start(shoes_port, Duration::ZERO).await?;
        let (_, socks_port) = ports.get_localhost_listener_port();
        let singbox_config = json!({
            "log": {"level": "warn"},
            "inbounds": [{"type": "socks", "listen": "0.0.0.0", "listen_port": socks_port}],
            "outbounds": [{
                "type": "vless",
                "server": "127.0.0.1",
                "server_port": relay.port,
                "uuid": TEST_UUID,
                "tls": tls,
                "multiplex": {
                    "enabled": true,
                    "protocol": "h2mux",
                    "max_connections": 1,
                    "padding": true
                }
            }]
        });
        let (_singbox, _singbox_config) = start_singbox_server_with(
            &singbox_config.to_string(),
            SingBoxCapability::Standard,
            &[],
        )?;
        ports.wait_for_all_ports().await?;

        let tcp_target = SocksDestination::Ip(echo.local_addr());
        let mut streams = Vec::new();
        for index in 0..5 {
            let mut stream = connect(socks_port, tcp_target.clone()).await?;
            echo_round_trip(&mut stream, &[index]).await?;
            streams.push(stream);
        }
        let mut interactive = streams.pop().unwrap();
        let mut abandoned = streams.pop().unwrap();
        let stalled = streams.pop().unwrap();
        socket2::SockRef::from(&stalled).set_recv_buffer_size(64 * 1024)?;
        let bulk_b = streams.pop().unwrap();
        let bulk_a = streams.pop().unwrap();
        let association = Socks5UdpAssociation::connect("127.0.0.1", socks_port).await?;
        let udp_target = udp_echo.local_addr();
        let (release_reader, reader_gate) = oneshot::channel();

        let small_streams = async {
            for index in 0..16 {
                echo_round_trip(&mut interactive, &[index; 31]).await?;
                let reply = association.send_to(udp_target, &[index; 47]).await?;
                let mut expected = vec![index; 47];
                expected.extend_from_slice(b" [ECHO]");
                assert_eq!(reply, expected);
            }
            abandoned.write_all(b"cancel this stream").await?;
            socket2::SockRef::from(&abandoned).set_linger(Some(Duration::ZERO))?;
            drop(abandoned);
            release_reader.send(()).unwrap();
            Ok::<_, io::Error>(())
        };
        tokio::try_join!(
            bulk_echo(bulk_a, 17, 2 * 1024 * 1024, None),
            bulk_echo(bulk_b, 83, 2 * 1024 * 1024, None),
            bulk_echo(stalled, 149, 8 * 1024 * 1024, Some(reader_gate)),
            small_streams,
        )?;
        echo_round_trip(&mut interactive, b"surviving stream").await?;
        drop(association);
        tokio::time::sleep(idle).await;
        echo_round_trip(&mut interactive, b"surviving stream after idle").await?;
        let mut replacement = connect(socks_port, tcp_target).await?;
        echo_round_trip(&mut replacement, b"new stream on the same carrier").await?;
        let association = Socks5UdpAssociation::connect("127.0.0.1", socks_port).await?;
        assert_eq!(
            association.send_to(udp_target, b"UDP after idle").await?,
            b"UDP after idle [ECHO]"
        );
        // Another connection would hide that the first one failed.
        assert_eq!(relay.connections.load(Ordering::SeqCst), 1);
        Ok(())
    })
    .await?
}
