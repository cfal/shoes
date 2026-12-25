use super::*;
use crate::async_stream::test_streams::FlushGatedStream;
use crate::h2mux::{MUX_DESTINATION_HOST, MUX_DESTINATION_PORT};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

fn peer(io: tokio::io::DuplexStream, client: &SnellClientHandler) -> ShadowsocksStream {
    ShadowsocksStream::new(
        Box::new(io),
        ShadowsocksStreamType::Aead,
        client.cipher.algorithm(),
        SNELL_SALT_LEN,
        client.key.clone(),
        None,
    )
}

// Captured mihomo 94b13aed snell.WriteHeader with version 3 before stream encryption.
#[tokio::test]
async fn tcp_headers() {
    let client = SnellClientHandler::new(
        ShadowsocksCipher::try_from("aes-128-gcm").unwrap(),
        "test",
        true,
    );
    let server = SnellServerHandler::new(
        ShadowsocksCipher::try_from("aes-128-gcm").unwrap(),
        "test",
        true,
        Arc::new(ClientProxySelector::new(vec![])),
        Arc::new(crate::resolver::NativeResolver::new()),
    );
    for name in [
        "example.com",
        "192.0.2.53",
        "2001:db8::53",
        "",
        &"n".repeat(255),
    ] {
        let target = NetLocation::new(Address::from(name).unwrap(), 853);
        let wire = [&[1, 1, 0, name.len() as u8][..], name.as_bytes(), &[3, 85]].concat();
        let (local, remote) = tokio::io::duplex(2048);
        let mut remote = peer(remote, &client);
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            tokio::join!(
                async {
                    let result = client
                        .setup_client_tcp_stream(
                            Box::new(local),
                            ResolvedLocation::new(target.clone()),
                        )
                        .await
                        .unwrap();
                    drop(result.client_stream);
                },
                async {
                    let mut bytes = vec![0; wire.len()];
                    remote.read_exact(&mut bytes).await.unwrap();
                    remote.write_all(&[0]).await.unwrap();
                    remote.flush().await.unwrap();
                    remote.read_to_end(&mut bytes).await.unwrap();
                    assert_eq!(bytes, wire);
                }
            );
        })
        .await
        .unwrap();
        for end in 0..wire.len() {
            assert!(decode(&client, &server, &wire[..end]).await.is_err());
        }
        let request = [wire.as_slice(), b"payload"].concat();
        let TcpServerSetupResult::TcpForward {
            remote_location,
            initial_remote_data,
            ..
        } = decode(&client, &server, &request).await.unwrap()
        else {
            panic!("expected TCP")
        };
        assert_eq!(remote_location, target);
        assert_eq!(initial_remote_data.as_deref(), Some(&b"payload"[..]));
    }
    for bad in [
        [2, 1, 0, 1, b'x', 0, 53],
        [1, 9, 0, 1, b'x', 0, 53],
        [1, 1, 0, 1, 255, 0, 53],
    ] {
        assert!(decode(&client, &server, &bad).await.is_err());
    }
}

#[tokio::test]
async fn mux_destination_starts_session_after_tunnel_reply() {
    let cipher = || ShadowsocksCipher::try_from("aes-128-gcm").unwrap();
    let client = SnellClientHandler::new(cipher(), "test", true);
    let server = SnellServerHandler::new(
        cipher(),
        "test",
        true,
        Arc::new(ClientProxySelector::new(vec![])),
        Arc::new(crate::resolver::NativeResolver::new()),
    );
    let wire = [
        &[1, 1, 0, MUX_DESTINATION_HOST.len() as u8][..],
        MUX_DESTINATION_HOST.as_bytes(),
        &MUX_DESTINATION_PORT.to_be_bytes(),
    ]
    .concat();
    let (local, remote) = tokio::io::duplex(2048);
    let mut remote = peer(remote, &client);
    remote.write_all(&wire).await.unwrap();
    remote.flush().await.unwrap();

    let result = tokio::time::timeout(
        std::time::Duration::from_secs(5),
        server.setup_server_stream(Box::new(local)),
    )
    .await
    .unwrap()
    .unwrap();
    let mut reply = [0xff];
    tokio::time::timeout(
        std::time::Duration::from_secs(5),
        remote.read_exact(&mut reply),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(reply, [0]);
    let TcpServerSetupResult::Session(session) = result else {
        panic!("expected H2MUX session");
    };
    drop(session);
}

async fn decode(
    client: &SnellClientHandler,
    server: &SnellServerHandler,
    wire: &[u8],
) -> std::io::Result<TcpServerSetupResult> {
    let (local, remote) = tokio::io::duplex(2048);
    let mut remote = peer(remote, client);
    if !wire.is_empty() {
        remote.write_all(wire).await.unwrap();
        remote.flush().await.unwrap();
    }
    drop(remote);
    server.setup_server_stream(Box::new(local)).await
}

async fn rejected_command(command: u8, expected: &str) -> ShadowsocksStream {
    let cipher = || ShadowsocksCipher::try_from("aes-128-gcm").unwrap();
    let client = SnellClientHandler::new(cipher(), "test", true);
    let server = SnellServerHandler::new(
        cipher(),
        "test",
        false,
        Arc::new(ClientProxySelector::new(vec![])),
        Arc::new(crate::resolver::NativeResolver::new()),
    );
    let (local, remote) = tokio::io::duplex(2048);
    let local: Box<dyn AsyncStream> = if command == 0 {
        Box::new(FlushGatedStream::new(local))
    } else {
        Box::new(local)
    };
    let mut remote = peer(remote, &client);
    remote.write_all(&[1, command, 0]).await.unwrap();
    remote.flush().await.unwrap();
    let result = tokio::time::timeout(
        std::time::Duration::from_secs(5),
        server.setup_server_stream(local),
    )
    .await
    .unwrap();
    assert_eq!(
        result.err().expect("expected setup to stop").to_string(),
        expected
    );
    remote
}

#[tokio::test]
async fn ping_flushes_reply_before_close() {
    let mut remote = rejected_command(0, "responded to ping").await;
    let mut reply = Vec::new();
    remote.read_to_end(&mut reply).await.unwrap();
    assert_eq!(reply, [1]);
}

#[tokio::test]
async fn disabled_udp_rejects_command_without_ready_reply() {
    let mut remote = rejected_command(6, "snell UDP requested but not enabled").await;
    let mut reply = Vec::new();
    remote.read_to_end(&mut reply).await.unwrap();
    assert!(reply.is_empty());
}
