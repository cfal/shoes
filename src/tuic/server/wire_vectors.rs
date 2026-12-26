use super::*;
use crate::wire_vectors::DATAGRAMS;
use shoes_test_support::HANG_LIMIT;
// sing-quic accepts the empty address marker independently of the fragment index.
#[tokio::test]
async fn address_boundaries() {
    for (target, wire) in crate::wire_vectors::addresses([1, 0, 2]) {
        assert_eq!(serialize_address(&target), wire);
        for end in 0..wire.len() {
            assert!(
                read_address(&mut &wire[..end], &mut StreamReader::new())
                    .await
                    .is_err()
            );
        }
        let input = [wire.as_slice(), b"*"].concat();
        let mut rest = input.as_slice();
        let mut reader = StreamReader::new();
        assert_eq!(
            read_address(&mut rest, &mut reader).await.unwrap(),
            Some(target)
        );
        assert_eq!(reader.unparsed_data(), b"*");
    }
    for bad in [&[9, 0, 53][..], &[0, 1, 255, 0, 53]] {
        let error = read_address(&mut &bad[..], &mut StreamReader::new())
            .await
            .unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::InvalidData);
    }
    assert_eq!(
        read_address(&mut &[255u8][..], &mut StreamReader::new())
            .await
            .unwrap(),
        None
    );
}

#[tokio::test]
async fn server_fragment_bytes() {
    crate::wire_vectors::server_datagrams(true, |conn, relay, cancel| {
        run_udp_remote_to_local_loop(258, conn, relay, cancel, false)
    })
    .await;
}

// mihomo 94b13aed TUIC v5 Connect prefixes the same address as Packet with 05 01.
#[tokio::test]
async fn connect_commands() {
    use crate::client_proxy_selector::{ConnectAction, ConnectRule};
    use tokio::io::AsyncReadExt;
    timeout(HANG_LIMIT, async {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target =
            NetLocation::from_str(&listener.local_addr().unwrap().to_string(), None).unwrap();
        let resolver: Arc<dyn Resolver> = Arc::new(crate::resolver::NativeResolver::new());
        let selector = Arc::new(ClientProxySelector::new(vec![ConnectRule::new(
            vec![crate::address::NetLocationMask::from("0.0.0.0/0").unwrap()],
            ConnectAction::new_allow(
                Some(target),
                crate::tcp_factory::chain_builder::build_direct_chain_group(resolver.clone()),
            ),
        )]));
        for (_, packet, _) in DATAGRAMS {
            let wire = [&[5, 1][..], &packet[10..packet.len() - 3]].concat();
            for end in 0..wire.len() {
                let (mut peer, io) = tokio::io::duplex(512);
                peer.write_all(&wire[..end]).await.unwrap();
                drop(peer);
                assert!(
                    process_tcp_stream(selector.clone(), resolver.clone(), Box::new(io))
                        .await
                        .is_err()
                );
            }
            for (offset, value) in [(0, 4), (1, 9), (2, 255)] {
                let mut bad = wire.clone();
                bad[offset] = value;
                let (mut peer, io) = tokio::io::duplex(512);
                peer.write_all(&bad).await.unwrap();
                drop(peer);
                let error = process_tcp_stream(selector.clone(), resolver.clone(), Box::new(io))
                    .await
                    .unwrap_err();
                assert_eq!(error.kind(), std::io::ErrorKind::InvalidData);
            }
        }
        let (mut peer, io) = tokio::io::duplex(512);
        let packet = DATAGRAMS[1].1;
        peer.write_all(&[&[5, 1][..], &packet[10..]].concat())
            .await
            .unwrap();
        peer.shutdown().await.unwrap();
        let (result, ()) = tokio::join!(
            process_tcp_stream(selector.clone(), resolver.clone(), Box::new(io)),
            async {
                let (mut socket, _) = listener.accept().await.unwrap();
                let mut bytes = [0; 3];
                socket.read_exact(&mut bytes).await.unwrap();
                assert_eq!(&bytes, b"abc");
            }
        );
        result.unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn heartbeat_datagrams() {
    use bytes::Bytes;
    timeout(HANG_LIMIT, async {
        let (server, client) = crate::quic_endpoint::test_endpoints();
        let (sender, receiver) = crate::quic_client::test_connection_pair(&server, &client).await;
        let heartbeat = &[5, 4][..];
        for (bad, reason) in [
            (&heartbeat[..0], "too short"),
            (&heartbeat[..1], "too short"),
            (&[4, 4], "unknown version"),
            (&[5, 9], "unknown command"),
        ] {
            // A valid heartbeat keeps the loop reading until the malformed datagram.
            sender
                .send_datagram(Bytes::copy_from_slice(heartbeat))
                .unwrap();
            sender.send_datagram(Bytes::copy_from_slice(bad)).unwrap();
            let error = run_datagram_loop(
                receiver.clone(),
                Arc::new(ClientProxySelector::new(vec![])),
                Arc::new(crate::resolver::NativeResolver::new()),
                Arc::new(UdpState::new()),
                CancellationToken::new(),
            )
            .await
            .unwrap_err();
            assert!(error.to_string().contains(reason), "{error}");
        }
    })
    .await
    .unwrap();
}
