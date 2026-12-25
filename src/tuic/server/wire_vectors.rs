use super::*;
use crate::wire_vectors::DATAGRAMS;
#[test]
fn datagrams() {
    for (name, wire, _) in DATAGRAMS {
        let target = NetLocation::from_str(name, None).unwrap();
        let msg = parse_udp_packet(wire).unwrap();
        assert_eq!(
            (msg.assoc_id, msg.packet_id, msg.frag_total, msg.frag_id),
            (258, 772, 1, 0)
        );
        assert_eq!(msg.remote_location, Some(target));
        assert_eq!(msg.payload_fragment, b"abc");
        for end in 0..wire.len() {
            assert!(parse_udp_packet(&wire[..end]).is_err());
        }
        // sing-quic requires an exact datagram length. Shoes server reads only the declared prefix.
        let mut extra = wire.to_vec();
        extra.push(42);
        assert_eq!(parse_udp_packet(&extra).unwrap().payload_fragment, b"abc");
        let mut invalid = wire.to_vec();
        invalid[9] = 4;
        assert!(parse_udp_packet(&invalid).is_err());
        invalid[9] = 3;
        invalid[10] = 9;
        assert!(parse_udp_packet(&invalid).is_err());
    }
    let mut invalid = DATAGRAMS[0].1.to_vec();
    invalid[12] = 255;
    assert!(parse_udp_packet(&invalid).is_err());
    invalid[12] = b'e';
    invalid[7] = 1;
    // sing-quic bypasses reassembly for single packets. The Shoes server checks the index eagerly.
    assert!(parse_udp_packet(&invalid).is_err());
    let mut missing = vec![5, 2, 1, 2, 3, 4, 2, 1, 0, 1, 255, 42];
    assert_eq!(parse_udp_packet(&missing).unwrap().remote_location, None);
    // sing-quic decodes the absent address even on the first fragment.
    missing[7] = 0;
    assert_eq!(parse_udp_packet(&missing).unwrap().remote_location, None);
}
#[tokio::test]
async fn addresses() {
    for (target, wire) in crate::wire_vectors::addresses([1, 0, 2]) {
        assert_eq!(serialize_address(&target), wire);
        for end in 0..wire.len() {
            assert!(
                read_address(&mut &wire[..end], &mut StreamReader::new())
                    .await
                    .is_err()
            );
        }
        assert_eq!(
            read_address(&mut wire.as_slice(), &mut StreamReader::new())
                .await
                .unwrap(),
            Some(target)
        );
    }
}

#[test]
fn split_boundary() {
    let target = NetLocation::from_str("192.0.2.53:853", None).unwrap();
    let (payload, packets) = crate::wire_vectors::fragments(true, false);
    let mut received = Vec::new();
    for (i, wire) in packets.iter().enumerate() {
        let part = parse_udp_packet(wire).unwrap();
        assert_eq!(part.frag_id as usize, i);
        assert_eq!(part.frag_total as usize, packets.len());
        assert_eq!(part.remote_location.as_ref(), (i == 0).then_some(&target));
        received.extend_from_slice(part.payload_fragment);
    }
    assert_eq!(received, payload);
    // sing-quic skips reassembly for counts below two and drops invalid indices during reassembly.
    for (count, index) in [(0, 0), (2, 2)] {
        let mut wire = packets[0].clone();
        wire[6] = count;
        wire[7] = index;
        assert!(parse_udp_packet(&wire).is_err());
    }
}

// sing-quic accepts the empty address marker independently of the fragment index.
#[tokio::test]
async fn address_boundaries() {
    for (target, wire) in crate::wire_vectors::addresses([1, 0, 2]) {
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
        run_udp_remote_to_local_datagram_loop(258, conn, relay, cancel)
    })
    .await;
}

// mihomo 94b13aed TUIC v5 Connect prefixes the same address as Packet with 05 01.
#[tokio::test]
async fn connect_commands() {
    use crate::client_proxy_selector::{ConnectAction, ConnectRule};
    use tokio::io::AsyncReadExt;
    timeout(Duration::from_secs(10), async {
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
    timeout(Duration::from_secs(10), async {
        let (server, client) = crate::quic_endpoint::test_endpoints();
        let (sender, receiver) = tokio::join!(
            client
                .connect(server.local_addr().unwrap(), "localhost")
                .unwrap(),
            async { server.accept().await.unwrap().await.unwrap() }
        );
        let sender = sender.unwrap();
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
