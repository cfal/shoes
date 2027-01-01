use super::*;
use shoes_test_support::HANG_LIMIT;

fn direct(factory: Factory) -> (Udp, UdpSender, UdpReceiver) {
    let (sender, receiver) = factory.0.unwrap();
    let Path::Direct(udp) = &sender.path else {
        panic!("expected a direct socket");
    };
    (udp.clone(), sender, receiver)
}

fn bound(listen: &str) -> Option<(Udp, UdpSender, UdpReceiver, SocketAddr)> {
    match Factory::new(Some(listen.parse().unwrap()), None, 1 << 20) {
        Ok((factory, _, local, _)) => {
            let (udp, sender, receiver) = direct(factory);
            Some((udp, sender, receiver, local))
        }
        Err(error) if listen.starts_with('[') => {
            eprintln!("skipping IPv6 socket: {error}");
            None
        }
        Err(error) => panic!("UDP bind failed: {error}"),
    }
}

fn packet(bytes: &[u8]) -> Packet {
    Packet::copy_from(bytes)
}

async fn receive_at_least(
    receiver: &mut UdpReceiver,
    buffer: &mut <UdpReceiver as UdpRecv>::RecvManyBuf,
    pool: &mut PacketBufPool,
    count: usize,
) -> Vec<(Vec<u8>, SocketAddr)> {
    let mut packets = Vec::new();
    tokio::time::timeout(HANG_LIMIT, async {
        while packets.len() < count {
            receiver
                .recv_many_from(buffer, pool, &mut packets)
                .await
                .unwrap();
        }
    })
    .await
    .unwrap();
    packets
        .into_iter()
        .map(|(packet, source)| (packet.to_vec(), source))
        .collect()
}

#[tokio::test]
async fn decrypted_packets_wait_for_capacity_and_fail_only_when_closed() {
    let (sender, mut receiver) = mpsc::channel(1);
    let (wake, _wake_rx) = Wake::new().unwrap();
    let drops = Arc::new(PacketDrops::default());
    let mut sink = IpSink {
        sender,
        wake,
        mtu: 1408,
        drops: Arc::clone(&drops),
    };
    let bytes = crate::tun::udp_handler::build_udp_packet(
        b"packet",
        "10.77.0.1:1".parse().unwrap(),
        "10.77.0.2:2".parse().unwrap(),
    )
    .unwrap();
    let pool: PacketBufPool = PacketBufPool::new(4);
    sink.sender
        .send(PacketBuffer::copy_from_slice(b"full"))
        .await
        .unwrap();
    let packet = pool.get().overwrite_with(&*bytes).try_into_ip().unwrap();
    {
        let send = sink.send(packet);
        tokio::pin!(send);
        assert!(futures::poll!(&mut send).is_pending());
        assert_eq!(&*receiver.recv().await.unwrap(), b"full");
        send.await.unwrap();
    }
    assert_eq!(&*receiver.recv().await.unwrap(), &*bytes);
    assert_eq!(drops.total(), 0);
    drop(receiver);
    let packet = pool.get().overwrite_with(&*bytes).try_into_ip().unwrap();
    assert_eq!(
        sink.send(packet).await.unwrap_err().kind(),
        io::ErrorKind::BrokenPipe
    );
}

#[tokio::test]
async fn ip_source_drains_batches_and_gates_under_udp_congestion() {
    let drops = Arc::new(PacketDrops::default());
    let (sender, receiver) = crate::ip_stack::egress::output_queue(
        crate::ip_stack::driver::OUTPUT_QUEUE_CAPACITY,
        1408,
        drops,
    );
    let gate = Arc::new(TxGate::new());
    let mut source = IpSource::new(receiver, Some(Arc::clone(&gate)), 1408);
    let mut sent = Vec::new();
    for port in 0..(CONGESTED_WINDOW + 4) as u16 {
        let bytes = crate::tun::udp_handler::build_udp_packet(
            &[port as u8],
            "10.77.0.1:1".parse().unwrap(),
            SocketAddr::new("10.77.0.2".parse().unwrap(), 1000 + port),
        )
        .unwrap();
        sent.push(bytes.to_vec());
        sender.enqueue(bytes);
    }
    let mut pool = PacketBufPool::new(64);
    let received: Vec<_> = source
        .recv(&mut pool)
        .await
        .unwrap()
        .map(|packet| packet.into_bytes().to_vec())
        .collect();
    assert_eq!(received.len(), sent.len());
    let mut expected_sorted = sent.clone();
    let mut received_sorted = received;
    expected_sorted.sort();
    received_sorted.sort();
    assert_eq!(received_sorted, expected_sorted);

    // When UDP reports WouldBlock, IpSource pauses until UDP unblocks and completes sends,
    // and then drains only up to CONGESTED_BATCH packets per call.
    for payload in &sent {
        sender.enqueue(PacketBuffer::copy_from_slice(payload));
    }
    let mut guard = BlockedGuard::new(&gate);
    guard.mark_blocked();
    {
        let recv = source.recv(&mut pool);
        tokio::pin!(recv);
        assert!(futures::poll!(&mut recv).is_pending());
        drop(guard);
        gate.on_completed(CONGESTED_WINDOW);
        let batch: Vec<_> = recv.await.unwrap().collect();
        assert_eq!(batch.len(), CONGESTED_BATCH);
    }

    // Drain remaining credits so in_flight reaches CONGESTED_WINDOW, then verify stall recovery
    // does not deadlock when GotaTun drops packets internally before UDP completes.
    let second_batch: Vec<_> = source.recv(&mut pool).await.unwrap().collect();
    assert_eq!(second_batch.len(), CONGESTED_BATCH);
    let recovered = tokio::time::timeout(HANG_LIMIT, source.recv(&mut pool))
        .await
        .expect("TxGate stalled without UDP completions")
        .unwrap();
    assert_eq!(recovered.count(), 4);

    // Dropping the output sender while IpSource is waiting on a blocked UDP socket wakes it
    // with BrokenPipe.
    let mut guard = BlockedGuard::new(&gate);
    guard.mark_blocked();
    {
        let recv = source.recv(&mut pool);
        tokio::pin!(recv);
        assert!(futures::poll!(&mut recv).is_pending());
        drop(sender);
        assert_eq!(
            tokio::time::timeout(HANG_LIMIT, recv)
                .await
                .expect("IpSource did not exit on output close")
                .err()
                .unwrap()
                .kind(),
            io::ErrorKind::BrokenPipe
        );
    }
    drop(guard);
}

#[tokio::test]
async fn factory_sockets_request_recv_and_capped_send_buffer_sizes() {
    for (configured, expected_send) in [(65536, 65536), (4 << 20, 128 << 10)] {
        let expected = UdpBufferSizes {
            recv: configured,
            send: expected_send,
        };
        for listen in [Some("127.0.0.1:0".parse().unwrap()), None] {
            let (factory, _, _, _) = Factory::new(listen, None, configured).unwrap();
            let (udp, _, _) = direct(factory);
            crate::socket_util::assert_udp_buffers_match_reference(
                socket2::SockRef::from(udp.0.socket()),
                expected,
            );
        }
    }
}

#[tokio::test]
async fn single_send_to_round_trips_via_raw_writable_path() {
    let (_, sender, _, local) = bound("127.0.0.1:0").unwrap();
    let (_, _, mut receiver, peer) = bound("127.0.0.1:0").unwrap();
    sender
        .send_to(packet(b"single-datagram"), peer)
        .await
        .unwrap();
    let mut pool = PacketBufPool::new(4);
    let (received, source) = tokio::time::timeout(HANG_LIMIT, receiver.recv_from(&mut pool))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&*received, b"single-datagram");
    assert_eq!(source, local);
}

#[tokio::test]
async fn batched_round_trip_preserves_order_family_and_canonical_sources() {
    for (listen, peer_listen, destination) in [
        ("127.0.0.1:0", "127.0.0.1:0", "127.0.0.1"),
        ("[::1]:0", "[::1]:0", "::1"),
        // Dual-stack senders map IPv4 targets; dual-stack receivers canonicalize mapped sources.
        ("[::]:0", "127.0.0.1:0", "127.0.0.1"),
        ("127.0.0.1:0", "[::]:0", "127.0.0.1"),
    ] {
        let Some((_, sender, _, local)) = bound(listen) else {
            continue;
        };
        let Some((_, _, mut receiver, peer)) = bound(peer_listen) else {
            continue;
        };
        let target = SocketAddr::new(destination.parse().unwrap(), peer.port());
        assert_eq!(
            sender.max_number_of_packets_to_send(),
            if cfg!(any(target_os = "linux", target_os = "android")) {
                64
            } else {
                1
            }
        );
        let payloads: Vec<Vec<u8>> = (0..100u8)
            .map(|index| vec![index; 1 + index as usize])
            .collect();
        let mut packets: Vec<_> = payloads
            .iter()
            .map(|payload| (packet(payload), target))
            .collect();
        let mut send_buffer = Default::default();
        sender
            .send_many_to(&mut send_buffer, &mut packets)
            .await
            .unwrap();
        assert!(packets.is_empty());
        let mut buffer = Default::default();
        let mut pool = PacketBufPool::new(128);
        let received = receive_at_least(&mut receiver, &mut buffer, &mut pool, 100).await;
        let expected_source = SocketAddr::new(
            match local.ip() {
                std::net::IpAddr::V6(ip) if ip.is_unspecified() => destination.parse().unwrap(),
                ip => ip,
            },
            local.port(),
        );
        assert_eq!(received.len(), 100);
        for ((bytes, source), payload) in received.iter().zip(&payloads) {
            assert_eq!(bytes, payload);
            assert_eq!(*source, expected_source);
            assert!(source.is_ipv4() == destination.contains('.'));
        }
    }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
#[tokio::test]
async fn empty_and_truncated_datagrams_do_not_stall_or_fail_batched_receive() {
    let (_, _, mut receiver, local) = bound("127.0.0.1:0").unwrap();
    let peer = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    peer.send_to(&[], local).unwrap();
    peer.send_to(&[0; 5000], local).unwrap();
    peer.send_to(b"after empty", local).unwrap();
    let mut buffer = Default::default();
    let mut pool = PacketBufPool::new(8);
    let received = receive_at_least(&mut receiver, &mut buffer, &mut pool, 1).await;
    let received: Vec<_> = received.into_iter().map(|(bytes, _)| bytes).collect();
    assert_eq!(received, [b"after empty".to_vec()]);

    peer.send_to(&[], local).unwrap();
    assert!(
        tokio::time::timeout(
            std::time::Duration::from_millis(100),
            receiver.recv_many_from(&mut buffer, &mut pool, &mut Vec::new())
        )
        .await
        .is_err(),
        "an empty-only batch must keep waiting"
    );
    peer.send_to(b"later", local).unwrap();
    let received = receive_at_least(&mut receiver, &mut buffer, &mut pool, 1).await;
    assert_eq!(received[0].0, b"later");
}

#[cfg(any(target_os = "linux", target_os = "android"))]
#[tokio::test]
async fn per_destination_send_errors_do_not_drop_healthy_peer_tail() {
    let (_, sender, _, _) = bound("127.0.0.1:0").unwrap();
    let (_, _, mut receiver, peer) = bound("127.0.0.1:0").unwrap();
    // IPv4 sockets reject IPv6 destinations (EINVAL/EAFNOSUPPORT) on the bad datagram only.
    let rejected: SocketAddr = "[::1]:9".parse().unwrap();
    let mut packets = vec![
        (packet(b"first"), peer),
        (packet(b"second"), peer),
        (packet(b"rejected"), rejected),
        (packet(b"tail"), peer),
    ];
    let mut send_buffer = Default::default();
    sender
        .send_many_to(&mut send_buffer, &mut packets)
        .await
        .unwrap();
    assert!(packets.is_empty());

    let mut buffer = Default::default();
    let mut pool = PacketBufPool::new(8);
    let received = receive_at_least(&mut receiver, &mut buffer, &mut pool, 3).await;
    let payloads: Vec<_> = received.into_iter().map(|(bytes, _)| bytes).collect();
    assert_eq!(
        payloads,
        [b"first".to_vec(), b"second".to_vec(), b"tail".to_vec()]
    );

    // Same-family batching with an OS-rejected destination (port 0 triggers EINVAL on Linux)
    // must also succeed with Ok(()) and empty `packets` so GotaTun's BufferedUdpSend never drops
    // the healthy peer tail.
    let invalid_v4: SocketAddr = "127.0.0.1:0".parse().unwrap();
    let mut same_family = vec![
        (packet(b"sf-first"), peer),
        (packet(b"sf-bad"), invalid_v4),
        (packet(b"sf-tail"), peer),
    ];
    sender
        .send_many_to(&mut send_buffer, &mut same_family)
        .await
        .unwrap();
    assert!(same_family.is_empty());
    let received = receive_at_least(&mut receiver, &mut buffer, &mut pool, 2).await;
    let payloads: Vec<_> = received.into_iter().map(|(bytes, _)| bytes).collect();
    assert_eq!(payloads, [b"sf-first".to_vec(), b"sf-tail".to_vec()]);
}

#[test]
fn retry_receive_and_skip_send_classify_transient_and_fatal_errors() {
    let socket = Socket {
        socket: None,
        closed: None,
        ipv6: false,
        gate: Arc::new(TxGate::new()),
        receive_errors: AtomicUsize::new(0),
        #[cfg(any(target_os = "linux", target_os = "android"))]
        send_errors: AtomicUsize::new(0),
    };
    assert!(socket.retry_receive(&io::Error::from(io::ErrorKind::Interrupted)));
    assert_eq!(socket.receive_errors.load(Ordering::Relaxed), 0);

    for errno in [
        libc::ENOBUFS,
        libc::ENOMEM,
        libc::EMSGSIZE,
        libc::ECONNREFUSED,
        libc::EHOSTUNREACH,
        libc::ENETUNREACH,
    ] {
        assert!(
            socket.retry_receive(&io::Error::from_raw_os_error(errno)),
            "errno {errno} should be retried"
        );
    }
    assert_eq!(socket.receive_errors.load(Ordering::Relaxed), 6);

    for errno in [libc::EBADF, libc::EINVAL, libc::EACCES] {
        assert!(
            !socket.retry_receive(&io::Error::from_raw_os_error(errno)),
            "errno {errno} should remain fatal"
        );
    }
    assert_eq!(socket.receive_errors.load(Ordering::Relaxed), 6);

    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        for errno in [
            libc::EHOSTUNREACH,
            libc::ENETUNREACH,
            libc::ECONNREFUSED,
            libc::EMSGSIZE,
            libc::EPERM,
            libc::EACCES,
            libc::EINVAL,
            libc::EADDRNOTAVAIL,
            libc::EAFNOSUPPORT,
            libc::ENOBUFS,
            libc::ENOMEM,
            libc::ENETDOWN,
            libc::EHOSTDOWN,
        ] {
            assert!(
                socket.skip_send_error(&io::Error::from_raw_os_error(errno)),
                "errno {errno} should drop only the failing datagram"
            );
        }
        assert_eq!(socket.send_errors.load(Ordering::Relaxed), 13);

        for errno in [libc::EBADF, libc::ENOTSOCK] {
            assert!(
                !socket.skip_send_error(&io::Error::from_raw_os_error(errno)),
                "errno {errno} should remain fatal on send"
            );
        }
        assert_eq!(socket.send_errors.load(Ordering::Relaxed), 13);
    }
}

#[tokio::test]
async fn warp_reserved_bytes_on_single_and_batched_datagrams() {
    tokio::time::timeout(HANG_LIMIT, async {
        let peer = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let target = peer.local_addr().unwrap();
        for reserved in [None, Some([17, 0, 255])] {
            let (factory, _, local, _) =
                Factory::new(Some("127.0.0.1:0".parse().unwrap()), None, 1 << 20).unwrap();
            let (_, sender, mut receiver) = direct(factory.with_reserved(reserved));
            let mut pool = PacketBufPool::new(16);
            let junk = [4, 1, 2, 3, 4];
            // Initiation, response, cookie, transport data and empty keepalive.
            for (kind, len) in [(1, 148), (2, 92), (3, 64), (4, 80), (4, 32)] {
                let mut plain = vec![0x5a; len];
                plain[..4].copy_from_slice(&[kind, 0, 0, 0]);
                let mut wire = plain.clone();
                wire[1..4].copy_from_slice(&reserved.unwrap_or_default());
                sender.send_to(packet(&plain), target).await.unwrap();
                let mut batch = vec![(packet(&junk), target), (packet(&plain), target)];
                sender
                    .send_many_to(&mut Default::default(), &mut batch)
                    .await
                    .unwrap();
                for expected in [&wire[..], &junk, &wire] {
                    let mut buf = [0; 256];
                    let (n, from) = peer.recv_from(&mut buf).await.unwrap();
                    assert_eq!(from, local);
                    assert_eq!(&buf[..n], expected);
                }
                wire[1..4].copy_from_slice(&[7, 8, 9]);
                let expected = if reserved.is_some() { &plain } else { &wire };
                peer.send_to(&wire, local).await.unwrap();
                let (received, _) = receiver.recv_from(&mut pool).await.unwrap();
                assert_eq!(&*received, expected);
                peer.send_to(&junk, local).await.unwrap();
                peer.send_to(&wire, local).await.unwrap();
                let received =
                    receive_at_least(&mut receiver, &mut Default::default(), &mut pool, 2).await;
                assert_eq!(received[0].0, junk);
                assert_eq!(&received[1].0, expected);
            }
        }
    })
    .await
    .unwrap();
}

#[test]
fn reserved_leaves_non_wireguard_and_malformed_datagrams_alone() {
    for (kind, len) in [
        (0xc1, 1200),
        (0, 148),
        (5, 32),
        (1, 147),
        (1, 149),
        (2, 91),
        (2, 93),
        (3, 63),
        (3, 65),
        (4, 31),
    ] {
        for header in [[0; 3], [1, 2, 3]] {
            let mut original = vec![0x5a; len];
            original[0] = kind;
            original[1..4].copy_from_slice(&header);
            for bytes in [[17, 0, 255], [0; 3]] {
                let mut datagram = original.clone();
                set_reserved(&mut datagram, bytes);
                assert_eq!(datagram, original);
            }
        }
    }
    for len in 0..=4 {
        let mut short = vec![1; len];
        set_reserved(&mut short, [0; 3]);
        assert_eq!(short, vec![1; len]);
    }
}

#[test]
fn reserved_only_stamps_zero_headers_and_clears_any_inbound_tag() {
    for (kind, len) in [(1, 148), (2, 92), (3, 64), (4, 32), (4, 33)] {
        let mut packet = vec![0; len];
        packet[..4].copy_from_slice(&[kind, 0, 23, 0]);
        set_reserved(&mut packet, [17, 0, 255]);
        assert_eq!(&packet[..4], &[kind, 0, 23, 0]);
        set_reserved(&mut packet, [0; 3]);
        assert_eq!(&packet[..4], &[kind, 0, 0, 0]);
        set_reserved(&mut packet, [17, 0, 255]);
        assert_eq!(&packet[..4], &[kind, 17, 0, 255]);
    }
}
