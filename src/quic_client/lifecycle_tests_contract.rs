crate::stream_contract::contract!(
    stream_contract,
    crate::stream_contract::bounded(async {
        use crate::async_stream::AsyncShutdownMessageExt;
        use crate::stream_contract as suite;
        let (server, dialer) = endpoints();
        let pool = Pool::default();
        let mut proto = protocol();
        if let Protocol::Tuic(config) = &mut proto {
            config.heartbeat_interval_secs = 60;
        }
        let (generation, peer) = tokio::join!(pool.get(dialer, &proto, true), async {
            server.accept().await.unwrap().await.unwrap()
        });
        let generation = generation?;
        let target = crate::address::NetLocation::from_str("127.0.0.1:53", None).unwrap();
        let mut udp = Association::new(generation.clone(), target.clone())?.unwrap();
        assert!(suite::send(&mut udp, &vec![0; 65536]).await.is_err());
        // Native TUIC enqueues datagrams directly. The separate uni-stream command
        // writer has its own cancellation tests in tuic.rs.
        for data in [
            vec![],
            (0..65535).map(|i| i as u8).collect::<Vec<_>>(),
            b"next".to_vec(),
        ] {
            let reading = suite::cancel(suite::receive(&mut udp));
            suite::send(&mut udp, &data).await?;
            suite::flush(&mut udp).await?;
            let first = peer.read_datagram().await.unwrap();
            let count = super::tuic::decode(&first)?.count;
            peer.send_datagram(first).unwrap();
            for _ in 1..count {
                peer.send_datagram(peer.read_datagram().await.unwrap())
                    .unwrap();
            }
            reading.wait().await;
            assert_eq!(suite::receive(&mut udp).await?, data);
        }

        udp.shutdown_message().await?;
        assert!(suite::send(&mut udp, b"late").await.is_err());
        // The Hysteria stream owns a QUIC lease. Framing below the response is protocol-independent.
        let stream = super::hysteria2::connect(generation, &target.into())
            .await?
            .client_stream;
        let (mut send, mut recv) = peer.accept_bi().await.unwrap();
        let mut kind = [0; 2];
        recv.read_exact(&mut kind).await.unwrap();
        assert_eq!(kind, [0x44, 1]);
        for _ in 0..2 {
            let mut first = [0];
            recv.read_exact(&mut first).await.unwrap();
            let mut len = usize::from(first[0] & 63);
            if first[0] & 64 != 0 {
                recv.read_exact(&mut first).await.unwrap();
                len = len * 256 + usize::from(first[0]);
            }
            recv.read_exact(&mut vec![0; len]).await.unwrap();
        }
        send.write_all(&[0, 0, 0]).await.unwrap();
        suite::exchange(stream, crate::quic_stream::QuicStream::from(send, recv)).await
    })
);
