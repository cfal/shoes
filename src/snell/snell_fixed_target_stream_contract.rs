crate::stream_contract::contract!(
    stream_contract,
    crate::stream_contract::bounded(async {
        use super::snell_udp_stream::SnellUdpClientStream;
        use crate::stream_contract as suite;
        use crate::vless::VlessMessageStream;
        let (a, b) = suite::pair();
        let mut peer = VlessMessageStream::new(b);
        use crate::async_stream::AsyncShutdownMessageExt;
        use std::io::ErrorKind;
        let make = |a| {
            SnellFixedTargetStream::new(
                SnellUdpClientStream::new(Box::new(VlessMessageStream::new(a)), 16383),
                NetLocation::from_str("127.0.0.1:53", None).unwrap(),
            )
        };
        suite::message_faults(make, ErrorKind::WriteZero, Some(ErrorKind::UnexpectedEof)).await?;
        let mut stream = make(a);
        // The outer and inner writers each buffer a message before backpressure.
        suite::send(&mut stream, b"one").await?;
        suite::send(&mut stream, b"two").await?;
        suite::cancel(suite::send(&mut stream, b"cancelled"))
            .wait()
            .await;
        suite::send(&mut stream, b"x").await?;
        suite::flush(&mut stream).await?;
        for packet in [b"one".as_slice(), b"two", b"x"] {
            assert_eq!(&suite::receive(&mut peer).await?[9..], packet);
        }
        // Snell discards packets exceeding the frame budget including the IPv4 target.
        suite::send(&mut stream, &vec![0; 16375]).await?;
        suite::flush(&mut stream).await?;
        suite::cancel(suite::receive(&mut peer));
        for payload in [vec![1; 16374], vec![], vec![7]] {
            suite::send(&mut stream, &payload).await?;
            suite::flush(&mut stream).await?;
            let request = suite::receive(&mut peer).await?;
            assert_eq!(&request[..9], &[1, 0, 4, 127, 0, 0, 1, 0, 53]);
            assert_eq!(&request[9..], payload);
            suite::send(&mut peer, &request[2..]).await?;
            suite::flush(&mut peer).await?;
            assert_eq!(suite::receive(&mut stream).await?, payload);
        }
        suite::send(&mut stream, b"tail").await?;
        stream.shutdown_message().await?;
        assert_eq!(&suite::receive(&mut peer).await?[9..], b"tail");
        peer.shutdown_message().await?;
        for _ in 0..2 {
            assert!(suite::receive(&mut peer).await?.is_empty());
            assert!(suite::receive(&mut stream).await?.is_empty());
        }
        // Known failure: the adapter reports late writes only on flush.
        suite::send(&mut stream, b"late").await?;
        assert!(suite::flush(&mut stream).await.is_err());
        Ok(())
    })
);
