crate::stream_contract::contract!(
    stream_contract,
    crate::stream_contract::bounded(async {
        use crate::async_stream::AsyncShutdownMessageExt;
        use crate::stream_contract as suite;
        let make = |io| {
            XudpClientStream::new(
                Box::new(io),
                NetLocation::from_str("127.0.0.1:53", None).unwrap(),
            )
        };
        let (a, b) = suite::pair();
        let (mut tx, mut rx) = (make(a), make(b));
        suite::message_pressure(&mut tx, &mut rx).await?;
        suite::message_faults(make, ErrorKind::WriteZero, Some(ErrorKind::UnexpectedEof)).await?;
        // XUDP silently discards empty and oversized outbound datagrams.
        suite::send(&mut tx, b"").await?;
        suite::packets(&mut tx, &mut rx, MAX_OUTBOUND_PAYLOAD, true).await?;
        suite::send(&mut tx, b"tail").await?;
        tx.shutdown_message().await?;
        assert_eq!(suite::receive(&mut rx).await?, b"tail");
        for _ in 0..2 {
            assert!(suite::receive(&mut rx).await?.is_empty())
        }
        assert!(suite::send(&mut tx, b"late").await.is_err());
        Ok(())
    })
);
