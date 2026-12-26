use crate::stream_contract as suite;
fn contract_stream(io: suite::Script) -> ShadowsocksStream {
    ShadowsocksStream::new(
        Box::new(io),
        ShadowsocksStreamType::Aead,
        &aws_lc_rs::aead::AES_256_GCM,
        32,
        Arc::new(Box::new(super::default_key::DefaultKey::new("secret", 32))),
        None,
    )
}
crate::stream_contract::contract!(
    stream_contract,
    crate::stream_contract::bounded(async {
        use crate::async_stream::AsyncShutdownMessageExt;
        use std::io::ErrorKind;
        let (a, b) = suite::pair();
        let (mut tx, mut rx) = (contract_stream(a), contract_stream(b));
        suite::byte_cases(
            |a, b| (contract_stream(a), contract_stream(b)),
            suite::Close::DiscardedHeader,
        )
        .await;
        suite::message_faults(contract_stream, ErrorKind::UnexpectedEof, None).await?;
        // Empty datagrams are discarded without allocating a salt.
        suite::send(&mut tx, &[]).await?;
        suite::packets(
            &mut tx,
            &mut rx,
            ShadowsocksStreamType::Aead.max_payload_len(),
            false,
        )
        .await?;
        suite::send(&mut tx, b"tail").await?;
        tx.shutdown_message().await?;
        assert_eq!(suite::receive(&mut rx).await?, b"tail");
        for _ in 0..2 {
            assert!(suite::receive(&mut rx).await?.is_empty());
        }
        // Known failure: a late message is accepted until flush detects shutdown.
        suite::send(&mut tx, b"late").await?;
        assert!(suite::flush(&mut tx).await.is_err());
        Ok(())
    })
);

crate::stream_contract::contract!(
    stream_contract_full_message_cache_wakes_writer,
    suite::bounded(async {
        let (a, b) = suite::pair();
        let (mut tx, mut rx) = (contract_stream(a), contract_stream(b));
        let full = vec![19; ShadowsocksStreamType::Aead.max_payload_len()];
        suite::send(&mut tx, &full).await?;
        suite::cancel(suite::send(&mut tx, &full)).wait().await;
        suite::send(&mut tx, b"x").await?;
        suite::flush(&mut tx).await?;
        assert_eq!(suite::receive(&mut rx).await?, full);
        assert_eq!(suite::receive(&mut rx).await?, b"x");
        Ok(())
    })
);
