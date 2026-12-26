crate::stream_contract::contract!(
    message_stream_contract,
    crate::stream_contract::bounded(async {
        use crate::async_stream::AsyncShutdownMessageExt;
        use crate::stream_contract as suite;
        use std::io::ErrorKind;
        for encrypted in [false, true] {
            let make = |io| {
                let key = || UnboundKey::new(&AES_128_GCM, &[42; 16]).unwrap();
                let nonce = || VmessNonceSequence::new(&[23; 16]);
                let mask = || encrypted.then(|| create_shake128_reader(&[23; 16]));
                let keys = encrypted.then(|| {
                    (
                        OpeningKey::new(key(), nonce()),
                        SealingKey::new(key(), nonce()),
                    )
                });
                VmessStream::new(
                    Box::new(io),
                    true,
                    keys,
                    mask(),
                    mask(),
                    encrypted,
                    None,
                    None,
                )
            };
            let (a, b) = suite::pair();
            let (mut tx, mut rx) = (make(a), make(b));
            suite::message_pressure(&mut tx, &mut rx).await?;
            let max = u16::MAX as usize
                - if encrypted {
                    ENCRYPTION_TAG_LEN + MAX_PADDING_LEN - 1
                } else {
                    0
                };
            suite::packets(&mut tx, &mut rx, max, false).await?;
            suite::send(&mut tx, b"tail").await?;
            tx.shutdown_message().await?;
            assert_eq!(suite::receive(&mut rx).await?, b"tail");
            for _ in 0..2 {
                assert!(suite::receive(&mut rx).await?.is_empty());
            }
            // Known failure: late messages are queued until flush detects shutdown.
            suite::send(&mut tx, b"late").await?;
            assert!(suite::flush(&mut tx).await.is_err());
            suite::message_faults(
                make,
                ErrorKind::UnexpectedEof,
                Some(ErrorKind::UnexpectedEof),
            )
            .await?;
            // An empty VMess message is the end marker.
            let (a, b) = suite::pair();
            let (mut tx, mut rx) = (make(a), make(b));
            suite::send(&mut tx, &[]).await?;
            suite::flush(&mut tx).await?;
            assert!(suite::receive(&mut rx).await?.is_empty());
        }
        Ok(())
    })
);

crate::stream_contract::contract!(
    stream_contract,
    crate::stream_contract::byte_cases(
        |a, b| {
            let make =
                |io| response_test_stream(Box::new(io), Some(&AES_128_GCM), false, false, None);
            (make(a), make(b))
        },
        crate::stream_contract::Close::DeferredTruncatedHeader
    )
);
