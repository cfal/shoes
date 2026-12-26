crate::stream_contract::contract!(
    stream_contract,
    crate::stream_contract::bounded(async {
        let (out, mut events) = mpsc::channel(1);
        let (input, incoming) = mpsc::channel(1);
        let (idle, _hold) = mpsc::channel(1);
        let (_keep, unused) = mpsc::channel(1);
        let closed = Arc::new(AtomicBool::new(false));
        let mut tx = AnyTlsStream::new(1, unused, out, closed.clone());
        let rx = AnyTlsStream::new(1, incoming, idle, closed);
        use tokio::io::AsyncWriteExt;
        tx.write_all(b"first").await?;
        let blocked = crate::stream_contract::cancel(tx.write(b"cancelled"));
        assert_eq!(events.recv().await.unwrap().1.as_ref(), b"first");
        blocked.wait().await;
        tx.write_all(b"x").await?;
        assert_eq!(events.recv().await.unwrap().1.as_ref(), b"x");
        tokio::spawn(async move {
            while let Some((_, data)) = events.recv().await {
                if data.is_empty() {
                    break;
                }
                input.send(data).await.unwrap();
            }
        });
        crate::stream_contract::channel(tx, rx).await;
        Ok(())
    })
);

crate::stream_contract::contract!(
    client_stream_contract,
    crate::stream_contract::bounded(async {
        use crate::stream_contract as suite;
        use tokio::io::AsyncWriteExt;
        let (sender, mut commands) = mpsc::channel(1);
        let (idle, _hold) = mpsc::channel(1);
        let (_keep, incoming) = mpsc::channel(1);
        let mut stream = AnyTlsStream::new(1, incoming, idle, Arc::new(AtomicBool::new(false)));
        stream.lifecycle = Arc::new(StreamLifecycle::client(sender));
        stream.write_all(b"first").await?;
        let blocked = suite::cancel(stream.write(b"cancelled"));
        let Some(OutgoingMessage::Data { data, .. }) = commands.recv().await else {
            panic!("expected data")
        };
        assert_eq!(&data[..], b"first");
        blocked.wait().await;
        stream.write_all(b"x").await?;
        let Some(OutgoingMessage::Data { data, .. }) = commands.recv().await else {
            panic!("expected retry")
        };
        assert_eq!(&data[..], b"x");
        let flushing = suite::cancel(stream.flush());
        let Some(OutgoingMessage::Flush { done }) = commands.recv().await else {
            panic!("expected flush")
        };
        done.send(()).unwrap();
        flushing.wait().await;
        stream.flush().await?;
        let closing = suite::cancel(stream.shutdown());
        assert!(matches!(
            commands.recv().await,
            Some(OutgoingMessage::Fin { stream_id: 1 })
        ));
        closing.wait().await;
        let barrier = suite::cancel(stream.shutdown());
        let Some(OutgoingMessage::Flush { done }) = commands.recv().await else {
            panic!("expected FIN flush")
        };
        done.send(()).unwrap();
        barrier.wait().await;
        stream.shutdown().await?;
        assert!(stream.write(b"late").await.is_err());
        Ok(())
    })
);
