crate::stream_contract::contract!(
    stream_contract,
    crate::stream_contract::bounded(async {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let (wake, _receiver) = Wake::new()?;
        let control = Arc::new(TcpConnectionControl::new(1, 1));
        let mut stream = TcpConnection::new(control.clone(), wake);
        assert_eq!(stream.write(&[]).await?, 0);
        assert_eq!(stream.write(b"ab").await?, 1);
        let blocked = crate::stream_contract::cancel(stream.write(b"cancel"));
        let mut byte = [0];
        assert_eq!(control.dequeue_send_data(&mut byte), 1);
        assert_eq!(&byte, b"a");
        let reading = crate::stream_contract::cancel(stream.read(&mut byte));
        assert_eq!(control.enqueue_recv_data(b"z"), 1);
        control.wake_receiver();
        reading.wait().await;
        assert_eq!(stream.read_u8().await?, b'z');
        control.wake_sender();
        blocked.wait().await;
        stream.write_all(b"x").await?;
        stream.flush().await?;
        let closing = crate::stream_contract::cancel(stream.shutdown());
        assert_eq!(control.dequeue_send_data(&mut byte), 1);
        assert_eq!(&byte, b"x");
        control.set_closed();
        closing.wait().await;
        stream.shutdown().await?;
        assert!(stream.write(b"x").await.is_err());
        for _ in 0..2 {
            assert_eq!(stream.read(&mut byte).await?, 0)
        }
        Ok(())
    })
);
