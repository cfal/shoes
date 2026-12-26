crate::stream_contract::contract!(
    stream_contract,
    crate::stream_contract::bounded(async {
        use crate::stream_contract as suite;
        let (wake, _receiver) = Wake::new()?;
        let control = Arc::new(Mutex::new(UdpControl {
            local: "127.0.0.1:53".parse().unwrap(),
            remote: "127.0.0.1:54".parse().unwrap(),
            incoming: Default::default(),
            outgoing: Default::default(),
            reader: None,
            writer: None,
            closed: false,
            budget: Arc::new(Budget::new(None)),
        }));
        let mut stream = UdpConnection {
            control: control.clone(),
            wake,
            mtu: 1500,
            drops: Arc::default(),
        };
        suite::send(&mut stream, &[0; 1473]).await?;
        assert!(control.lock().outgoing.is_empty());
        for data in [vec![], vec![42; 1472]] {
            let read = suite::cancel(suite::receive(&mut stream));
            suite::send(&mut stream, &data).await?;
            let blocked = suite::cancel(suite::flush(&mut stream));
            {
                let mut state = control.lock();
                let mut d = state.outgoing.pop_front().unwrap();
                let end = d.packet.len();
                d.packet.retain_range(28..end);
                state.receive(d.packet, &stream.drops);
                state.writer.take().unwrap().wake();
            }
            read.wait().await;
            blocked.wait().await;
            suite::flush(&mut stream).await?;
            assert_eq!(suite::receive(&mut stream).await?, data);
        }
        for byte in 0..TX_QUEUE_CAPACITY as u8 {
            suite::send(&mut stream, &[byte]).await?;
        }
        let blocked = suite::cancel(suite::send(&mut stream, b"cancelled"));
        {
            let mut state = control.lock();
            assert_eq!(state.outgoing.len(), TX_QUEUE_CAPACITY);
            let first = state.outgoing.pop_front().unwrap();
            assert_eq!(&first.packet[28..], &[0]);
            state.writer.take().unwrap().wake();
        }
        blocked.wait().await;
        suite::send(&mut stream, b"x").await?;
        {
            let mut state = control.lock();
            for byte in 1..TX_QUEUE_CAPACITY as u8 {
                assert_eq!(&state.outgoing.pop_front().unwrap().packet[28..], &[byte]);
            }
            assert_eq!(&state.outgoing.pop_front().unwrap().packet[28..], b"x");
            assert!(state.outgoing.is_empty());
        }
        stream.shutdown_message().await?;
        assert!(suite::send(&mut stream, b"late").await.is_err());
        Ok(())
    })
);
