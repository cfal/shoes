crate::stream_contract::contract!(
    stream_contract,
    crate::stream_contract::bounded(async {
        use crate::h2mux::{
            H2MuxOptions, h2mux_protocol::{SessionRequest, StreamRequest},
            h2mux_server_stream::H2MuxServerStream,
        };
        use crate::http2::stream::H2MultiStream;
        use tokio::io::AsyncWriteExt;
        let (client, mut peer) = crate::stream_contract::pair();
        let (tx, rx) = tokio::sync::oneshot::channel();
        let driver = tokio::spawn(async move {
            SessionRequest::decode(&mut peer).await.unwrap();
            let mut conn = h2::server::Builder::new()
                .initial_window_size(1)
                .handshake::<_, Bytes>(peer)
                .await
                .unwrap();
            let (req, mut respond) = conn.accept().await.unwrap().unwrap();
            let send = respond
                .send_response(http::Response::new(()), false)
                .unwrap();
            assert!(
                tx.send((
                    H2MultiStream::new(send, req.into_body()),
                    conn.ping_pong().unwrap()
                ))
                .is_ok()
            );
            while conn.accept().await.is_some() {}
        });
        let mut session = H2MuxClientSession::new(client, &H2MuxOptions::default()).await?;
        let target = NetLocation::from_str("example.com:443", None).unwrap();
        let mut client = session.open_tcp(&target).await?;
        let (mut raw, mut ping) = rx.await.unwrap();
        // The peer settings must arrive before the request uses stream credit.
        ping.ping(h2::Ping::opaque()).await.unwrap();
        assert_eq!(client.write(&[]).await?, 0);
        StreamRequest::decode_async(&mut raw).await?;
        let mut server = H2MuxServerStream::new(raw);
        assert_eq!(server.write(&[]).await?, 0);
        crate::stream_contract::credit_limited(&mut client, &mut server).await?;
        crate::stream_contract::controlled_session(server, client).await?;
        driver.abort();
        Ok(())
    })
);
