crate::stream_contract::contract!(
    stream_contract,
    crate::stream_contract::bounded(async {
        use crate::stream_contract as suite;
        use tokio::io::AsyncWriteExt;
        let (mut client, server) = suite::pair();
        let (sender, upgrade) = tokio::sync::oneshot::channel();
        let sender = Mutex::new(Some(sender));
        let service = hyper::service::service_fn(move |mut request: Request<Incoming>| {
            sender
                .lock()
                .take()
                .unwrap()
                .send(hyper::upgrade::on(&mut request))
                .ok()
                .unwrap();
            async { Ok::<_, std::convert::Infallible>(Response::new(empty_body())) }
        });
        let driver = tokio::spawn(
            hyper::server::conn::http1::Builder::new()
                .serve_connection(TokioIo::new(server), service)
                .with_upgrades(),
        );
        client
            .write_all(b"CONNECT localhost:80 HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .await?;
        client.flush().await?;
        let mut header = Vec::new();
        while !header.ends_with(b"\r\n\r\n") {
            header.push(client.read_u8().await?)
        }
        let upgraded = upgrade.await.unwrap().await.unwrap();
        driver.await.unwrap().unwrap();
        suite::exchange(
            HyperUpgradedStream {
                io: Mutex::new(TokioIo::new(upgraded)),
                peer: None,
            },
            client,
        )
        .await
    })
);
