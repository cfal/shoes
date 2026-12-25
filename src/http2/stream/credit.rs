use bytes::Bytes;
use std::io;
use std::task::{Context, Poll, ready};
use tokio::io::ReadBuf;

pub(crate) fn poll_data(
    recv: &mut h2::RecvStream,
    cx: &mut Context<'_>,
) -> Poll<Result<Option<Bytes>, h2::Error>> {
    // Bounds work for padding-only peers without treating empty DATA as EOF.
    for _ in 0..32 {
        match ready!(recv.poll_data(cx)).transpose()? {
            Some(data) if data.is_empty() => continue,
            data => return Poll::Ready(Ok(data)),
        }
    }
    cx.waker().wake_by_ref();
    Poll::Pending
}

pub(crate) fn poll_read(
    recv: &mut h2::RecvStream,
    buffered: &mut Bytes,
    cx: &mut Context<'_>,
    buf: &mut ReadBuf<'_>,
) -> Poll<Result<(), h2::Error>> {
    if buf.remaining() == 0 {
        return Poll::Ready(Ok(()));
    }
    if buffered.is_empty() {
        let Some(data) = ready!(poll_data(recv, cx))? else {
            return Poll::Ready(Ok(()));
        };
        *buffered = data;
    }
    let count = buf.remaining().min(buffered.len());
    recv.flow_control().release_capacity(count)?;
    buf.put_slice(&buffered.split_to(count));
    Poll::Ready(Ok(()))
}

pub(crate) fn poll_credit(
    send: &mut h2::SendStream<Bytes>,
    cx: &mut Context<'_>,
    map_error: impl FnOnce(h2::Error) -> io::Error,
) -> Poll<io::Result<usize>> {
    loop {
        // h2 only notifies on increases, including after a cancelled reservation.
        let capacity = send.capacity();
        if capacity > 0 {
            return Poll::Ready(Ok(capacity));
        }
        match std::task::ready!(send.poll_capacity(cx)) {
            Some(Ok(_)) => continue,
            Some(Err(e)) => return Poll::Ready(Err(map_error(e))),
            None => {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "H2 stream closed",
                )));
            }
        }
    }
}

pub(crate) fn poll_write(
    send: &mut h2::SendStream<Bytes>,
    cx: &mut Context<'_>,
    buf: &[u8],
    map: impl Fn(&'static str, h2::Error) -> io::Error,
) -> Poll<io::Result<usize>> {
    send.reserve_capacity(buf.len());
    let capacity = ready!(poll_credit(send, cx, |e| map("H2 poll_capacity error", e)))?;
    let n = capacity.min(buf.len());
    send.send_data(Bytes::copy_from_slice(&buf[..n]), false)
        .map_err(|e| map("H2 send_data failed", e))?;
    Poll::Ready(Ok(n))
}

#[cfg(test)]
pub(crate) mod tests {
    use bytes::Bytes;
    use std::{io, pin::Pin, task::Poll};
    use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

    type Make<S> = fn(h2::SendStream<Bytes>, h2::RecvStream) -> S;

    pub(crate) fn consume_grant(send: &mut h2::SendStream<Bytes>) {
        // Leaves assigned credit available without another increase notification.
        let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
        assert!(
            matches!(send.poll_capacity(&mut cx), Poll::Ready(Some(Ok(n))) if n == send.capacity())
        );
    }

    pub(crate) async fn cancelled<S: AsyncWrite + Unpin>(
        make: Make<S>,
        capacity: fn(&S) -> usize,
        consume: fn(&mut S),
    ) {
        use tokio::sync::{mpsc, oneshot};
        use tokio::task::JoinSet;
        use tokio::time::{Duration, timeout};

        timeout(Duration::from_secs(5), async {
            let (client, server) = tokio::io::duplex(8192);
            let (accepted_tx, mut accepted_rx) = mpsc::channel(3);
            let (release_tx, release_rx) = oneshot::channel();
            let (updated_tx, updated_rx) = oneshot::channel();
            let mut drivers = JoinSet::new();
            drivers.spawn(async move {
                let mut connection = h2::server::Builder::new()
                    .initial_window_size(0)
                    .handshake::<_, Bytes>(server)
                    .await
                    .unwrap();
                for _ in 0..3 {
                    let (request, mut response) = connection.accept().await.unwrap().unwrap();
                    let send = response
                        .send_response(http::Response::new(()), false)
                        .unwrap();
                    accepted_tx.send((send, request.into_body())).await.unwrap();
                }
                tokio::select! {
                    result = release_rx => result.unwrap(),
                    _ = connection.accept() => panic!("unexpected stream"),
                }
                connection.set_initial_window_size(64).unwrap();
                updated_tx.send(()).unwrap();
                while connection.accept().await.is_some() {}
            });
            let (mut request, mut connection) = h2::client::handshake(client).await.unwrap();
            let mut ping = connection.ping_pong().unwrap();
            drivers.spawn(async move { connection.await.unwrap() });
            let mut streams = Vec::new();
            let mut peers = Vec::new();
            for _ in 0..3 {
                request = request.ready().await.unwrap();
                let (response, send) = request
                    .send_request(
                        http::Request::builder()
                            .method("CONNECT")
                            .uri("example.com:443")
                            .body(())
                            .unwrap(),
                        false,
                    )
                    .unwrap();
                let recv = response.await.unwrap().into_body();
                peers.push(accepted_rx.recv().await.unwrap());
                let mut stream = make(send, recv);
                std::future::poll_fn(|cx| {
                    assert!(Pin::new(&mut stream).poll_write(cx, &[42; 64]).is_pending());
                    Poll::Ready(())
                })
                .await;
                streams.push(stream);
            }

            release_tx.send(()).unwrap();
            updated_rx.await.unwrap();
            // The PING reply fences the server's window update before smaller retries.
            ping.ping(h2::Ping::opaque()).await.unwrap();
            for stream in &mut streams {
                assert_eq!(capacity(stream), 64);
                consume(stream);
                stream.write_all(b"a").await.unwrap();
                assert_eq!(capacity(stream), 0, "surplus credit was not returned");
                timeout(Duration::from_secs(1), stream.write_all(b"b"))
                    .await
                    .expect("write stalled despite unused capacity")
                    .unwrap();
                assert_eq!(stream.write(&[]).await.unwrap(), 0);
                stream.shutdown().await.unwrap();
                assert_eq!(
                    stream.write(b"after shutdown").await.unwrap_err().kind(),
                    io::ErrorKind::BrokenPipe
                );
            }
            for (_send, mut recv) in peers {
                let mut received = Vec::new();
                while let Some(data) = recv.data().await {
                    let data = data.unwrap();
                    received.extend_from_slice(&data);
                    recv.flow_control().release_capacity(data.len()).unwrap();
                }
                assert_eq!(received, b"ab");
            }
            drivers.shutdown().await;
        })
        .await
        .unwrap();
    }

    pub(crate) async fn transfer<S: AsyncWrite + AsyncRead + Unpin + Send + 'static>(
        make: Make<S>,
        window: u32,
        read_size: Option<usize>,
        used: fn(&mut S) -> usize,
    ) {
        tokio::time::timeout(std::time::Duration::from_secs(60), async {
            let (a, b) = tokio::io::duplex(256 * 1024);
            let (client, driver) = h2::client::handshake(a).await.unwrap();
            let client_task = tokio::spawn(driver);
            let mut server = h2::server::Builder::new()
                .initial_window_size(window)
                .handshake::<_, Bytes>(b)
                .await
                .unwrap();
            let mut client = client.ready().await.unwrap();
            let mut pairs = Vec::new();
            for _ in 0..4 {
                let (response, send) = client.send_request(http::Request::new(()), false).unwrap();
                let (req, mut respond) = server.accept().await.unwrap().unwrap();
                let reply = respond
                    .send_response(http::Response::new(()), false)
                    .unwrap();
                pairs.push((response, send, make(reply, req.into_body())));
            }
            let server_task = tokio::spawn(async move { while server.accept().await.is_some() {} });
            let mut streams = Vec::new();
            for (response, send, reader) in pairs {
                streams.push((send, response.await.unwrap().into_body(), reader));
            }
            let start = std::time::Instant::now();
            let mut tasks = tokio::task::JoinSet::new();
            for (mut send, recv, mut reader) in streams {
                tasks.spawn(async move {
                    if read_size.is_none() {
                        send.send_data(Bytes::from_static(b"abc"), false).unwrap();
                        send.send_data(Bytes::new(), false).unwrap();
                        assert_eq!(reader.read_u8().await.unwrap(), b'a');
                        assert_eq!(used(&mut reader), 2);
                    }
                    let mut writer = make(send, recv);
                    let write = async {
                        if read_size.is_some() {
                            let chunk = vec![42; 16384];
                            for _ in 0..512 {
                                writer.write_all(&chunk).await.unwrap();
                            }
                        } else {
                            writer.write_all(b"defghijkl").await.unwrap();
                        }
                        writer.shutdown().await.unwrap();
                    };
                    let read = async {
                        if let Some(size) = read_size {
                            let mut buf = vec![0; size];
                            let mut total = 0;
                            loop {
                                let n = reader.read(&mut buf).await.unwrap();
                                if n == 0 {
                                    break;
                                }
                                total += n;
                            }
                            assert_eq!(total, 8 * 1024 * 1024);
                        } else {
                            let mut bytes = Vec::new();
                            reader.read_to_end(&mut bytes).await.unwrap();
                            assert_eq!(bytes, b"bcdefghijkl");
                            assert_eq!(used(&mut reader), 0);
                        }
                    };
                    tokio::join!(write, read);
                });
            }
            while let Some(result) = tasks.join_next().await {
                result.unwrap();
            }
            if let Some(size) = read_size {
                eprintln!(
                    "{} four streams {size} byte reads {:.2} MiB/s",
                    std::any::type_name::<S>(),
                    32.0 / start.elapsed().as_secs_f64()
                );
            }
            server_task.abort();
            client_task.abort();
        })
        .await
        .unwrap();
    }
}
