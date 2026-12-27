use super::*;
use crate::async_stream::test_streams::FlushGatedStream;

pub(super) struct Peer {
    path: Path,
    mux: Option<crate::h2mux::H2MuxClientSession>,
    h2: Option<crate::http2::client::H2ClientSession>,
    any: Option<Arc<crate::anytls::AnyTlsSession>>,
    status: Option<u16>,
    io: Box<dyn AsyncStream>,
    tasks: JoinSet<()>,
}

impl Peer {
    pub async fn open(
        path: Path,
        target: NetLocation,
        selector: Arc<ClientProxySelector>,
        resolver: Arc<dyn Resolver>,
    ) -> Self {
        Self::with_prefix(path, target, selector, resolver, Vec::new(), 8192).await
    }

    pub(super) async fn with_prefix(
        path: Path,
        target: NetLocation,
        selector: Arc<ClientProxySelector>,
        resolver: Arc<dyn Resolver>,
        prefix: Vec<u8>,
        capacity: usize,
    ) -> Self {
        let (server, client) = duplex(capacity);
        let mut tasks = JoinSet::new();
        let mut peer = Self {
            path,
            status: None,
            mux: None,
            h2: None,
            any: None,
            io: Box::new(client),
            tasks: JoinSet::new(),
        };
        match path {
            Socks | Http => {
                let handler: Arc<dyn TcpServerHandler> = if path == Socks {
                    Arc::new(crate::socks_handler::SocksTcpServerHandler::new(
                        None,
                        false,
                        "0.0.0.0".parse().unwrap(),
                        selector,
                        resolver.clone(),
                    ))
                } else {
                    Arc::new(crate::http_handler::HttpTcpServerHandler::new(
                        None,
                        selector,
                        resolver.clone(),
                    ))
                };
                tasks.spawn(async move {
                    let server = crate::async_stream::test_streams::FlushGatedStream::new(server);
                    let _ = crate::tcp::tcp_server::process_stream(server, handler, resolver).await;
                });
                if path == Socks {
                    peer.io.write_all(&[5, 1, 0]).await.unwrap();
                    peer.expect(&[5, 0]).await;
                    let mut req = vec![5, 1, 0];
                    req.extend(crate::socks_handler::write_location_to_vec(&target).unwrap());
                    req.extend(prefix);
                    peer.io.write_all(&req).await.unwrap();
                } else {
                    let mut req =
                        format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n").into_bytes();
                    req.extend(prefix);
                    peer.io.write_all(&req).await.unwrap();
                }
            }
            Tuic | Hy2 => {
                tasks.spawn(async move {
                    let _ = if path == Tuic {
                        crate::tuic::server::relay_tcp_stream(
                            Box::new(FlushGatedStream::new(server)),
                            target,
                            prefix,
                            selector,
                            resolver,
                        )
                        .await
                    } else {
                        crate::hysteria2::server::relay_tcp_stream(
                            Box::new(FlushGatedStream::new(server)),
                            target,
                            prefix,
                            selector,
                            resolver,
                        )
                        .await
                    };
                });
            }
            #[cfg(unix)]
            Stack => {
                tasks.spawn(async move {
                    let _ = crate::tun::handle_tcp_connection(
                        FlushGatedStream::new(server),
                        target,
                        selector,
                        resolver,
                        None,
                    )
                    .await;
                });
            }
            H2 => {
                tasks.spawn(async move {
                    let _ = crate::http2::server::serve(Box::new(server), None, selector, resolver)
                        .await;
                });
                let mut session =
                    crate::http2::client::H2ClientSession::new(peer.io, Some(16 * 1024), 100)
                        .await
                        .unwrap();
                let request = http::Request::builder()
                    .method(http::Method::CONNECT)
                    .uri(target.to_string())
                    .body(())
                    .unwrap();
                let (parts, stream) = session.open(request).await.unwrap();
                peer.io = Box::new(stream);
                peer.status = Some(parts.status.as_u16());
                peer.h2 = Some(session);
            }
            Mux => {
                tasks.spawn(async move {
                    let _ =
                        crate::h2mux::handle_h2mux_session(server, None, false, selector, resolver)
                            .await;
                });
                let mut session =
                    crate::h2mux::H2MuxClientSession::new(peer.io, &Default::default())
                        .await
                        .unwrap();
                peer.io = session.open_tcp(&target).await.unwrap();
                peer.mux = Some(session);
                assert_eq!(peer.io.write(&[]).await.unwrap(), 0);
            }
            Naive => {
                tasks.spawn(crate::naiveproxy::contract_server(
                    server, selector, resolver,
                ));
                peer.io.write_all(format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\nProxy-Authorization: Basic dXNlcjpwYXNz\r\n\r\n").as_bytes()).await.unwrap();
            }
            Any => {
                let padding = crate::anytls::PaddingFactory::default_factory();
                let settings = format!("v=2\npadding-md5={}", padding.md5());
                let session = crate::anytls::AnyTlsSession::new_server_with_initial_data(
                    server,
                    padding,
                    resolver,
                    selector,
                    false,
                    "test".into(),
                    None,
                );
                peer.any = Some(session.clone());
                tasks.spawn(async move {
                    let _ = session.run().await;
                });
                peer.frame(4, 0, settings.as_bytes()).await;
                assert_eq!(peer.read_frame(0).await.0, 10);
                peer.frame(1, 2, &[]).await;
                peer.send(&crate::socks_handler::write_location_to_vec(&target).unwrap())
                    .await;
            }
        }
        peer.tasks = tasks;
        peer
    }

    pub(super) async fn frame(&mut self, cmd: u8, id: u32, data: &[u8]) {
        self.io.write_u8(cmd).await.unwrap();
        self.io.write_u32(id).await.unwrap();
        self.io
            .write_u16(data.len().try_into().unwrap())
            .await
            .unwrap();
        self.io.write_all(data).await.unwrap();
    }
    pub(super) async fn read_frame(&mut self, id: u32) -> (u8, Vec<u8>) {
        let cmd = self.io.read_u8().await.unwrap();
        assert_eq!(self.io.read_u32().await.unwrap(), id);
        let mut data = vec![0; self.io.read_u16().await.unwrap() as usize];
        self.io.read_exact(&mut data).await.unwrap();
        (cmd, data)
    }
    pub(super) async fn expect(&mut self, bytes: &[u8]) {
        let mut actual = vec![0; bytes.len()];
        self.io.read_exact(&mut actual).await.unwrap();
        assert_eq!(actual, bytes);
    }
    pub async fn reply(&mut self, expected: Reply) {
        match expected {
            Reply::Socks(0) => self.expect(&[5, 0, 0, 1, 127, 0, 0, 1, 255, 255]).await,
            Reply::Socks(code) => self.expect(&[5, code, 0, 1, 0, 0, 0, 0, 0, 0]).await,
            Status(code) if self.path == H2 => assert_eq!(self.status, Some(code)),
            Status(200) if self.path == Http => {
                self.expect(b"HTTP/1.1 200 Connection established\r\n\r\n")
                    .await
            }
            Status(200) => {
                self.expect(b"HTTP/1.1 200 OK\r\n").await;
                let mut header = vec![13, 10];
                while !header.ends_with(b"\r\n\r\n") {
                    header.push(self.io.read_u8().await.unwrap());
                }
            }
            Hy(msg) => {
                self.expect(&[u8::from(!msg.is_empty()), msg.len() as u8])
                    .await;
                self.expect(msg.as_bytes()).await;
                let n = self.io.read_u8().await.unwrap();
                assert!(n <= 63);
                self.io.read_exact(&mut vec![0; n as usize]).await.unwrap();
            }
            Ack(msg) => assert_eq!(self.read_frame(2).await, (7, msg.as_bytes().to_vec())),
            Silent | Reject | Reset => {}
            _ => panic!("unexpected status"),
        }
    }
    pub async fn send(&mut self, data: &[u8]) {
        if self.path == Any {
            self.frame(2, 2, data).await;
        } else {
            self.io.write_all(data).await.unwrap();
        }
    }
    pub async fn fin(&mut self) {
        if self.path == Any {
            self.frame(3, 2, &[]).await;
        } else {
            self.io.shutdown().await.unwrap();
        }
    }
    pub async fn receive(&mut self, len: usize) -> Vec<u8> {
        let mut actual = Vec::new();
        if self.path == Any {
            while actual.len() < len {
                let (cmd, data) = self.read_frame(2).await;
                assert_eq!(cmd, 2);
                actual.extend(data);
            }
        } else {
            actual.resize(len, 0);
            self.io.read_exact(&mut actual).await.unwrap();
        }
        actual
    }
    pub async fn end(&mut self, expected: Reply) {
        self.drain_end(expected, false).await;
    }
    pub async fn drain_end(&mut self, expected: Reply, early: bool) {
        if early && self.path == Any {
            // Full outgoing queue prevents the best-effort FIN from being enqueued.
            for _ in 0..64 {
                let (cmd, data) = self.read_frame(2).await;
                assert_eq!(cmd, 2);
                assert!(data.iter().all(|b| *b == 42));
            }
            assert!(
                timeout(Duration::from_millis(10), self.io.read_u8())
                    .await
                    .is_err()
            );
            return;
        }
        if self.path == Any {
            assert_eq!(expected, Fin);
            assert_eq!(self.read_frame(2).await, (3, vec![]));
            return;
        }
        let mut extra = vec![];
        let result = self.io.read_to_end(&mut extra).await;
        if early {
            assert!(extra.len() < 5 * 1024 * 1024 && extra.iter().all(|b| *b == 42));
        } else {
            assert!(extra.is_empty(), "unexpected {} bytes", extra.len());
        }
        match expected {
            Reset if self.path == H2 => {
                let error = result.unwrap_err();
                let reset = error
                    .get_ref()
                    .unwrap()
                    .downcast_ref::<h2::Error>()
                    .unwrap();
                assert_eq!(reset.reason(), Some(h2::Reason::CANCEL));
            }
            Reject => assert_eq!(
                result.unwrap_err().to_string(),
                format!("Stream to {TARGET} rejected: Connection blocked by rules")
            ),
            Reset if self.path == Mux => {
                let msg = result.unwrap_err().to_string();
                assert!(
                    msg.ends_with(&format!("stream error received: {}", h2::Reason::CANCEL)),
                    "{msg}"
                );
            }
            Silent => {
                result.unwrap();
            }
            _ => panic!("unhandled ending {expected:?}"),
        }
    }
}

impl Peer {
    pub async fn payload_to_end(&mut self) -> Vec<u8> {
        let mut bytes = vec![];
        if self.path == Any {
            loop {
                let (cmd, data) = self.read_frame(2).await;
                if cmd == 3 {
                    assert!(data.is_empty());
                    break;
                }
                assert_eq!(cmd, 2);
                bytes.extend(data);
            }
        } else {
            self.io.read_to_end(&mut bytes).await.unwrap();
        }
        bytes
    }
    pub async fn reset(&mut self) {
        if self.path == Any {
            self.fin().await;
        } else {
            self.io = Box::new(duplex(1).0);
        }
    }
    pub async fn finish(mut self) {
        fn check(result: Result<(), tokio::task::JoinError>) {
            match result {
                Ok(()) => {}
                Err(error) if error.is_cancelled() => {}
                Err(error) => panic!("relay task panicked: {error}"),
            }
        }

        if matches!(self.path, H2 | Mux | Any) {
            // Keeps sessions open until streams release their permits.
            while stream_budget().unwrap().snapshot().active != 0 {
                tokio::select! {
                    result = self.tasks.join_next() => {
                        check(result.expect("relay tasks ended with active streams"));
                    }
                    _ = sleep(Duration::from_millis(10)) => {}
                }
            }
        } else {
            // Keeps the client open until the relay finishes.
            let result = self.tasks.join_next().await.expect("relay task missing");
            check(result);
        }
        if let Some(session) = self.any.take() {
            session.close().await;
        }
        drop(self.io);
        drop(self.h2.take());
        drop(self.mux.take());
        while let Some(result) = self.tasks.join_next().await {
            check(result);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    #[should_panic(expected = "relay task panicked")]
    async fn finish_rejects_relay_task_panics() {
        let _clear = Clear;
        LOCAL.set(Some(Arc::new(Budget::new(None))));
        let mut tasks = JoinSet::new();
        tasks.spawn(async { panic!("relay failure") });
        let peer = Peer {
            path: H2,
            mux: None,
            h2: None,
            any: None,
            status: None,
            io: Box::new(duplex(1).0),
            tasks,
        };
        peer.finish().await;
    }
}
