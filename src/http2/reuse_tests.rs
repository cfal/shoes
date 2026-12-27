use std::io;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use shoes_test_support::HANG_LIMIT;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::Semaphore;
use tokio::task::JoinHandle;

use crate::address::{NetLocation, ResolvedLocation};
use crate::async_stream::AsyncStream;
use crate::config::HttpVersion;
use crate::http_handler::HttpTcpClientHandler;
use crate::http_handler::h2_tests::{goaware_marker_carrier, marker_carrier, transport};
use crate::naiveproxy::NaiveProxyTcpClientHandler;
use crate::tcp::tcp_handler::{ClientTransport, TcpClientHandler};

enum Client {
    Http(HttpTcpClientHandler),
    Naive(NaiveProxyTcpClientHandler),
}

impl Client {
    fn all() -> Vec<Self> {
        vec![
            Self::Http(HttpTcpClientHandler::new(None, None, HttpVersion::H2)),
            Self::Naive(NaiveProxyTcpClientHandler::new("user", "pass", false)),
        ]
    }

    fn name(&self) -> &'static str {
        match self {
            Self::Http(_) => "http",
            Self::Naive(_) => "naive",
        }
    }

    async fn open(
        &self,
        transport: ClientTransport<'static>,
        target: ResolvedLocation,
    ) -> io::Result<Box<dyn AsyncStream>> {
        match self {
            Self::Http(handler) => handler.connect_client_tcp(transport, target).await,
            Self::Naive(handler) => handler.connect_client_tcp(transport, target).await,
        }
        .map(|result| result.client_stream)
    }
}

fn target() -> ResolvedLocation {
    NetLocation::from_str("example.com:443", None)
        .unwrap()
        .into()
}

fn counted(
    transport: ClientTransport<'static>,
    dials: &Arc<AtomicUsize>,
) -> ClientTransport<'static> {
    let dials = dials.clone();
    let ClientTransport { route, open } = transport;
    ClientTransport {
        route,
        open: Box::pin(async move {
            dials.fetch_add(1, Ordering::SeqCst);
            open.await
        }),
    }
}

fn abort_all(servers: Vec<JoinHandle<()>>) {
    for server in servers {
        server.abort();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn invalid_target_is_not_retried() {
    for client in Client::all() {
        let (stream, server) = marker_carrier(10, b'A', false);
        let mut first = client
            .open(transport(1, Some(stream)), target())
            .await
            .unwrap();
        assert_eq!(first.read_u8().await.unwrap(), b'A');
        let dials = Arc::new(AtomicUsize::new(0));
        let (replacement, replacement_server) = marker_carrier(10, b'B', false);
        let target = NetLocation::from_str("/example:443", None).unwrap().into();
        let result = tokio::time::timeout(
            HANG_LIMIT,
            client.open(counted(transport(1, Some(replacement)), &dials), target),
        )
        .await
        .unwrap();
        assert!(result.is_err(), "{}", client.name());
        assert_eq!(dials.load(Ordering::SeqCst), 0, "{}", client.name());
        abort_all(vec![server, replacement_server]);
    }
}

#[tokio::test]
async fn handlers_share_a_cold_dial() {
    tokio::time::timeout(HANG_LIMIT, async {
        for client in Client::all() {
            let dials = Arc::new(AtomicUsize::new(0));
            let mut servers = Vec::new();
            let mut transports = Vec::new();
            for _ in 0..8 {
                let (stream, server) = marker_carrier(10, b'A', false);
                servers.push(server);
                transports.push(counted(transport(1, Some(stream)), &dials));
            }
            let mut burst = Box::pin(futures::future::join_all(
                transports
                    .into_iter()
                    .map(|transport| client.open(transport, target())),
            ));
            assert!(futures::poll!(&mut burst).is_pending());
            assert_eq!(dials.load(Ordering::SeqCst), 1, "{}", client.name());
            for stream in burst.await {
                let mut stream = stream.unwrap();
                assert_eq!(stream.read_u8().await.unwrap(), b'A');
            }
            assert_eq!(dials.load(Ordering::SeqCst), 1, "{}", client.name());
            abort_all(servers);
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn joined_dial_preserves_each_clients_stream_limit_policy() {
    tokio::time::timeout(HANG_LIMIT, async {
        for client in Client::all() {
            let dials = Arc::new(AtomicUsize::new(0));
            let gate = Arc::new(Semaphore::new(0));
            let (first, first_server) = marker_carrier(1, b'A', false);
            let mut first_transport = counted(transport(1, Some(first)), &dials);
            let gate_open = gate.clone();
            let ClientTransport { route, open } = first_transport;
            first_transport = ClientTransport {
                route,
                open: Box::pin(async move {
                    let stream = open.await?;
                    gate_open.acquire().await.unwrap().forget();
                    Ok(stream)
                }),
            };
            let (second, second_server) = marker_carrier(1, b'B', false);
            let second_transport = counted(transport(1, Some(second)), &dials);
            let first_open = client.open(first_transport, target());
            tokio::pin!(first_open);
            assert!(futures::poll!(&mut first_open).is_pending());
            let second_open = client.open(second_transport, target());
            tokio::pin!(second_open);
            assert!(futures::poll!(&mut second_open).is_pending());
            assert_eq!(dials.load(Ordering::SeqCst), 1);
            gate.add_permits(1);
            let mut first = first_open.await.unwrap();
            assert_eq!(first.read_u8().await.unwrap(), b'A');
            match client {
                Client::Http(_) => {
                    let mut second = second_open.await.unwrap();
                    assert_eq!(dials.load(Ordering::SeqCst), 2);
                    assert_eq!(second.read_u8().await.unwrap(), b'B');
                }
                Client::Naive(_) => {
                    assert!(futures::poll!(&mut second_open).is_pending());
                    assert_eq!(dials.load(Ordering::SeqCst), 1);
                    drop(first);
                    let mut second = second_open.await.unwrap();
                    assert_eq!(second.read_u8().await.unwrap(), b'A');
                }
            }
            abort_all(vec![first_server, second_server]);
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn naive_waiter_recovers_from_goaway_and_aborted_driver() {
    #[derive(Clone, Copy, PartialEq)]
    enum End {
        Goaway,
        Aborted,
    }
    for end in [End::Goaway, End::Aborted] {
        tokio::time::timeout(HANG_LIMIT, async {
            let handler = NaiveProxyTcpClientHandler::new("user", "pass", false);
            let (first, first_server, goaway) = if end == End::Goaway {
                let signal = Arc::new(tokio::sync::Notify::new());
                let (stream, server) = goaware_marker_carrier(1, b'A', signal.clone());
                (stream, server, Some(signal))
            } else {
                let (stream, server) = marker_carrier(1, b'A', false);
                (stream, server, None)
            };
            let network = crate::network_tasks::NetworkLifetime::default();
            let mut first = if end == End::Aborted {
                network
                    .scope(handler.connect_client_tcp(transport(1, Some(first)), target()))
                    .await
            } else {
                handler
                    .connect_client_tcp(transport(1, Some(first)), target())
                    .await
            }
            .unwrap()
            .client_stream;
            assert_eq!(first.read_u8().await.unwrap(), b'A');
            let dials = Arc::new(AtomicUsize::new(0));
            let (second, second_server) = marker_carrier(1, b'B', false);
            let waiting =
                handler.connect_client_tcp(counted(transport(1, Some(second)), &dials), target());
            tokio::pin!(waiting);
            assert!(futures::poll!(&mut waiting).is_pending());
            assert_eq!(dials.load(Ordering::SeqCst), 0);
            match end {
                End::Goaway => goaway.unwrap().notify_one(),
                End::Aborted => network.cancel(),
            }
            let mut second = waiting.await.unwrap().client_stream;
            assert_eq!(second.read_u8().await.unwrap(), b'B');
            if end == End::Goaway {
                first.shutdown().await.unwrap();
                assert_eq!(first.read(&mut [0]).await.unwrap(), 0);
            }
            first_server.abort();
            let _ = first_server.await;
            second_server.abort();
            let _ = second_server.await;
        })
        .await
        .unwrap();
    }
}

#[tokio::test(start_paused = true)]
async fn naive_waiter_recovers_from_keepalive_retirement() {
    let handler = NaiveProxyTcpClientHandler::new("user", "pass", false);
    let (client, peer) = tokio::io::duplex(8192);
    let (pause_tx, pause_rx) = tokio::sync::oneshot::channel();
    let (paused_tx, paused_rx) = tokio::sync::oneshot::channel();
    let (resume_tx, resume_rx) = tokio::sync::oneshot::channel();
    let first_server = tokio::spawn(async move {
        let mut connection = h2::server::Builder::new()
            .max_concurrent_streams(1)
            .handshake(peer)
            .await
            .unwrap();
        let (request, mut respond) = connection.accept().await.unwrap().unwrap();
        let send = respond
            .send_response(http::Response::new(()), false)
            .unwrap();
        let mut tasks = tokio::task::JoinSet::new();
        tasks.spawn(async move {
            let mut stream = crate::http2::stream::H2MultiStream::new(send, request.into_body());
            let mut data = Vec::new();
            stream.read_to_end(&mut data).await.unwrap();
            stream.write_all(&data).await.unwrap();
            stream.shutdown().await.unwrap();
        });
        tokio::select! {
            _ = connection.accept() => panic!("unexpected request"),
            _ = pause_rx => {},
        }
        paused_tx.send(()).unwrap();
        resume_rx.await.unwrap();
        while connection.accept().await.is_some() {}
    });
    let mut first = handler
        .connect_client_tcp(transport(1, Some(client)), target())
        .await
        .unwrap()
        .client_stream;
    pause_tx.send(()).unwrap();
    paused_rx.await.unwrap();
    let dials = Arc::new(AtomicUsize::new(0));
    let (replacement, second_server) = marker_carrier(1, b'B', false);
    let waiting =
        handler.connect_client_tcp(counted(transport(1, Some(replacement)), &dials), target());
    tokio::pin!(waiting);
    assert!(futures::poll!(&mut waiting).is_pending());
    assert_eq!(dials.load(Ordering::SeqCst), 0);
    tokio::time::sleep(std::time::Duration::from_secs(46)).await;
    let mut second = tokio::time::timeout(HANG_LIMIT, waiting)
        .await
        .unwrap()
        .unwrap()
        .client_stream;
    assert_eq!(second.read_u8().await.unwrap(), b'B');
    assert_eq!(dials.load(Ordering::SeqCst), 1);
    resume_tx.send(()).unwrap();
    first.write_all(b"tail").await.unwrap();
    first.shutdown().await.unwrap();
    let mut data = Vec::new();
    first.read_to_end(&mut data).await.unwrap();
    assert_eq!(data, b"tail");
    abort_all(vec![first_server, second_server]);
}

#[tokio::test]
async fn cancelled_naive_waiter_sends_no_connect() {
    tokio::time::timeout(HANG_LIMIT, async {
        let handler = NaiveProxyTcpClientHandler::new("user", "pass", false);
        let accepted = Arc::new(AtomicUsize::new(0));
        let (stream, peer) = tokio::io::duplex(8192);
        let (fence_tx, fence_rx) = tokio::sync::oneshot::channel();
        let count = accepted.clone();
        let server = tokio::spawn(async move {
            let mut connection = h2::server::Builder::new()
                .max_concurrent_streams(1)
                .handshake(peer)
                .await
                .unwrap();
            let (request, mut respond) = connection.accept().await.unwrap().unwrap();
            count.fetch_add(1, Ordering::SeqCst);
            let send = respond
                .send_response(http::Response::new(()), false)
                .unwrap();
            let mut stream = crate::http2::stream::H2MultiStream::new(send, request.into_body());
            stream.write_all(b"A").await.unwrap();
            let read = async {
                let _ = stream.read_to_end(&mut Vec::new()).await;
                let _ = stream.shutdown().await;
            };
            tokio::pin!(read);
            tokio::select! {
                _ = &mut read => {}
                incoming = connection.accept() => {
                    if incoming.is_some() {
                        count.fetch_add(1, Ordering::SeqCst);
                    }
                    return;
                }
            }
            let mut ping = connection.ping_pong().unwrap();
            tokio::select! {
                biased;
                incoming = connection.accept() => {
                    if incoming.is_some() {
                        count.fetch_add(1, Ordering::SeqCst);
                    }
                    return;
                }
                _ = fence_rx => {}
            }
            tokio::select! {
                biased;
                incoming = connection.accept() => {
                    if incoming.is_some() {
                        count.fetch_add(1, Ordering::SeqCst);
                    }
                }
                result = ping.ping(h2::Ping::opaque()) => {
                    result.unwrap();
                }
            }
        });
        let mut first = handler
            .connect_client_tcp(transport(1, Some(stream)), target())
            .await
            .unwrap()
            .client_stream;
        assert_eq!(first.read_u8().await.unwrap(), b'A');
        {
            let waiting = handler.connect_client_tcp(transport(1, None), target());
            tokio::pin!(waiting);
            assert!(futures::poll!(&mut waiting).is_pending());
        }
        drop(first);
        fence_tx.send(()).unwrap();
        server.await.unwrap();
        assert_eq!(accepted.load(Ordering::SeqCst), 1);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn cold_burst_above_the_initial_limit_follows_client_policy() {
    tokio::time::timeout(HANG_LIMIT, async {
        for client in Client::all() {
            let client = Arc::new(client);
            let dials = Arc::new(AtomicUsize::new(0));
            let mut servers = Vec::new();
            let mut tasks = tokio::task::JoinSet::new();
            for _ in 0..101 {
                let (stream, server) = marker_carrier(100, b'A', false);
                servers.push(server);
                let transport = counted(transport(1, Some(stream)), &dials);
                let client = client.clone();
                tasks.spawn(async move { client.open(transport, target()).await });
            }
            let expected = match &*client {
                Client::Http(_) => 101,
                Client::Naive(_) => 100,
            };
            let mut streams = Vec::new();
            for _ in 0..expected {
                streams.push(tasks.join_next().await.unwrap().unwrap().unwrap());
            }
            let expected_dials = match &*client {
                Client::Http(_) => 2,
                Client::Naive(_) => 1,
            };
            assert_eq!(
                dials.load(Ordering::SeqCst),
                expected_dials,
                "{}",
                client.name()
            );
            if matches!(&*client, Client::Naive(_)) {
                drop(streams.remove(0));
                let mut last = tasks.join_next().await.unwrap().unwrap().unwrap();
                assert_eq!(last.read_u8().await.unwrap(), b'A');
            }
            assert_eq!(
                dials.load(Ordering::SeqCst),
                expected_dials,
                "{}",
                client.name()
            );
            abort_all(servers);
        }
    })
    .await
    .unwrap();
}
