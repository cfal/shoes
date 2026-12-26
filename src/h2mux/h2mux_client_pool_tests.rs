use super::*;
use crate::address::{Address, NetLocation, ResolvedLocation};
use crate::async_stream::AsyncStream;
use crate::h2mux::H2MuxOptions;
use crate::h2mux::h2mux_client_handler::H2MuxClientHandler;
use crate::h2mux::h2mux_protocol::{SessionRequest, StreamRequest};
use crate::h2mux::h2mux_server_stream::H2MuxServerStream;
use crate::h2mux::h2mux_stream::H2MuxStream;
use crate::port_forward_handler::PortForwardClientHandler;
use crate::stream_contract::{flush, receive, send};
use crate::tcp::carrier_dialer::RouteKey;
use crate::tcp::tcp_handler::{ClientTransport, TcpClientHandler};
use shoes_test_support::HANG_LIMIT;
use std::sync::atomic::{AtomicUsize, Ordering};
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};
use tokio::sync::{Notify, Semaphore, oneshot};
use tokio::task::{JoinHandle, JoinSet};
use tokio::time::timeout;

/// Dials echoing H2MUX servers and counts the connections.
#[derive(Clone)]
struct Server {
    max_streams: u32,
    dials: Arc<AtomicUsize>,
    gate: Arc<Semaphore>,
    goaway: Arc<Notify>,
    connections: Arc<Mutex<Vec<JoinHandle<()>>>>,
}

impl Server {
    fn new() -> Self {
        Self {
            max_streams: 1000,
            dials: Arc::default(),
            gate: Arc::new(Semaphore::new(Semaphore::MAX_PERMITS)),
            goaway: Arc::default(),
            connections: Arc::default(),
        }
    }

    /// Holds every dial until permits are added to the gate.
    fn gated() -> Self {
        Self {
            gate: Arc::new(Semaphore::new(0)),
            ..Self::new()
        }
    }

    fn transport(&self, route: usize) -> ClientTransport<'static> {
        let server = self.clone();
        ClientTransport {
            route: crate::http_handler::h2_tests::transport(route, None).route,
            open: Box::pin(async move {
                server.dials.fetch_add(1, Ordering::SeqCst);
                server.gate.acquire().await.unwrap().forget();
                let (client, peer) = tokio::io::duplex(65536);
                let connection = tokio::spawn(server.clone().serve(peer));
                server.connections.lock().push(connection);
                Ok(Box::new(client) as Box<dyn AsyncStream>)
            }),
        }
    }

    async fn serve(self, mut peer: DuplexStream) {
        SessionRequest::decode(&mut peer).await.unwrap();
        let mut connection = h2::server::Builder::new()
            .max_concurrent_streams(self.max_streams)
            .handshake::<_, bytes::Bytes>(peer)
            .await
            .unwrap();
        let mut streams = JoinSet::new();
        loop {
            tokio::select! {
                () = self.goaway.notified() => connection.graceful_shutdown(),
                request = connection.accept() => {
                    let Some(Ok((request, mut response))) = request else { return };
                    let send = response.send_response(http::Response::new(()), false).unwrap();
                    let mut stream = H2MuxStream::new(send, request.into_body());
                    streams.spawn(async move {
                        if StreamRequest::decode_async(&mut stream).await.is_ok() {
                            let (mut read, mut write) =
                                tokio::io::split(H2MuxServerStream::new(stream));
                            let _ = tokio::io::copy(&mut read, &mut write).await;
                        }
                    });
                }
            }
        }
    }

    fn dials(&self) -> usize {
        self.dials.load(Ordering::SeqCst)
    }
}

fn client(limits: ReuseLimits) -> H2MuxClientHandler {
    H2MuxClientHandler::new(
        Box::new(PortForwardClientHandler),
        H2MuxOptions::default(),
        limits,
    )
}

const ONE_CONNECTION: ReuseLimits = ReuseLimits::Connections {
    max: 1,
    min_streams: 4,
};

fn target() -> ResolvedLocation {
    NetLocation::from_str("example.com:443", None)
        .unwrap()
        .into()
}

async fn open(
    client: &H2MuxClientHandler,
    transport: ClientTransport<'static>,
) -> io::Result<Box<dyn AsyncStream>> {
    client
        .connect_client_tcp(transport.into(), target())
        .await
        .map(|result| result.client_stream)
}

async fn echo(stream: &mut Box<dyn AsyncStream>) {
    stream.write_all(b"ping").await.unwrap();
    let mut reply = [0; 4];
    stream.read_exact(&mut reply).await.unwrap();
    assert_eq!(&reply, b"ping");
}

fn streams(client: &H2MuxClientHandler) -> Vec<usize> {
    let slots = client.pool.slots.lock();
    slots.iter().map(|slot| slot.usage.lock().streams).collect()
}

async fn wait_until_unusable(client: &H2MuxClientHandler) {
    let slot = client.pool.slots.lock()[0].clone();
    while slot.capacity().is_some() {
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
}

#[tokio::test]
async fn streams_spread_over_connections_within_the_limits() {
    let connections = |max, min_streams| ReuseLimits::Connections { max, min_streams };
    timeout(HANG_LIMIT, async {
        for (limits, expected) in [
            (connections(4, 4), vec![4, 1]),
            (connections(4, 4), vec![4, 4, 4, 4]),
            (connections(4, 4), vec![5, 5, 4, 4]),
            (connections(1, 4), vec![9]),
            (connections(3, 0), vec![1]),
            (connections(3, 0), vec![2, 1, 1]),
            (ReuseLimits::Streams { max: 3 }, vec![3, 3, 1]),
        ] {
            let server = Server::new();
            let client = client(limits);
            let mut opened = Vec::new();
            for _ in 0..expected.iter().sum() {
                opened.push(open(&client, server.transport(1)).await.unwrap());
            }
            assert_eq!(streams(&client), expected, "{limits:?}");
            for stream in &mut opened {
                echo(stream).await;
            }

            drop(opened);
            for _ in 0..10 {
                echo(&mut open(&client, server.transport(1)).await.unwrap()).await;
            }
            assert_eq!(server.dials(), expected.len(), "{limits:?}");
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn a_burst_waits_for_connections_that_are_being_dialed() {
    timeout(HANG_LIMIT, async {
        let server = Server::gated();
        let client = client(ReuseLimits::Connections {
            max: 4,
            min_streams: 4,
        });
        let mut burst = Box::pin(futures::future::join_all(
            (0..20).map(|_| open(&client, server.transport(1))),
        ));
        assert!(futures::poll!(&mut burst).is_pending());
        assert_eq!(server.dials(), 4);
        assert_eq!(streams(&client), [5, 5, 5, 5]);
        server.gate.add_permits(4);
        for stream in burst.await {
            echo(&mut stream.unwrap()).await;
        }
        assert_eq!(server.dials(), 4);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn a_waiter_reselects_when_the_server_limit_is_lower() {
    timeout(HANG_LIMIT, async {
        let server = Server {
            max_streams: 1,
            ..Server::gated()
        };
        let client = client(ONE_CONNECTION);
        let mut first = Box::pin(open(&client, server.transport(1)));
        assert!(futures::poll!(&mut first).is_pending());
        let mut second = Box::pin(open(&client, server.transport(1)));
        assert!(futures::poll!(&mut second).is_pending());
        assert_eq!(server.dials(), 1);
        server.gate.add_permits(1);

        let mut first_stream = first.await.unwrap();
        echo(&mut first_stream).await;
        server.gate.add_permits(1);
        let mut second_stream = second.await.unwrap();
        assert_eq!(server.dials(), 2);
        assert_eq!(streams(&client), [1, 1]);
        echo(&mut second_stream).await;
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn a_failed_dial_fails_its_waiters_and_leaves_the_pool_usable() {
    timeout(HANG_LIMIT, async {
        let server = Server::new();
        let client = client(ONE_CONNECTION);
        let release = Arc::new(Notify::new());
        let wait = release.clone();
        let mut failing = server.transport(1);
        failing.open = Box::pin(async move {
            wait.notified().await;
            Err(crate::resources::exhausted())
        });
        let mut requests = Box::pin(async {
            tokio::join!(
                open(&client, failing),
                open(&client, server.transport(1)),
                open(&client, server.transport(1)),
            )
        });
        assert!(futures::poll!(&mut requests).is_pending());
        release.notify_one();
        let (first, second, third) = requests.await;
        for result in [first, second, third] {
            let error = result.err().unwrap();
            assert_eq!(error.kind(), crate::resources::exhausted().kind());
            assert!(crate::resources::is_exhausted(&error), "{error:?}");
        }
        assert_eq!(server.dials(), 0);

        echo(&mut open(&client, server.transport(1)).await.unwrap()).await;
        assert_eq!(server.dials(), 1);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn a_waiter_takes_over_a_cancelled_dial() {
    // DIAL_TIMEOUT would end this stalled dial on its own.
    timeout(DIAL_TIMEOUT - Duration::from_secs(1), async {
        let server = Server::new();
        let client = client(ONE_CONNECTION);
        let mut stalled = server.transport(1);
        stalled.open = Box::pin(std::future::pending());
        let mut first = Box::pin(open(&client, stalled));
        assert!(futures::poll!(&mut first).is_pending());
        let mut second = Box::pin(open(&client, server.transport(1)));
        assert!(futures::poll!(&mut second).is_pending());
        assert_eq!(streams(&client), [2]);

        drop(first);
        echo(&mut second.await.unwrap()).await;
        assert_eq!(server.dials(), 1);
        assert_eq!(streams(&client), [0]);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn a_cancelled_dial_leaves_no_empty_slot() {
    timeout(HANG_LIMIT, async {
        let server = Server::new();
        let client = client(ReuseLimits::Connections {
            max: 2,
            min_streams: 1,
        });
        let mut stalled = server.transport(1);
        stalled.open = Box::pin(std::future::pending());
        let mut first = Box::pin(open(&client, stalled));
        assert!(futures::poll!(&mut first).is_pending());

        let mut second = open(&client, server.transport(1)).await.unwrap();
        echo(&mut second).await;
        drop(second);
        assert_eq!(server.dials(), 1);
        assert_eq!(streams(&client), [1, 0]);
        drop(first);

        let mut third = open(&client, server.transport(1)).await.unwrap();
        assert_eq!(server.dials(), 1);
        assert_eq!(client.pool.slots.lock().len(), 1);
        echo(&mut third).await;
    })
    .await
    .unwrap();
}

#[tokio::test(start_paused = true)]
async fn a_stalled_dial_does_not_hold_its_waiters_for_long() {
    let server = Server::gated();
    let client = client(ONE_CONNECTION);
    let (first, second) = timeout(DIAL_TIMEOUT + Duration::from_secs(1), async {
        tokio::join!(
            open(&client, server.transport(1)),
            open(&client, server.transport(1)),
        )
    })
    .await
    .unwrap();
    for result in [first, second] {
        assert_eq!(result.err().unwrap().kind(), io::ErrorKind::TimedOut);
    }
    assert_eq!(server.dials(), 1);
}

#[tokio::test(start_paused = true)]
async fn only_idle_connections_expire() {
    let server = Server::new();
    let client = client(ONE_CONNECTION);
    let transport = server.transport(1);
    let route = Arc::downgrade(&transport.route);
    let mut stream = open(&client, transport).await.unwrap();
    tokio::time::sleep(Duration::from_secs(600)).await;
    echo(&mut stream).await;
    drop(stream);

    tokio::time::sleep(Duration::from_secs(24)).await;
    echo(&mut open(&client, server.transport(1)).await.unwrap()).await;
    assert_eq!(server.dials(), 1);

    tokio::time::sleep(Duration::from_secs(24)).await;
    assert!(route.upgrade().is_some());
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert!(route.upgrade().is_none());
    let connection = server.connections.lock().remove(0);
    timeout(HANG_LIMIT, connection).await.unwrap().unwrap();

    echo(&mut open(&client, server.transport(1)).await.unwrap()).await;
    assert_eq!(server.dials(), 2);
}

#[tokio::test]
async fn routes_do_not_share_connections_or_limits() {
    timeout(HANG_LIMIT, async {
        let server = Server::new();
        let client = client(ReuseLimits::Connections {
            max: 2,
            min_streams: 1,
        });
        let mut opened = Vec::new();
        for route in [1, 2, 1, 2, 2] {
            opened.push(open(&client, server.transport(route)).await.unwrap());
        }
        assert_eq!(server.dials(), 4);
        assert_eq!(streams(&client), [1, 2, 1, 1]);
        let slots = client.pool.slots.lock().clone();
        assert_eq!(slots[0].route.route_key(), &RouteKey(vec![1]));
        assert_eq!(slots[1].route.route_key(), &RouteKey(vec![2]));
        assert_eq!(slots[2].route.route_key(), &RouteKey(vec![1]));
        assert_eq!(slots[3].route.route_key(), &RouteKey(vec![2]));
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn a_draining_connection_keeps_its_streams_and_takes_no_new_ones() {
    timeout(HANG_LIMIT, async {
        let server = Server::new();
        let client = client(ONE_CONNECTION);
        let mut draining = open(&client, server.transport(1)).await.unwrap();
        echo(&mut draining).await;
        server.goaway.notify_one();
        wait_until_unusable(&client).await;

        echo(&mut open(&client, server.transport(1)).await.unwrap()).await;
        assert_eq!(server.dials(), 2);
        assert_eq!(streams(&client), [0]);
        echo(&mut draining).await;
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn dead_connections_are_replaced() {
    timeout(HANG_LIMIT, async {
        for network_reset in [false, true] {
            let server = Server::new();
            let client = client(ONE_CONNECTION);
            let network = crate::network_tasks::NetworkLifetime::default();
            let mut stream = network
                .scope(open(&client, server.transport(1)))
                .await
                .unwrap();
            echo(&mut stream).await;
            if network_reset {
                network.cancel();
            } else {
                server.connections.lock()[0].abort();
            }
            wait_until_unusable(&client).await;

            echo(&mut open(&client, server.transport(1)).await.unwrap()).await;
            assert_eq!(server.dials(), 2, "network_reset={network_reset}");
            assert_eq!(streams(&client), [0]);
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn a_request_that_was_not_sent_moves_to_a_new_connection() {
    timeout(HANG_LIMIT, async {
        let server = Server::new();
        let client = client(ONE_CONNECTION);
        let (lease, _transport) = client.pool.checkout(server.transport(1).into());
        let (stream, peer) = tokio::io::duplex(65536);
        let session = H2MuxClientSession::new(stream, &H2MuxOptions::default())
            .await
            .unwrap();
        drop(peer);
        while session.is_ready() {
            tokio::task::yield_now().await;
        }
        let (release_tx, release_rx) = oneshot::channel();
        let dialing = client.pool.session(&lease, async {
            release_rx.await.unwrap();
            Ok(session)
        });
        tokio::pin!(dialing);
        assert!(futures::poll!(&mut dialing).is_pending());
        let mut waiter = Box::pin(open(&client, server.transport(1)));
        assert!(futures::poll!(&mut waiter).is_pending());
        release_tx.send(()).unwrap();
        dialing.await.unwrap();
        echo(&mut waiter.await.unwrap()).await;
        assert_eq!(server.dials(), 1);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn warm_reuse_does_not_build_a_deferred_transport() {
    timeout(HANG_LIMIT, async {
        let server = Server::new();
        let client = client(ONE_CONNECTION);
        echo(&mut open(&client, server.transport(1)).await.unwrap()).await;
        let builds = AtomicUsize::new(0);
        let matches = |key: &[usize]| key == [1];
        let build = || {
            builds.fetch_add(1, Ordering::SeqCst);
            server.transport(1)
        };
        let mut stream = client
            .connect_client_tcp(
                TcpTransport::Deferred {
                    matches: &matches,
                    build: &build,
                },
                target(),
            )
            .await
            .unwrap()
            .client_stream;
        assert_eq!(builds.load(Ordering::SeqCst), 0);
        assert_eq!(server.dials(), 1);
        echo(&mut stream).await;
        assert_eq!(builds.load(Ordering::SeqCst), 0);
        assert_eq!(server.dials(), 1);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn an_invalid_target_returns_without_sending_connect() {
    timeout(HANG_LIMIT, async {
        let (stream, mut peer) = tokio::io::duplex(65536);
        let (check_tx, check_rx) = oneshot::channel();
        let server = tokio::spawn(async move {
            SessionRequest::decode(&mut peer).await.unwrap();
            let mut connection = h2::server::handshake(peer).await.unwrap();
            check_rx.await.unwrap();
            let mut ping = connection.ping_pong().unwrap();
            tokio::select! {
                biased;
                _ = connection.accept() => panic!("invalid target sent a CONNECT"),
                result = ping.ping(h2::Ping::opaque()) => result.unwrap(),
            }
        });
        let mut session = H2MuxClientSession::new(stream, &H2MuxOptions::default())
            .await
            .unwrap();
        let target = NetLocation::new(Address::Hostname("a".repeat(256)), 443);
        let error = match session.open_stream(&target, true) {
            Err(error) => error,
            Ok(_) => panic!("invalid target opened a stream"),
        };
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
        check_tx.send(()).unwrap();
        server.await.unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn a_full_server_connection_overrides_the_connection_limit() {
    timeout(HANG_LIMIT, async {
        let server = Server {
            max_streams: 2,
            ..Server::new()
        };
        let client = client(ONE_CONNECTION);
        let mut opened = Vec::new();
        for _ in 0..3 {
            let mut stream = open(&client, server.transport(1)).await.unwrap();
            // The reply follows the server's settings.
            echo(&mut stream).await;
            opened.push(stream);
        }
        assert_eq!(server.dials(), 2);
        assert_eq!(streams(&client), [2, 1]);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn udp_and_tcp_streams_share_connections() {
    timeout(HANG_LIMIT, async {
        let server = Server::new();
        let client = client(ONE_CONNECTION);
        let mut udp = client
            .connect_client_udp(server.transport(1), target())
            .await
            .unwrap();
        let mut tcp = open(&client, server.transport(1)).await.unwrap();
        assert_eq!(streams(&client), [2]);
        echo(&mut tcp).await;

        send(&mut udp, b"packet").await.unwrap();
        flush(&mut udp).await.unwrap();
        assert_eq!(receive(&mut udp).await.unwrap(), b"packet");
        drop((udp, tcp));
        assert_eq!(streams(&client), [0]);
        assert_eq!(server.dials(), 1);
    })
    .await
    .unwrap();
}
