use std::io;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use shoes_test_support::HANG_LIMIT;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::{Notify, Semaphore};
use tokio::task::JoinHandle;

use super::*;
use crate::async_stream::AsyncStream;
use crate::http_handler::h2_tests::{marker_carrier, transport};
use crate::tcp::carrier_dialer::RouteKey;

fn cache() -> RouteCache {
    RouteCache::new(None, false)
}

fn request() -> Request<()> {
    Request::builder()
        .method(http::Method::CONNECT)
        .uri("example.com:443")
        .version(http::Version::HTTP_2)
        .body(())
        .unwrap()
}

async fn open(
    cache: &RouteCache,
    transport: ClientTransport<'static>,
) -> io::Result<H2MultiStream> {
    cache
        .connect(transport, request())
        .await
        .map(|(_, stream)| stream)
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

fn cached(cache: &RouteCache, key: &[usize]) -> H2ClientSession {
    cache
        .slots
        .lock()
        .iter()
        .find(|slot| slot.route.route_key().0 == key)
        .map(|slot| slot.session.get().unwrap().as_ref().unwrap().clone())
        .unwrap()
}

async fn initialized(cache: &RouteCache, index: usize) -> H2ClientSession {
    loop {
        if cache.slots.lock()[index].session.get().is_some() {
            return cache.get(index);
        }
        tokio::task::yield_now().await;
    }
}

fn abort_all(servers: Vec<JoinHandle<()>>) {
    for server in servers {
        server.abort();
    }
}

#[derive(Debug)]
struct Route(RouteKey);

#[async_trait::async_trait]
impl CarrierDialer for Route {
    fn route_key(&self) -> &RouteKey {
        &self.0
    }

    async fn open_stream(&self) -> io::Result<Box<dyn AsyncStream>> {
        unreachable!()
    }
}

fn keyed_transport(key: Vec<usize>, stream: tokio::io::DuplexStream) -> ClientTransport<'static> {
    ClientTransport {
        route: Arc::new(Route(RouteKey(key))),
        open: Box::pin(async move { Ok(Box::new(stream) as Box<dyn AsyncStream>) }),
    }
}

#[tokio::test]
async fn cold_burst_shares_one_dial() {
    tokio::time::timeout(HANG_LIMIT, async {
        let cache = cache();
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
                .map(|transport| open(&cache, transport)),
        ));
        assert!(futures::poll!(&mut burst).is_pending());
        assert_eq!(dials.load(Ordering::SeqCst), 1);
        for stream in burst.await {
            let mut stream = stream.unwrap();
            assert_eq!(stream.read_u8().await.unwrap(), b'A');
        }
        assert_eq!(dials.load(Ordering::SeqCst), 1);
        abort_all(servers);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn cancelled_dial_is_taken_over_by_a_waiter() {
    tokio::time::timeout(HANG_LIMIT, async {
        let cache = cache();
        let mut stalled = transport(1, None);
        stalled.open = Box::pin(std::future::pending());
        let mut first = Box::pin(open(&cache, stalled));
        assert!(futures::poll!(&mut first).is_pending());
        let (stream, server) = marker_carrier(10, b'A', false);
        let mut second = Box::pin(open(&cache, transport(1, Some(stream))));
        assert!(futures::poll!(&mut second).is_pending());
        drop(first);
        let mut stream = second.await.unwrap();
        assert_eq!(stream.read_u8().await.unwrap(), b'A');
        server.abort();
        let _ = server.await;
    })
    .await
    .unwrap();
}

#[tokio::test(start_paused = true)]
async fn stalled_shared_dial_times_out() {
    let cache = cache();
    let mut stalled = transport(1, None);
    stalled.open = Box::pin(std::future::pending());
    let opening = open(&cache, stalled);
    tokio::pin!(opening);
    assert!(futures::poll!(&mut opening).is_pending());
    tokio::time::sleep(Duration::from_secs(14)).await;
    assert!(futures::poll!(&mut opening).is_pending());
    tokio::time::sleep(Duration::from_secs(1)).await;
    let error = match opening.await {
        Err(error) => error,
        Ok(_) => panic!("stalled dial succeeded"),
    };
    assert_eq!(error.kind(), io::ErrorKind::TimedOut);
    assert!(cache.is_empty());
}

#[tokio::test]
async fn failed_dial_is_shared_and_not_cached() {
    tokio::time::timeout(HANG_LIMIT, async {
        let cache = cache();
        let release = Arc::new(Notify::new());
        let wait = release.clone();
        let mut failing = transport(1, None);
        failing.open = Box::pin(async move {
            wait.notified().await;
            Err(crate::resources::exhausted())
        });
        let mut requests = Box::pin(async {
            tokio::join!(open(&cache, failing), open(&cache, transport(1, None)))
        });
        assert!(futures::poll!(&mut requests).is_pending());
        release.notify_one();
        let (first, second) = requests.await;
        for result in [first, second] {
            let error = result.err().unwrap();
            assert!(crate::resources::is_exhausted(&error));
        }
        assert!(cache.is_empty());
        let (stream, server) = marker_carrier(10, b'A', false);
        let mut stream = open(&cache, transport(1, Some(stream))).await.unwrap();
        assert_eq!(stream.read_u8().await.unwrap(), b'A');
        server.abort();
        let _ = server.await;
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn goaway_replaces_only_the_next_connection() {
    tokio::time::timeout(HANG_LIMIT, async {
        let cache = cache();
        let (first, first_server) = marker_carrier(10, b'A', true);
        let mut first = open(&cache, transport(1, Some(first))).await.unwrap();
        assert_eq!(first.read_u8().await.unwrap(), b'A');
        while cache.get(0).is_ready() {
            tokio::task::yield_now().await;
        }
        let (replacement, second_server) = marker_carrier(10, b'B', false);
        let mut second = open(&cache, transport(1, Some(replacement))).await.unwrap();
        assert_eq!(second.read_u8().await.unwrap(), b'B');
        first.shutdown().await.unwrap();
        assert_eq!(first.read(&mut [0]).await.unwrap(), 0);
        abort_all(vec![first_server, second_server]);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn sent_connect_is_never_repeated() {
    tokio::time::timeout(HANG_LIMIT, async {
        let cache = cache();
        let (stream, first_server) = marker_carrier(10, b'A', false);
        let mut first = open(&cache, transport(1, Some(stream))).await.unwrap();
        assert_eq!(first.read_u8().await.unwrap(), b'A');
        let dials = Arc::new(AtomicUsize::new(0));
        let (replacement, second_server) = marker_carrier(10, b'B', false);
        let rejected = Request::builder()
            .method(http::Method::CONNECT)
            .uri("reset.test:443")
            .version(http::Version::HTTP_2)
            .body(())
            .unwrap();
        let result = cache
            .connect(counted(transport(1, Some(replacement)), &dials), rejected)
            .await;
        assert!(result.is_err());
        assert_eq!(dials.load(Ordering::SeqCst), 0);
        first.shutdown().await.unwrap();
        assert_eq!(first.read(&mut [0]).await.unwrap(), 0);
        abort_all(vec![first_server, second_server]);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn full_session_opens_a_replacement_without_closing_the_old_one() {
    tokio::time::timeout(HANG_LIMIT, async {
        let cache = cache();
        let (first, first_server) = marker_carrier(1, b'A', false);
        let mut first = open(&cache, transport(1, Some(first))).await.unwrap();
        assert_eq!(first.read_u8().await.unwrap(), b'A');
        let (replacement, second_server) = marker_carrier(1, b'B', false);
        let mut second = open(&cache, transport(1, Some(replacement))).await.unwrap();
        assert_eq!(second.read_u8().await.unwrap(), b'B');
        first.shutdown().await.unwrap();
        assert_eq!(first.read(&mut [0]).await.unwrap(), 0);
        abort_all(vec![first_server, second_server]);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn failed_full_replacement_preserves_the_working_session() {
    tokio::time::timeout(HANG_LIMIT, async {
        let cache = cache();
        let (stream, server) = marker_carrier(1, b'A', false);
        let mut first = open(&cache, transport(1, Some(stream))).await.unwrap();
        assert_eq!(first.read_u8().await.unwrap(), b'A');
        let failed = ClientTransport {
            route: transport(1, None).route,
            open: Box::pin(async { Err(io::Error::other("replacement dial failed")) }),
        };
        assert!(open(&cache, failed).await.is_err());
        drop(first);

        let mut third = open(&cache, transport(1, None)).await.unwrap();
        assert_eq!(third.read_u8().await.unwrap(), b'A');
        server.abort();
        let _ = server.await;
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn replacement_inherits_the_announced_stream_limit() {
    tokio::time::timeout(HANG_LIMIT, async {
        let cache = cache();
        let (stream, server) = marker_carrier(1, b'A', false);
        let mut first = open(&cache, transport(1, Some(stream))).await.unwrap();
        assert_eq!(first.read_u8().await.unwrap(), b'A');
        let (stream, _peer) = tokio::io::duplex(8192);
        {
            let opening = open(&cache, transport(1, Some(stream)));
            tokio::pin!(opening);
            assert!(futures::poll!(&mut opening).is_pending());
        }
        assert_eq!(initialized(&cache, 0).await.max_streams(), 1);
        drop(first);
        server.abort();
        let _ = server.await;
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn unsent_request_moves_after_a_joined_connection_died() {
    for wait_for_stream in [false, true] {
        tokio::time::timeout(HANG_LIMIT, async {
            let cache = RouteCache::new(None, wait_for_stream);
            let gate = Arc::new(Semaphore::new(0));
            let (first, first_server) = marker_carrier(10, b'A', false);
            let mut first_transport = transport(1, Some(first));
            let gate_open = gate.clone();
            let ClientTransport { route, open: dial } = first_transport;
            first_transport = ClientTransport {
                route,
                open: Box::pin(async move {
                    let stream = dial.await?;
                    gate_open.acquire().await.unwrap().forget();
                    Ok(stream)
                }),
            };
            let first_open = open(&cache, first_transport);
            tokio::pin!(first_open);
            assert!(futures::poll!(&mut first_open).is_pending());
            let second_dials = Arc::new(AtomicUsize::new(0));
            let (second, second_server) = marker_carrier(10, b'B', false);
            let second_open = open(&cache, counted(transport(1, Some(second)), &second_dials));
            tokio::pin!(second_open);
            assert!(futures::poll!(&mut second_open).is_pending());
            gate.add_permits(1);
            let _first = first_open.await.unwrap();
            first_server.abort();
            while cache.get(0).is_ready() {
                tokio::task::yield_now().await;
            }
            let mut second = second_open.await.unwrap();
            assert_eq!(second.read_u8().await.unwrap(), b'B');
            assert_eq!(second_dials.load(Ordering::SeqCst), 1);
            second_server.abort();
            let _ = second_server.await;
        })
        .await
        .unwrap();
    }
}

#[tokio::test]
async fn cache_retains_sixteen_routes_and_evicts_the_least_recently_used() {
    tokio::time::timeout(HANG_LIMIT, async {
        let cache = cache();
        let mut servers = Vec::new();
        let mut routes = Vec::new();
        for id in 0..16 {
            let (stream, server) = marker_carrier(10, b'A', false);
            servers.push(server);
            let transport = transport(id, Some(stream));
            routes.push(Arc::downgrade(&transport.route));
            open(&cache, transport).await.unwrap();
        }
        assert_eq!(cache.len(), 16);
        open(&cache, transport(0, None)).await.unwrap();
        let (stream, server) = marker_carrier(10, b'A', false);
        servers.push(server);
        open(&cache, transport(16, Some(stream))).await.unwrap();
        assert_eq!(cache.len(), 16);
        assert!(routes[1].upgrade().is_none());
        for id in (0..=16).filter(|id| *id != 1) {
            open(&cache, transport(id, None)).await.unwrap();
        }
        drop(cache);
        assert!(routes.iter().all(|route| route.upgrade().is_none()));
        abort_all(servers);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn cache_distinguishes_routes_with_shared_prefix_identities() {
    tokio::time::timeout(HANG_LIMIT, async {
        let cache = cache();
        let keys = [vec![1], vec![1, 2], vec![1, 2, 3], vec![1, 2, 4]];
        let mut servers = Vec::new();
        let mut sessions = Vec::new();
        for key in &keys {
            let (stream, server) = marker_carrier(10, b'A', false);
            servers.push(server);
            open(&cache, keyed_transport(key.clone(), stream))
                .await
                .unwrap();
            let session = cached(&cache, key);
            assert!(
                sessions
                    .iter()
                    .all(|previous: &H2ClientSession| { !previous.same_generation(&session) })
            );
            sessions.push(session);
        }
        assert_eq!(cache.len(), keys.len());
        for index in [3, 0, 2, 1, 3] {
            let (stream, server) = marker_carrier(10, b'A', false);
            servers.push(server);
            open(&cache, keyed_transport(keys[index].clone(), stream))
                .await
                .unwrap();
            assert!(sessions[index].same_generation(&cached(&cache, &keys[index])));
        }
        abort_all(servers);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn insertion_prunes_closed_sessions_before_evicting_live_routes() {
    tokio::time::timeout(HANG_LIMIT, async {
        let cache = cache();
        let mut servers = Vec::new();
        let mut sessions = Vec::new();
        let mut routes = Vec::new();
        for id in 0..16 {
            let (stream, server) = marker_carrier(10, b'A', false);
            servers.push(server);
            let transport = transport(id, Some(stream));
            routes.push(Arc::downgrade(&transport.route));
            open(&cache, transport).await.unwrap();
            sessions.push(cache.get(id));
        }
        servers[4].abort();
        servers[15].abort();
        while sessions[4].is_ready() || sessions[15].is_ready() {
            tokio::task::yield_now().await;
        }
        let (stream, server) = marker_carrier(10, b'A', false);
        servers.push(server);
        open(&cache, transport(16, Some(stream))).await.unwrap();
        assert_eq!(cache.len(), 15);
        assert!(routes[4].upgrade().is_none());
        assert!(routes[15].upgrade().is_none());
        abort_all(servers);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn eviction_keeps_an_active_tunnel_working() {
    tokio::time::timeout(HANG_LIMIT, async {
        let cache = cache();
        let (stream, peer) = tokio::io::duplex(8192);
        let peer = tokio::spawn(async move {
            let mut connection = h2::server::handshake(peer).await.unwrap();
            let (request, mut respond) = connection.accept().await.unwrap().unwrap();
            let mut send = respond
                .send_response(http::Response::new(()), false)
                .unwrap();
            let mut receive = request.into_body();
            let exchange = async {
                let mut received = Vec::new();
                while let Some(data) = receive.data().await {
                    let data = data.unwrap();
                    receive.flow_control().release_capacity(data.len()).unwrap();
                    received.extend_from_slice(&data);
                }
                assert_eq!(received, b"after eviction");
                send.send_data(bytes::Bytes::from(received), true).unwrap();
            };
            tokio::pin!(exchange);
            tokio::select! {
                _ = &mut exchange => {},
                _ = connection.accept() => panic!("unexpected connection end"),
            }
            while connection.accept().await.is_some() {}
        });
        let mut stream = open(&cache, transport(0, Some(stream))).await.unwrap();
        let mut servers = Vec::new();
        for id in 1..=16 {
            let (stream, server) = marker_carrier(10, b'A', false);
            servers.push(server);
            open(&cache, transport(id, Some(stream))).await.unwrap();
        }
        stream.write_all(b"after eviction").await.unwrap();
        stream.shutdown().await.unwrap();
        let mut echoed = Vec::new();
        stream.read_to_end(&mut echoed).await.unwrap();
        assert_eq!(echoed, b"after eviction");
        drop(stream);
        peer.await.unwrap();
        abort_all(servers);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn stalled_route_does_not_block_other_routes_or_the_cache_lock() {
    tokio::time::timeout(HANG_LIMIT, async {
        let cache = cache();
        let (stream, server) = marker_carrier(10, b'A', false);
        open(&cache, transport(1, Some(stream))).await.unwrap();
        let stalled = ClientTransport {
            route: transport(2, None).route,
            open: Box::pin(std::future::pending()),
        };
        let opening = open(&cache, stalled);
        tokio::pin!(opening);
        assert!(futures::poll!(&mut opening).is_pending());
        assert!(cache.is_unlocked());
        open(&cache, transport(1, None)).await.unwrap();
        let (stream, other) = marker_carrier(10, b'A', false);
        open(&cache, transport(3, Some(stream))).await.unwrap();
        abort_all(vec![server, other]);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn dialing_request_keeps_its_reserved_place() {
    tokio::time::timeout(HANG_LIMIT, async {
        let cache = cache();
        let dials = Arc::new(AtomicUsize::new(0));
        let gate = Arc::new(Semaphore::new(0));
        let (first, first_server) = marker_carrier(1, b'A', false);
        let mut first_transport = counted(transport(1, Some(first)), &dials);
        let gate_open = gate.clone();
        let ClientTransport { route, open: dial } = first_transport;
        first_transport = ClientTransport {
            route,
            open: Box::pin(async move {
                let stream = dial.await?;
                gate_open.acquire().await.unwrap().forget();
                Ok(stream)
            }),
        };
        let dialing = cache.session(first_transport, None);
        tokio::pin!(dialing);
        assert!(futures::poll!(&mut dialing).is_pending());
        let (second, second_server) = marker_carrier(1, b'B', false);
        let waiter_one = open(&cache, counted(transport(1, Some(second)), &dials));
        tokio::pin!(waiter_one);
        assert!(futures::poll!(&mut waiter_one).is_pending());
        assert_eq!(dials.load(Ordering::SeqCst), 1);
        gate.add_permits(1);
        let acquisition = dialing.await.unwrap();
        while initialized(&cache, 0).await.max_streams() != 1 {
            tokio::task::yield_now().await;
        }

        let mut waiters = Vec::new();
        for waiter in [waiter_one] {
            waiters.push(waiter.await.unwrap());
        }
        let (_, mut stream) = match acquisition {
            Acquisition::Dialed(reservation) => reservation.open(request()).await.unwrap(),
            Acquisition::Joined(session, _) => session.reserve().open(request()).await.unwrap(),
        };
        assert_eq!(stream.read_u8().await.unwrap(), b'A');
        assert_eq!(dials.load(Ordering::SeqCst), 2);
        drop(waiters);
        abort_all(vec![first_server, second_server]);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn cancelled_empty_slot_does_not_evict_a_live_route() {
    tokio::time::timeout(HANG_LIMIT, async {
        let cache = cache();
        let mut servers = Vec::new();
        let mut open_streams = Vec::new();
        for id in 0..15 {
            let (stream, server) = marker_carrier(10, b'A', false);
            servers.push(server);
            open_streams.push(open(&cache, transport(id, Some(stream))).await.unwrap());
        }
        let mut stalled = transport(15, None);
        stalled.open = Box::pin(std::future::pending());
        {
            let opening = open(&cache, stalled);
            tokio::pin!(opening);
            assert!(futures::poll!(&mut opening).is_pending());
        }
        while Arc::strong_count(&cache.slots.lock()[15]) > 1 {
            tokio::task::yield_now().await;
        }
        assert!(cached(&cache, &[0]).is_ready());

        let (stream, server) = marker_carrier(10, b'A', false);
        servers.push(server);
        open(&cache, transport(16, Some(stream))).await.unwrap();
        assert_eq!(cache.len(), 16);
        let keys: Vec<_> = cache
            .slots
            .lock()
            .iter()
            .map(|slot| slot.route.route_key().0.clone())
            .collect();
        assert!(keys.contains(&vec![0]), "{keys:?}");
        abort_all(servers);
    })
    .await
    .unwrap();
}
