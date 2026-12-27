use std::time::Duration;

use shoes_test_support::HANG_LIMIT;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::Notify;

use super::*;
use crate::http_handler::h2_tests::{marker_carrier, transport};
use crate::tcp::carrier_dialer::test_route;

fn cache() -> RouteCache {
    RouteCache::new(None, false)
}

fn session(cache: &RouteCache, index: usize) -> H2ClientSession {
    cache.routes.lock()[index].session.clone().unwrap()
}

fn request() -> Request<()> {
    Request::builder()
        .method(http::Method::CONNECT)
        .uri("example.com:443")
        .version(http::Version::HTTP_2)
        .body(())
        .unwrap()
}

async fn open(cache: &RouteCache, transport: ClientTransport<'_>) -> io::Result<H2MultiStream> {
    cache
        .connect(transport, request())
        .await
        .map(|(_, stream)| stream)
}

/// Opens a tunnel and returns it with the marker of the connection that carries it.
async fn open_marked(cache: &RouteCache, transport: ClientTransport<'_>) -> (H2MultiStream, u8) {
    let mut stream = open(cache, transport).await.unwrap();
    let marker = stream.read_u8().await.unwrap();
    (stream, marker)
}

fn stalled(id: usize) -> ClientTransport<'static> {
    ClientTransport {
        route: test_route(vec![id]),
        open: Box::pin(std::future::pending()),
    }
}

#[tokio::test]
async fn cancelled_dial_is_taken_over_by_a_waiter() {
    tokio::time::timeout(HANG_LIMIT, async {
        let cache = cache();
        let mut first = Box::pin(open(&cache, stalled(1)));
        assert!(futures::poll!(&mut first).is_pending());
        let (stream, _server) = marker_carrier(10, b'A');
        let mut second = Box::pin(open_marked(&cache, transport(1, Some(stream))));
        assert!(futures::poll!(&mut second).is_pending());
        drop(first);
        assert_eq!(second.await.1, b'A');
    })
    .await
    .unwrap();
}

#[tokio::test(start_paused = true)]
async fn stalled_shared_dial_times_out() {
    let cache = cache();
    let opening = open(&cache, stalled(1));
    tokio::pin!(opening);
    assert!(futures::poll!(&mut opening).is_pending());
    tokio::time::sleep(Duration::from_secs(14)).await;
    assert!(futures::poll!(&mut opening).is_pending());
    tokio::time::sleep(Duration::from_secs(1)).await;
    let std::task::Poll::Ready(Err(error)) = futures::poll!(&mut opening) else {
        panic!("the stalled dial outlived its limit")
    };
    assert_eq!(error.kind(), io::ErrorKind::TimedOut);
}

#[tokio::test]
async fn failed_dial_is_shared_and_not_cached() {
    tokio::time::timeout(HANG_LIMIT, async {
        let cache = cache();
        let release = Notify::new();
        let failing = ClientTransport {
            route: test_route(vec![1]),
            open: Box::pin(async {
                release.notified().await;
                Err(crate::resources::exhausted())
            }),
        };
        let mut requests = Box::pin(async {
            tokio::join!(open(&cache, failing), open(&cache, transport(1, None)))
        });
        assert!(futures::poll!(&mut requests).is_pending());
        release.notify_one();
        let (first, second) = requests.await;
        for result in [first, second] {
            assert!(crate::resources::is_exhausted(&result.err().unwrap()));
        }
        let (stream, _server) = marker_carrier(10, b'A');
        let next = open_marked(&cache, transport(1, Some(stream))).await;
        assert_eq!(next.1, b'A');
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn working_session_serves_whatever_happens_to_its_replacement() {
    tokio::time::timeout(HANG_LIMIT, async {
        for end in ["pending", "given up", "failed"] {
            let cache = cache();
            let (stream, _server) = marker_carrier(1, b'A');
            let (first, _) = open_marked(&cache, transport(1, Some(stream))).await;
            let dial = match end {
                "failed" => transport(1, None),
                _ => stalled(1),
            };
            let mut replacement = Box::pin(open(&cache, dial));
            assert_eq!(futures::poll!(&mut replacement).is_ready(), end == "failed");
            let _replacement = (end == "pending").then_some(replacement);
            drop(first);
            let warm = open_marked(&cache, transport(1, None)).await;
            assert_eq!(warm.1, b'A', "{end}");
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn failed_dial_forgets_a_session_that_died() {
    tokio::time::timeout(HANG_LIMIT, async {
        let cache = cache();
        let (stream, server) = marker_carrier(1, b'A');
        let _first = open_marked(&cache, transport(1, Some(stream))).await;
        assert_eq!(session(&cache, 0).max_streams(), 1);
        server.abort();
        while session(&cache, 0).is_ready() {
            tokio::task::yield_now().await;
        }
        assert!(open(&cache, transport(1, None)).await.is_err());
        let Checkout::Dial(dial) = cache.checkout(&test_route(vec![1]), false) else {
            panic!("no session is left")
        };
        assert_eq!(dial.initial_max_streams, INITIAL_MAX_STREAMS);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn replacement_inherits_the_announced_stream_limit() {
    tokio::time::timeout(HANG_LIMIT, async {
        let cache = cache();
        let (stream, _server) = marker_carrier(1, b'A');
        let _first = open_marked(&cache, transport(1, Some(stream))).await;
        for given_up in [true, false] {
            let Checkout::Dial(dial) = cache.checkout(&test_route(vec![1]), false) else {
                panic!("the session is full")
            };
            if given_up {
                continue;
            }
            // The server announces no limit of its own yet.
            let (client, _silent) = tokio::io::duplex(8192);
            let stream: Box<dyn AsyncStream> = Box::new(client);
            let (session, _reservation) = cache
                .dial(&dial, std::future::ready(Ok(stream)))
                .await
                .unwrap();
            assert_eq!(session.max_streams(), 1);
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn unsent_request_moves_after_a_joined_connection_died() {
    tokio::time::timeout(HANG_LIMIT, async {
        for wait_for_stream in [false, true] {
            let cache = RouteCache::new(None, wait_for_stream);
            let gate = Notify::new();
            let (stream, first_server) = marker_carrier(10, b'A');
            let first = transport(1, Some(stream)).wrap(|stream| async {
                gate.notified().await;
                Ok(stream)
            });
            let mut first = Box::pin(open(&cache, first));
            assert!(futures::poll!(&mut first).is_pending());
            let (stream, _server) = marker_carrier(10, b'B');
            let mut second = Box::pin(open_marked(&cache, transport(1, Some(stream))));
            assert!(futures::poll!(&mut second).is_pending());
            gate.notify_one();
            let _first = first.await.unwrap();
            first_server.abort();
            while session(&cache, 0).is_ready() {
                tokio::task::yield_now().await;
            }
            assert_eq!(second.await.1, b'B');
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn sent_request_is_not_repeated_when_its_connection_dies() {
    tokio::time::timeout(HANG_LIMIT, async {
        for wait_for_stream in [false, true] {
            let cache = RouteCache::new(None, wait_for_stream);
            let (client, peer) = tokio::io::duplex(8192);
            let server = tokio::spawn(async move {
                let mut connection = h2::server::handshake(peer).await.unwrap();
                let (_request, mut respond) = connection.accept().await.unwrap().unwrap();
                let _tunnel = respond
                    .send_response(http::Response::new(()), false)
                    .unwrap();
                // Takes the second request and closes the connection without an answer.
                let (request, _unanswered) = connection.accept().await.unwrap().unwrap();
                request.uri().to_string()
            });
            let _first = open(&cache, transport(1, Some(client))).await.unwrap();
            let unused = ClientTransport {
                route: test_route(vec![1]),
                open: Box::pin(async { panic!("the request was repeated") }),
            };
            assert!(open(&cache, unused).await.is_err());
            assert_eq!(server.await.unwrap(), "example.com:443");
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn cache_retains_sixteen_routes_and_evicts_the_least_recently_used() {
    tokio::time::timeout(HANG_LIMIT, async {
        let cache = cache();
        let mut routes = Vec::new();
        for id in 0..16 {
            let transport = transport(id, Some(marker_carrier(10, b'A').0));
            routes.push(Arc::downgrade(&transport.route));
            open(&cache, transport).await.unwrap();
        }
        open(&cache, transport(0, None)).await.unwrap();
        open(&cache, transport(16, Some(marker_carrier(10, b'A').0)))
            .await
            .unwrap();
        assert!(routes[1].upgrade().is_none());
        for id in (0..=16).filter(|id| *id != 1) {
            open(&cache, transport(id, None)).await.unwrap();
        }
        drop(cache);
        assert!(routes.iter().all(|route| route.upgrade().is_none()));
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn cache_distinguishes_routes_with_shared_hops() {
    tokio::time::timeout(HANG_LIMIT, async {
        let cache = cache();
        let keys = [vec![1], vec![1, 2], vec![1, 2, 3], vec![4, 2, 3]];
        for (index, dials) in [0, 1, 2, 3, 3, 0, 2, 1, 3].into_iter().zip(1..) {
            let marker = index as u8;
            let stream = (dials <= keys.len()).then(|| marker_carrier(10, marker).0);
            let transport = ClientTransport {
                route: test_route(keys[index].clone()),
                open: transport(0, stream).open,
            };
            assert_eq!(open_marked(&cache, transport).await.1, marker);
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn insertion_prunes_unusable_routes_only() {
    tokio::time::timeout(HANG_LIMIT, async {
        let cache = cache();
        let mut dialing = Box::pin(open(&cache, stalled(0)));
        assert!(futures::poll!(&mut dialing).is_pending());
        let mut servers = Vec::new();
        for id in 1..15 {
            let (stream, server) = marker_carrier(10, b'A');
            servers.push(server);
            open(&cache, transport(id, Some(stream))).await.unwrap();
        }
        servers[3].abort();
        while session(&cache, 4).is_ready() {
            tokio::task::yield_now().await;
        }
        // Leaves an attempt that was given up.
        assert!(futures::poll!(Box::pin(open(&cache, stalled(15)))).is_pending());
        open(&cache, transport(16, Some(marker_carrier(10, b'A').0)))
            .await
            .unwrap();
        assert_eq!(cache.routes.lock().len(), 15);
        for id in (1..15).filter(|id| *id != 4) {
            open(&cache, transport(id, None)).await.unwrap();
        }
        let mut joined = Box::pin(open(&cache, transport(0, None)));
        assert!(futures::poll!(&mut joined).is_pending());
    })
    .await
    .unwrap();
}

#[tokio::test(start_paused = true)]
async fn eviction_keeps_an_active_tunnel_working() {
    tokio::time::timeout(HANG_LIMIT, async {
        let cache = cache();
        let (stream, server) = marker_carrier(10, b'A');
        let (mut stream, _) = open_marked(&cache, transport(0, Some(stream))).await;
        for id in 1..=16 {
            open(&cache, transport(id, Some(marker_carrier(10, b'B').0)))
                .await
                .unwrap();
        }
        // A connection without tunnels only gets this long to end.
        tokio::time::sleep(crate::util::SHUTDOWN_TIMEOUT + Duration::from_secs(1)).await;
        stream.write_all(b"after eviction").await.unwrap();
        stream.shutdown().await.unwrap();
        let mut echoed = Vec::new();
        stream.read_to_end(&mut echoed).await.unwrap();
        assert_eq!(echoed, b"after eviction");
        drop(stream);
        server.await.unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn dialing_request_keeps_its_reserved_place() {
    tokio::time::timeout(HANG_LIMIT, async {
        let cache = cache();
        let (stream, _server) = marker_carrier(1, b'A');
        let first = transport(1, Some(stream));
        let Checkout::Dial(dial) = cache.checkout(&first.route, false) else {
            panic!("nothing was dialed yet")
        };
        let (_, reservation) = cache.dial(&dial, first.open).await.unwrap();
        while session(&cache, 0).max_streams() != 1 {
            tokio::task::yield_now().await;
        }
        let (stream, _server) = marker_carrier(1, b'B');
        assert_eq!(
            open_marked(&cache, transport(1, Some(stream))).await.1,
            b'B'
        );
        let (_, mut stream) = reservation.unwrap().open(request()).await.unwrap();
        assert_eq!(stream.read_u8().await.unwrap(), b'A');
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn late_dial_does_not_replace_a_newer_route() {
    tokio::time::timeout(HANG_LIMIT, async {
        let cache = cache();
        let gate = Notify::new();
        let late = transport(1, Some(marker_carrier(10, b'A').0)).wrap(|stream| async {
            gate.notified().await;
            Ok(stream)
        });
        let mut late = Box::pin(open(&cache, late));
        assert!(futures::poll!(&mut late).is_pending());
        for id in (2..=17).chain([1]) {
            open(&cache, transport(id, Some(marker_carrier(10, b'B').0)))
                .await
                .unwrap();
        }
        gate.notify_one();
        let _late = late.await.unwrap();
        assert_eq!(open_marked(&cache, transport(1, None)).await.1, b'B');
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn waiting_requests_get_places_in_order() {
    tokio::time::timeout(HANG_LIMIT, async {
        let cache = RouteCache::new(None, true);
        let (stream, _server) = marker_carrier(1, b'A');
        let mut current = open(&cache, transport(1, Some(stream))).await.unwrap();
        let mut waiting: Vec<_> = (0..4)
            .map(|_| Box::pin(open(&cache, transport(1, None))))
            .collect();
        for request in &mut waiting {
            assert!(futures::poll!(request).is_pending());
        }
        // Requests that are given up lose their turn.
        drop(waiting.remove(0));
        while !waiting.is_empty() {
            drop(current);
            for later in &mut waiting[1..] {
                assert!(futures::poll!(later).is_pending());
            }
            current = waiting.remove(0).await.unwrap();
        }
    })
    .await
    .unwrap();
}

#[tokio::test(start_paused = true)]
async fn waiting_request_opens_another_connection_when_no_place_becomes_free() {
    let cache = RouteCache::new(None, true);
    let (stream, _server) = marker_carrier(3, b'A');
    let (mut first, _) = open_marked(&cache, transport(1, Some(stream))).await;
    let _others = [(); 2].map(|_| session(&cache, 0).reserve());
    let gate = Notify::new();
    let (stream, _server) = marker_carrier(3, b'B');
    let replacement = transport(1, Some(stream)).wrap(|stream| async {
        gate.notified().await;
        Ok(stream)
    });
    let started = tokio::time::Instant::now();
    let mut waiting = Box::pin(open_marked(&cache, replacement));
    assert!(futures::poll!(&mut waiting).is_pending());
    // The limit includes the time until it is a request's turn.
    let mut queued = Box::pin(open_marked(&cache, transport(1, None)));
    assert!(futures::poll!(&mut queued).is_pending());
    for (seconds, dials) in [(4, false), (5, true)] {
        tokio::select! {
            _ = &mut waiting => panic!("opened without a place"),
            _ = tokio::time::sleep_until(started + Duration::from_secs(seconds)) => {}
        }
        assert!(futures::poll!(&mut waiting).is_pending());
        assert_eq!(cache.routes.lock()[0].is_dialing(), dials);
    }
    // Another request joins the dial instead of waiting for the full connection.
    let mut joining = Box::pin(open_marked(&cache, transport(1, None)));
    assert!(futures::poll!(&mut joining).is_pending());
    gate.notify_one();
    let (waiting, queued, joining) = tokio::join!(waiting, queued, joining);
    assert_eq!([waiting.1, queued.1, joining.1], [b'B'; 3]);
    assert_eq!(started.elapsed().as_secs(), 5);
    // The old tunnel still works.
    first.write_all(b"echo").await.unwrap();
    first.shutdown().await.unwrap();
    let mut echo = Vec::new();
    first.read_to_end(&mut echo).await.unwrap();
    assert_eq!(echo, b"echo");
}
