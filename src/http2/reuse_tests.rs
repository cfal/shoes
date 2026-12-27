//! What the NaiveProxy and HTTP/2 CONNECT clients have in common, and how they differ.

use std::io;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use shoes_test_support::HANG_LIMIT;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::address::{NetLocation, ResolvedLocation};
use crate::async_stream::AsyncStream;
use crate::config::HttpVersion;
use crate::http_handler::HttpTcpClientHandler;
use crate::http_handler::h2_tests::{marker_carrier, transport};
use crate::naiveproxy::NaiveProxyTcpClientHandler;
use crate::tcp::carrier_dialer::test_route;
use crate::tcp::tcp_handler::{ClientTransport, TcpClientHandler};

/// The clients, and whether their requests wait for a place on a full connection.
fn clients() -> [(Arc<dyn TcpClientHandler>, bool); 2] {
    let auth = Some(("user".into(), "pass".into()));
    [
        (
            Arc::new(HttpTcpClientHandler::new(auth, None, HttpVersion::H2)),
            false,
        ),
        (
            Arc::new(NaiveProxyTcpClientHandler::new("user", "pass", false)),
            true,
        ),
    ]
}

fn target(host: &str) -> ResolvedLocation {
    NetLocation::from_str(&format!("{host}:443"), None)
        .unwrap()
        .into()
}

async fn open(
    client: &dyn TcpClientHandler,
    transport: ClientTransport<'_>,
    host: &str,
) -> io::Result<Box<dyn AsyncStream>> {
    client
        .connect_client_tcp(transport, target(host))
        .await
        .map(|result| result.client_stream)
}

#[tokio::test]
async fn invalid_target_is_not_retried() {
    for (client, _) in clients() {
        let (stream, _server) = marker_carrier(10, b'A');
        let _first = open(&*client, transport(1, Some(stream)), "example.com")
            .await
            .unwrap();
        let result =
            tokio::time::timeout(HANG_LIMIT, open(&*client, transport(1, None), "/example"))
                .await
                .unwrap();
        assert_ne!(result.err().unwrap().to_string(), "cold dial");
    }
}

#[tokio::test]
async fn rejected_requests_leave_the_connection_and_its_tunnels_alone() {
    tokio::time::timeout(HANG_LIMIT, async {
        for (client, _) in clients() {
            let (stream, server) = marker_carrier(10, b'A');
            let mut tunnels = vec![
                open(&*client, transport(1, Some(stream)), "example.com")
                    .await
                    .unwrap(),
            ];
            for rejected in ["reject.test", "reset.test"] {
                let error = open(&*client, transport(1, None), rejected).await.err();
                assert_ne!(error.unwrap().to_string(), "cold dial");
                tunnels.push(
                    open(&*client, transport(1, None), "example.com")
                        .await
                        .unwrap(),
                );
            }
            drop(client);
            for mut stream in tunnels {
                stream.write_all(b"tail").await.unwrap();
                stream.shutdown().await.unwrap();
                let mut response = Vec::new();
                stream.read_to_end(&mut response).await.unwrap();
                assert_eq!(response, b"Atail");
            }
            assert_eq!(server.await.unwrap(), 5);
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn supplied_streams_are_never_shared() {
    tokio::time::timeout(HANG_LIMIT, async {
        for (client, _) in clients() {
            let (stream, _cached) = marker_carrier(10, b'C');
            let _tunnel = open(&*client, transport(1, Some(stream)), "example.com")
                .await
                .unwrap();
            for marker in *b"AB" {
                let (stream, server) = marker_carrier(10, marker);
                let mut stream = client
                    .setup_client_tcp_stream(Box::new(stream), target("example.com"))
                    .await
                    .unwrap()
                    .client_stream;
                assert_eq!(stream.read_u8().await.unwrap(), marker);
                stream.shutdown().await.unwrap();
                assert_eq!(stream.read(&mut [0]).await.unwrap(), 0);
                drop(stream);
                // The connection ends with its tunnel.
                assert_eq!(server.await.unwrap(), 1);
            }
            let mut cached = open(&*client, transport(1, None), "example.com")
                .await
                .unwrap();
            assert_eq!(cached.read_u8().await.unwrap(), b'C');
        }
    })
    .await
    .unwrap();
}

#[tokio::test(start_paused = true)]
async fn cold_burst_above_the_initial_limit_follows_client_policy() {
    tokio::time::timeout(HANG_LIMIT, async {
        for (client, waits) in clients() {
            let started = tokio::time::Instant::now();
            let dials = Arc::new(AtomicUsize::new(0));
            let mut tasks = tokio::task::JoinSet::new();
            for _ in 0..101 {
                let dials = dials.clone();
                let transport = ClientTransport {
                    route: test_route(vec![1]),
                    open: Box::pin(async move {
                        dials.fetch_add(1, Ordering::SeqCst);
                        let stream: Box<dyn AsyncStream> = Box::new(marker_carrier(100, b'A').0);
                        Ok(stream)
                    }),
                };
                let client = client.clone();
                tasks.spawn(async move { open(&*client, transport, "example.com").await });
            }
            let mut streams = Vec::new();
            for _ in 0..if waits { 100 } else { 101 } {
                streams.push(tasks.join_next().await.unwrap().unwrap().unwrap());
            }
            // HTTP opens its second connection at once.
            assert!(started.elapsed().as_secs() < 1, "{client:?}");
            assert!(tasks.try_join_next().is_none());
            // Frees a place for the last request, if it waits.
            streams.pop();
            if let Some(last) = tasks.join_next().await {
                last.unwrap().unwrap();
            }
            let expected = if waits { 1 } else { 2 };
            assert_eq!(dials.load(Ordering::SeqCst), expected, "{client:?}");
        }
    })
    .await
    .unwrap();
}
