use std::io;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use shoes_test_support::HANG_LIMIT;
use tokio::io::AsyncReadExt;
use tokio::sync::Semaphore;
use tokio::task::JoinHandle;

use crate::address::{NetLocation, ResolvedLocation};
use crate::async_stream::AsyncStream;
use crate::config::HttpVersion;
use crate::http_handler::HttpTcpClientHandler;
use crate::http_handler::h2_tests::{marker_carrier, transport};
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
