use super::*;
use crate::async_stream::{AsyncPing, AsyncStream};
use crate::tcp::{
    ingress::RoutedTcp,
    tcp_handler::{TcpClientHandler, TcpClientSetupResult},
};
use std::{
    io,
    pin::Pin,
    task::{Context, Poll},
    time::Duration,
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};

async fn relay_tcp(
    local: impl AsyncStream,
    target: NetLocation,
    dial: impl Future<Output = io::Result<RoutedTcp>>,
) -> io::Result<()> {
    relay_connected(local, target, dial_tcp(dial).await).await
}

fn route(
    remote: impl AsyncStream + 'static,
    prefix: Vec<u8>,
) -> std::future::Ready<io::Result<RoutedTcp>> {
    std::future::ready(Ok(RoutedTcp {
        wire_destination: NetLocation::UNSPECIFIED,
        is_local_dns: false,
        prefix,
        setup: Some(TcpClientSetupResult {
            client_stream: Box::new(remote),
            early_data: None,
        }),
    }))
}

struct Slow(
    Arc<tcp_conn::TcpConnectionControl>,
    bool,
    Arc<tokio::sync::Notify>,
);
impl AsyncRead for Slow {
    fn poll_read(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
        _: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.1 {
            Poll::Ready(Err(io::ErrorKind::ConnectionReset.into()))
        } else {
            Poll::Pending
        }
    }
}
impl AsyncWrite for Slow {
    fn poll_write(self: Pin<&mut Self>, _: &mut Context<'_>, b: &[u8]) -> Poll<io::Result<usize>> {
        Poll::Ready(Ok(b.len()))
    }
    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Pending
    }
    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        assert!(self.0.should_abort());
        self.2.notify_one();
        Poll::Pending
    }
}
impl AsyncPing for Slow {
    fn supports_ping(&self) -> bool {
        false
    }
    fn poll_write_ping(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<bool>> {
        Poll::Ready(Ok(false))
    }
}
impl AsyncStream for Slow {}

async fn check_reset(error: bool, prefix: Vec<u8>) {
    let ctl = Arc::new(tcp_conn::TcpConnectionControl::new(32, 32));
    let (wake, _rx) = wake::Wake::new().unwrap();
    let local = tcp_conn::TcpConnection::new(ctl.clone(), wake);
    let guard = crate::control::flows::test_guard();
    let cancel = guard.entry.cancel.clone();
    let shutdown = Arc::new(tokio::sync::Notify::new());
    let remote = crate::control::tracked_stream::TrackedStream::new(
        Box::new(Slow(ctl.clone(), error, shutdown.clone())),
        guard,
    );
    let setup = !prefix.is_empty();
    let mut relay = Box::pin(relay_tcp(
        local,
        NetLocation::UNSPECIFIED,
        route(remote, prefix),
    ));
    if !error {
        assert!(futures::poll!(&mut relay).is_pending());
        cancel.cancel();
    }
    assert!(futures::poll!(&mut relay).is_pending());
    assert!(ctl.should_abort());
    assert!(matches!(ctl.send_state(), tcp_conn::TcpSocketState::Normal));
    assert!(futures::poll!(std::pin::pin!(shutdown.notified())).is_ready());
    cancel.cancel();
    let start = tokio::time::Instant::now();
    assert_eq!(relay.await.is_err(), setup);
    assert_eq!(start.elapsed(), Duration::from_millis(250));
}
#[tokio::test(start_paused = true)]
async fn upstream_error_resets_shared_stack_before_shutdown() {
    check_reset(true, vec![]).await;
}
#[tokio::test(start_paused = true)]
async fn controller_close_during_flush() {
    check_reset(false, vec![1]).await;
}
#[tokio::test(start_paused = true)]
async fn controller_close_during_copy() {
    check_reset(false, vec![]).await;
}

#[tokio::test(start_paused = true)]
async fn idle_websocket_ping() {
    use aws_lc_rs::digest::{SHA1_FOR_LEGACY_USE_ONLY, digest};
    use base64::{Engine, engine::general_purpose::STANDARD};
    let handler = crate::websocket::WebsocketTcpClientHandler::new(
        "example.org".into(),
        None,
        None,
        crate::config::WebsocketPingType::PingFrame,
        Box::new(crate::port_forward_handler::PortForwardClientHandler),
    );
    let (client, mut server) = tokio::io::duplex(4096);
    let (setup, ()) = tokio::join!(
        handler.setup_client_tcp_stream(
            Box::new(client),
            crate::address::ResolvedLocation::new(NetLocation::UNSPECIFIED)
        ),
        async {
            let mut req = Vec::new();
            while !req.ends_with(b"\r\n\r\n") {
                req.push(server.read_u8().await.unwrap());
            }
            let req = String::from_utf8(req).unwrap();
            let key = req
                .lines()
                .find(|l| l.to_lowercase().starts_with("sec-websocket-key:"))
                .unwrap()
                .split_once(':')
                .unwrap()
                .1
                .trim();
            let accept = STANDARD.encode(
                digest(
                    &SHA1_FOR_LEGACY_USE_ONLY,
                    format!("{key}258EAFA5-E914-47DA-95CA-C5AB0DC85B11").as_bytes(),
                )
                .as_ref(),
            );
            server.write_all(format!("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n").as_bytes()).await.unwrap();
        }
    );
    let (local, _peer) = tokio::io::duplex(32);
    let task = tokio::spawn(relay_tcp(
        local,
        NetLocation::UNSPECIFIED,
        route(setup.unwrap().client_stream, vec![]),
    ));
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(61), server.read_u8())
            .await
            .unwrap()
            .unwrap(),
        0x89
    );
    task.abort();
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn desktop_splices_and_preserves_half_closes() {
    async fn pair() -> (tokio::net::TcpStream, tokio::net::TcpStream) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let (a, b) = tokio::join!(
            listener.accept(),
            tokio::net::TcpStream::connect(listener.local_addr().unwrap())
        );
        (a.unwrap().0, b.unwrap())
    }
    for reverse in [false, true] {
        let (local, mut a) = pair().await;
        let (remote, mut b) = pair().await;
        if reverse {
            std::mem::swap(&mut a, &mut b);
        }
        crate::splice::TEST_SPLICED_BYTES.set(0);
        let task = tokio::spawn(relay_tcp(
            local,
            NetLocation::UNSPECIFIED,
            route(remote, vec![]),
        ));

        a.write_all(&[1; 32768]).await.unwrap();
        a.shutdown().await.unwrap();
        let mut data = Vec::new();
        b.read_to_end(&mut data).await.unwrap();
        assert_eq!(data, vec![1; 32768]);
        b.write_all(&[2; 32768]).await.unwrap();
        b.shutdown().await.unwrap();
        let mut data = Vec::new();
        a.read_to_end(&mut data).await.unwrap();
        assert_eq!(data, vec![2; 32768]);
        task.await.unwrap().unwrap();
        assert!(crate::splice::TEST_SPLICED_BYTES.get() > 0);
    }
}

#[tokio::test(start_paused = true)]
async fn shared_stack_half_closes_preserve_both_directions() {
    use tcp_conn::TcpSocketState;
    for upload_first in [false, true] {
        let ctl = Arc::new(tcp_conn::TcpConnectionControl::new(32, 32));
        let (wake, _rx) = wake::Wake::new().unwrap();
        let local = tcp_conn::TcpConnection::new(ctl.clone(), wake);
        let (remote, mut peer) = tokio::io::duplex(32);
        let mut relay = Box::pin(relay_tcp(
            local,
            NetLocation::UNSPECIFIED,
            route(remote, vec![]),
        ));
        for upload in [upload_first, !upload_first] {
            if upload {
                ctl.enqueue_recv_data(b"request");
                ctl.set_recv_state(TcpSocketState::Closed);
                ctl.wake_receiver();
            } else {
                peer.write_all(b"reply").await.unwrap();
                peer.shutdown().await.unwrap();
            }
            if upload && !upload_first {
                relay.as_mut().await.unwrap();
            } else {
                assert!(futures::poll!(&mut relay).is_pending());
            }
            if upload {
                let mut data = Vec::new();
                peer.read_to_end(&mut data).await.unwrap();
                assert_eq!(data, b"request");
            } else {
                let mut data = [0; 5];
                assert_eq!(ctl.dequeue_send_data(&mut data), 5);
                assert_eq!(&data, b"reply");
                assert!(matches!(ctl.send_state(), TcpSocketState::Close));
                ctl.set_send_state(TcpSocketState::Closing);
                ctl.wake_sender();
            }
        }
        if upload_first {
            relay.await.unwrap();
        }
        assert!(!ctl.should_abort());
    }
}

#[tokio::test(start_paused = true)]
async fn blocked_prefix_uses_remaining_dial_time() {
    let ctl = Arc::new(tcp_conn::TcpConnectionControl::new(32, 32));
    let (wake, _rx) = wake::Wake::new().unwrap();
    let local = tcp_conn::TcpConnection::new(ctl.clone(), wake);
    let shutdown = Arc::new(tokio::sync::Notify::new());
    let remote = Slow(ctl.clone(), false, shutdown.clone());
    let mut relay = Box::pin(relay_tcp(local, NetLocation::UNSPECIFIED, async {
        tokio::time::sleep(Duration::from_secs(29)).await;
        route(remote, vec![1]).await
    }));
    assert!(futures::poll!(&mut relay).is_pending());
    tokio::time::advance(Duration::from_secs(29)).await;
    assert!(futures::poll!(&mut relay).is_pending());
    tokio::time::advance(Duration::from_secs(1)).await;
    assert!(futures::poll!(&mut relay).is_pending());
    assert!(ctl.should_abort());
    assert!(futures::poll!(std::pin::pin!(shutdown.notified())).is_ready());
    assert_eq!(relay.await.unwrap_err().kind(), io::ErrorKind::TimedOut);
}

#[tokio::test(start_paused = true)]
async fn slow_stack_shutdown_waits_for_peer() {
    use tcp_conn::TcpSocketState;
    for tracked in [false, true] {
        let ctl = Arc::new(tcp_conn::TcpConnectionControl::new(64, 64));
        let (wake, _rx) = wake::Wake::new().unwrap();
        let stack = tcp_conn::TcpConnection::new(ctl.clone(), wake);
        let local: Box<dyn AsyncStream> = if tracked {
            Box::new(crate::control::tracked_stream::TrackedStream::new(
                Box::new(crate::prepend_stream::PrependStream::new(stack, None)),
                crate::control::flows::test_guard(),
            ))
        } else {
            Box::new(stack)
        };
        let (remote, mut peer) = tokio::io::duplex(64);
        peer.write_all(b"complete response").await.unwrap();
        peer.shutdown().await.unwrap();
        let mut relay = Box::pin(relay_tcp(
            local,
            NetLocation::UNSPECIFIED,
            route(remote, vec![]),
        ));
        assert!(futures::poll!(&mut relay).is_pending());
        assert!(matches!(ctl.send_state(), TcpSocketState::Close));
        tokio::time::advance(Duration::from_secs(60)).await;
        assert!(futures::poll!(&mut relay).is_pending());
        let mut data = [0; 64];
        let n = ctl.dequeue_send_data(&mut data);
        assert_eq!(&data[..n], b"complete response");
        ctl.set_send_state(TcpSocketState::Closing);
        ctl.set_recv_state(TcpSocketState::Closed);
        ctl.wake_sender();
        ctl.wake_receiver();
        relay.await.unwrap();
        assert!(!ctl.should_abort());
    }
}

#[tokio::test(start_paused = true)]
async fn ordinary_relay_to_dead_wireguard_keeps_shutdown_deadline() {
    let ctl = Arc::new(tcp_conn::TcpConnectionControl::new(64, 64));
    let (wake, _rx) = wake::Wake::new().unwrap();
    let mut outbound = tcp_conn::TcpConnection::new(ctl.clone(), wake);
    let (mut local, mut client) = tokio::io::duplex(64);
    client.write_all(b"unacknowledged").await.unwrap();
    client.shutdown().await.unwrap();
    let start = tokio::time::Instant::now();
    let err = tokio::time::timeout(
        Duration::from_secs(6),
        crate::copy_bidirectional::copy_spliceable(
            &mut local,
            &mut outbound,
            false,
            Some(crate::util::SHUTDOWN_TIMEOUT),
        ),
    )
    .await
    .unwrap()
    .unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::TimedOut);
    assert_eq!(start.elapsed(), Duration::from_secs(5));
    drop(outbound);
    assert!(ctl.should_abort());
}

#[tokio::test(start_paused = true)]
async fn tun_upload_to_wireguard_waits_for_acknowledgments() {
    use tcp_conn::TcpSocketState;
    let ctl = Arc::new(tcp_conn::TcpConnectionControl::new(64, 64));
    let (wake, _rx) = wake::Wake::new().unwrap();
    let outbound = tcp_conn::TcpConnection::new(ctl.clone(), wake);
    let (local, mut client) = tokio::io::duplex(64);
    client.write_all(b"complete upload").await.unwrap();
    client.shutdown().await.unwrap();
    let mut relay = Box::pin(relay_tcp(
        local,
        NetLocation::UNSPECIFIED,
        route(outbound, vec![]),
    ));
    assert!(futures::poll!(&mut relay).is_pending());
    assert!(matches!(ctl.send_state(), TcpSocketState::Close));
    tokio::time::advance(Duration::from_secs(60)).await;
    assert!(futures::poll!(&mut relay).is_pending());
    let mut data = [0; 64];
    let n = ctl.dequeue_send_data(&mut data);
    assert_eq!(&data[..n], b"complete upload");
    ctl.set_send_state(TcpSocketState::Closing);
    ctl.set_recv_state(TcpSocketState::Closed);
    ctl.wake_sender();
    ctl.wake_receiver();
    relay.await.unwrap();
    assert!(!ctl.should_abort());
}
