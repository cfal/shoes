use super::{driver::PacketStack, udp::UdpConnection};
use crate::{async_stream::*, config::tun::TunResourceLimits};
use std::{
    io,
    net::{IpAddr, SocketAddr},
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    task::JoinSet,
};

fn stack(inbound: bool, ip: &str) -> PacketStack {
    PacketStack::new(
        vec![ip.parse().unwrap()],
        1408,
        inbound,
        TunResourceLimits {
            // Keeps the transfer fixture at WireGuard's buffer size.
            tcp_buffer_size: 32 * 1024,
            max_tcp_connections: Some(8),
            max_udp_sessions: Some(8),
            max_udp_queued_bytes: Some(65535),
            ..Default::default()
        },
    )
    .unwrap()
}
/// Forwards packets directly between two stacks.
fn bridge(left: &mut PacketStack, right: &mut PacketStack) -> JoinSet<()> {
    let mut tasks = JoinSet::new();
    for (mut input, output, wake) in [
        (
            left.output.take().unwrap(),
            right.input.clone(),
            right.handle.wake.clone(),
        ),
        (
            right.output.take().unwrap(),
            left.input.clone(),
            left.handle.wake.clone(),
        ),
    ] {
        tasks.spawn(async move {
            while let Some(packet) = input.recv().await {
                if output.send(packet).await.is_err() {
                    break;
                }
                wake.notify();
            }
        });
    }
    tasks
}
/// Returns the port the stack allocates next; stacks start their port cursor at random.
async fn next_udp_port(stack: &PacketStack, target: SocketAddr) -> u16 {
    let probe = stack.handle.open_udp(target).await.unwrap();
    let port = probe.control.lock().local.port();
    if port == u16::MAX { 49152 } else { port + 1 }
}
async fn write_udp(stream: &mut UdpConnection, bytes: &[u8]) -> io::Result<()> {
    futures::future::poll_fn(|cx| std::pin::Pin::new(&mut *stream).poll_write_message(cx, bytes))
        .await
}
async fn read_udp(stream: &mut UdpConnection) -> io::Result<Vec<u8>> {
    let mut bytes = [0; 2048];
    let mut buf = tokio::io::ReadBuf::new(&mut bytes);
    futures::future::poll_fn(|cx| std::pin::Pin::new(&mut *stream).poll_read_message(cx, &mut buf))
        .await?;
    Ok(buf.filled().to_vec())
}

#[tokio::test]
async fn tcp_half_close_preserves_reply_and_large_transfer() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let mut client = stack(false, "10.77.0.2");
        let mut server = stack(true, "10.77.0.1");
        let mut tasks = bridge(&mut client, &mut server);
        let mut incoming = server.tcp.take().unwrap();
        tasks.spawn(async move {
            let mut stream = incoming.recv().await.unwrap().connection;
            let mut data = Vec::new();
            stream.read_to_end(&mut data).await.unwrap();
            assert_eq!(data, vec![0x5a; 200_000]);
            stream.write_all(b"after FIN").await.unwrap();
            stream.shutdown().await.unwrap();
        });
        let mut stream = client
            .handle
            .connect("198.18.0.1:443".parse().unwrap())
            .await
            .unwrap();
        stream.write_all(&vec![0x5a; 200_000]).await.unwrap();
        stream.shutdown().await.unwrap();
        let mut response = Vec::new();
        stream.read_to_end(&mut response).await.unwrap();
        assert_eq!(response, b"after FIN");
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn udp_empty_datagrams_boundaries_mtu_and_shutdown() {
    for (local, remote) in [("10.77.0.2", "10.77.0.1"), ("fd77::2", "fd77::1")] {
        tokio::time::timeout(Duration::from_secs(3), async {
            let mut client = stack(false, local);
            let mut server = stack(false, remote);
            let _bridge = bridge(&mut client, &mut server);
            let local: IpAddr = local.parse().unwrap();
            let remote: IpAddr = remote.parse().unwrap();
            let client_port = next_udp_port(&client, SocketAddr::new(remote, 53)).await;
            let server_port = next_udp_port(&server, SocketAddr::new(local, 53)).await;
            let target = SocketAddr::new(remote, server_port);
            let mut outbound = client.handle.open_udp(target).await.unwrap();
            assert_eq!(outbound.control.lock().local.port(), client_port);
            let mut reverse = server
                .handle
                .open_udp(SocketAddr::new(local, client_port))
                .await
                .unwrap();
            for data in [&b"one"[..], &b""[..], &b"three"[..]] {
                write_udp(&mut outbound, data).await.unwrap();
                assert_eq!(read_udp(&mut reverse).await.unwrap(), data);
                write_udp(&mut reverse, data).await.unwrap();
                assert_eq!(read_udp(&mut outbound).await.unwrap(), data);
            }
            write_udp(&mut outbound, &[0; 1408]).await.unwrap();
            assert_eq!(
                client
                    .drops
                    .mtu_exceeded
                    .load(std::sync::atomic::Ordering::Relaxed),
                1
            );
            write_udp(&mut outbound, b"after oversize").await.unwrap();
            assert_eq!(read_udp(&mut reverse).await.unwrap(), b"after oversize");
            let permit = outbound.control.lock().budget.acquire(65535).unwrap();
            write_udp(&mut outbound, b"over budget").await.unwrap();
            assert_eq!(
                client
                    .drops
                    .udp_tx_budget
                    .load(std::sync::atomic::Ordering::Relaxed),
                1
            );
            assert_eq!(client.drops.total(), 2);
            drop(permit);
            write_udp(&mut outbound, b"after budget").await.unwrap();
            assert_eq!(read_udp(&mut reverse).await.unwrap(), b"after budget");
            drop(client);
            assert!(read_udp(&mut outbound).await.is_err());
            assert!(write_udp(&mut outbound, b"closed").await.is_err());
        })
        .await
        .unwrap();
    }
}

#[tokio::test]
async fn canceled_connects_release_admission_and_stopped_handles_fail() {
    let mut client = stack(false, "10.77.0.2");
    for _ in 0..16 {
        assert!(
            tokio::time::timeout(
                Duration::from_millis(10),
                client.handle.connect("10.77.0.1:80".parse().unwrap())
            )
            .await
            .is_err()
        );
    }
    let mut server = stack(true, "10.77.0.1");
    while client.output.as_mut().unwrap().try_recv().is_some() {}
    let _bridge = bridge(&mut client, &mut server);
    let stream = tokio::time::timeout(
        Duration::from_secs(2),
        client.handle.connect("10.77.0.1:80".parse().unwrap()),
    )
    .await
    .unwrap()
    .unwrap();
    let handle = client.handle.clone();
    drop(stream);
    drop(client);
    assert_eq!(
        handle
            .open_udp("10.77.0.1:80".parse().unwrap())
            .await
            .err()
            .unwrap()
            .kind(),
        io::ErrorKind::NotConnected
    );
}

#[test]
fn adapters_have_the_required_traits() {
    fn tcp<T: AsyncStream>() {}
    fn udp<T: AsyncMessageStream>() {}
    tcp::<super::tcp_conn::TcpConnection>();
    udp::<UdpConnection>();
}

#[test]
fn shutdown_during_wake_acknowledgment_never_parks_the_worker() {
    let (sent, received) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        for _ in 0..256 {
            let stack = stack(false, "10.77.0.2");
            stack.handle.wake.notify();
            drop(stack);
        }
        sent.send(()).unwrap();
    });
    received.recv_timeout(Duration::from_secs(5)).unwrap();
}

fn queue_udp_reply(stack: &PacketStack, remote: SocketAddr, local: SocketAddr, data: &[u8]) {
    let packet = crate::tun::udp_handler::build_udp_packet(data, remote, local).unwrap();
    stack.input.try_send(packet).unwrap();
}

#[tokio::test]
async fn udp_receive_bursts_are_bounded_ordered_and_isolated() {
    use std::sync::atomic::Ordering;

    tokio::time::timeout(Duration::from_secs(3), async {
        let stack = stack(false, "10.77.0.2");
        let remote = "10.77.0.1:53".parse().unwrap();
        let mut stream = stack.handle.open_udp(remote).await.unwrap();
        let local = stream.control.lock().local;
        let mut other = stack.handle.open_udp(remote).await.unwrap();
        let other_local = other.control.lock().local;
        for byte in 0..144 {
            queue_udp_reply(&stack, remote, local, &[byte]);
        }
        // The other flow is a FIFO barrier: the entire burst arrived before we read it.
        queue_udp_reply(&stack, remote, other_local, &[200]);
        stack.handle.wake.notify();
        assert_eq!(read_udp(&mut other).await.unwrap(), [200]);
        assert_eq!(stack.drops.total(), 16);
        assert_eq!(stack.drops.udp_rx_full.load(Ordering::Relaxed), 16);
        for byte in 0..128 {
            assert_eq!(read_udp(&mut stream).await.unwrap(), [byte]);
        }
        queue_udp_reply(&stack, remote, local, &[201]);
        stack.handle.wake.notify();
        assert_eq!(read_udp(&mut stream).await.unwrap(), [201]);
        assert_eq!(stack.drops.total(), 16);
        drop(other);
        drop(stream);
        while stack.counts.outbound_udp.load(Ordering::Relaxed) != 0 {
            tokio::task::yield_now().await;
        }
        let counts = stack.counts.clone();
        drop(stack);
        assert_eq!(counts.tcp.load(Ordering::Relaxed), 0);
        assert_eq!(counts.outbound_udp.load(Ordering::Relaxed), 0);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn udp_receive_budget_is_shared_and_recovers_on_read_and_close() {
    use std::sync::atomic::Ordering;

    const BUDGET: usize = 65535;
    const BURST: usize = 50;
    const PAYLOAD: usize = 1300;
    const REMAINING: usize = BUDGET - BURST * PAYLOAD;

    tokio::time::timeout(Duration::from_secs(3), async {
        let stack = stack(false, "10.77.0.2");
        let remote = "10.77.0.1:53".parse().unwrap();
        let mut first = stack.handle.open_udp(remote).await.unwrap();
        let mut second = stack.handle.open_udp(remote).await.unwrap();
        let budget = first.control.lock().budget.clone();
        let first_local = first.control.lock().local;
        let second_local = second.control.lock().local;
        for _ in 0..BURST {
            queue_udp_reply(&stack, remote, first_local, &[1; PAYLOAD]);
        }
        queue_udp_reply(&stack, remote, second_local, &[2; REMAINING + 1]);
        queue_udp_reply(&stack, remote, second_local, &[3; REMAINING]);
        stack.handle.wake.notify();
        assert_eq!(read_udp(&mut second).await.unwrap(), [3; REMAINING]);
        assert_eq!(stack.drops.udp_rx_budget.load(Ordering::Relaxed), 1);
        assert_eq!(budget.snapshot().peak, BUDGET);
        assert_eq!(budget.available_permits(), REMAINING);

        assert_eq!(read_udp(&mut first).await.unwrap(), [1; PAYLOAD]);
        queue_udp_reply(&stack, remote, second_local, &[4; PAYLOAD]);
        stack.handle.wake.notify();
        assert_eq!(read_udp(&mut second).await.unwrap(), [4; PAYLOAD]);
        drop(first);
        assert_eq!(budget.available_permits(), BUDGET);
        assert_eq!(stack.drops.total(), 1);
    })
    .await
    .unwrap();
}

#[test]
fn udp_send_queue_backpressures_after_eight_and_close_releases_budget() {
    use super::{packet::PacketBuffer, udp::UdpControl, wake::Wake};
    use futures::FutureExt;
    use std::sync::{Arc, atomic::Ordering};

    let (wake, _receiver) = Wake::new().unwrap();
    let budget = Arc::new(crate::resources::Budget::new(Some(65535)));
    let mut stream = UdpConnection {
        control: Arc::new(parking_lot::Mutex::new(UdpControl {
            local: "10.77.0.2:1000".parse().unwrap(),
            remote: "10.77.0.1:53".parse().unwrap(),
            incoming: Default::default(),
            outgoing: Default::default(),
            reader: None,
            writer: None,
            closed: false,
            budget: budget.clone(),
        })),
        wake,
        mtu: 1408,
        drops: Default::default(),
    };
    for _ in 0..8 {
        write_udp(&mut stream, b"a")
            .now_or_never()
            .unwrap()
            .unwrap();
    }
    assert!(write_udp(&mut stream, b"b").now_or_never().is_none());
    assert_eq!(budget.snapshot().active, 8 * 29);
    assert_eq!(stream.drops.total(), 0);
    let mut control = stream.control.lock();
    assert!(control.writer.is_some());
    control.close();
    assert_eq!(budget.snapshot().active, 0);
    control.receive(PacketBuffer::copy_from_slice(b"late"), &stream.drops);
    assert_eq!(stream.drops.udp_rx_closed.load(Ordering::Relaxed), 1);
    assert_eq!(stream.drops.total(), 1);
}

#[tokio::test]
async fn udp_admission_and_remote_tuple_isolation() {
    tokio::time::timeout(Duration::from_secs(3), async {
        let mut stack = stack(false, "10.77.0.2");
        let remote: SocketAddr = "10.77.0.1:53".parse().unwrap();
        let mut streams = Vec::new();
        for _ in 0..8 {
            streams.push(stack.handle.open_udp(remote).await.unwrap());
        }
        assert!(stack.handle.open_udp(remote).await.is_err());
        let local = streams[0].control.lock().local;
        for source in ["10.77.0.3:53", "10.77.0.1:54"] {
            stack
                .input
                .send(
                    crate::tun::udp_handler::build_udp_packet(
                        b"spoofed",
                        source.parse().unwrap(),
                        local,
                    )
                    .unwrap(),
                )
                .await
                .unwrap();
            stack.handle.wake.notify();
        }
        assert!(
            tokio::time::timeout(Duration::from_millis(50), read_udp(&mut streams[0]))
                .await
                .is_err()
        );
        stack
            .input
            .send(crate::tun::udp_handler::build_udp_packet(b"valid", remote, local).unwrap())
            .await
            .unwrap();
        stack.handle.wake.notify();
        assert_eq!(read_udp(&mut streams[0]).await.unwrap(), b"valid");
        assert!(stack.udp.as_mut().unwrap().try_recv().is_err());
        drop(streams);
        let connection = stack.handle.open_udp(remote).await.unwrap();
        drop(connection);
        drop(stack);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn udp_drop_releases_each_admission_limit_without_retrying() {
    tokio::time::timeout(Duration::from_secs(3), async {
        for (sessions, destinations) in [(Some(1), None), (None, Some(1)), (Some(1), Some(1))] {
            let stack = PacketStack::new(
                vec!["10.77.0.2".parse().unwrap()],
                1408,
                false,
                TunResourceLimits {
                    max_udp_sessions: sessions,
                    max_udp_destinations: destinations,
                    ..Default::default()
                },
            )
            .unwrap();
            let remote = "10.77.0.1:53".parse().unwrap();
            let connection = stack.handle.open_udp(remote).await.unwrap();
            assert!(stack.handle.open_udp(remote).await.is_err());
            drop(connection);
            for _ in 0..128 {
                drop(stack.handle.open_udp(remote).await.unwrap());
            }
        }
    })
    .await
    .unwrap();
}

#[test]
fn tcp_timestamp_ms_advances_monotonically() {
    let first = super::tcp_timestamp_ms();
    std::thread::sleep(Duration::from_millis(5));
    let second = super::tcp_timestamp_ms();
    let delta = second.wrapping_sub(first);
    assert!(
        (2..5_000).contains(&delta),
        "expected monotonic millisecond advance, got delta={delta} ({first} -> {second})"
    );
}
