use super::*;
use crate::tcp_factory::tcp_client_handler_factory::create_test_selector;
use etherparse::PacketBuilder;
use futures::FutureExt;
use smoltcp::wire::{IpAddress, IpProtocol, Ipv4Packet, TcpPacket};
use std::os::fd::AsRawFd;
use std::os::unix::net::UnixDatagram;
use std::panic::AssertUnwindSafe;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UnixDatagram as AsyncDatagram};
use tokio::time::timeout;

fn packet(sequence: u32, ack: Option<u32>, fin: bool, data: &[u8]) -> Vec<u8> {
    let builder =
        PacketBuilder::ipv4([10, 23, 0, 2], [198, 51, 100, 9], 64).tcp(12001, 8080, sequence, 8192);
    let mut builder = match ack {
        Some(ack) => builder.ack(ack),
        None => builder.syn(),
    };
    if fin {
        builder = builder.fin();
    }
    let mut bytes = Vec::new();
    builder.write(&mut bytes, data).unwrap();
    bytes
}

fn reply(bytes: &[u8]) -> TcpPacket<&[u8]> {
    let ip = Ipv4Packet::new_checked(bytes).unwrap();
    assert_eq!(ip.src_addr().octets(), [198, 51, 100, 9]);
    assert_eq!(ip.dst_addr().octets(), [10, 23, 0, 2]);
    assert_eq!(ip.next_header(), IpProtocol::Tcp);
    assert!(ip.verify_checksum());
    let tcp = TcpPacket::new_checked(&bytes[usize::from(ip.header_len())..]).unwrap();
    assert_eq!(tcp.src_port(), 8080);
    assert_eq!(tcp.dst_port(), 12001);
    assert!(tcp.verify_checksum(
        &IpAddress::from(ip.src_addr()),
        &IpAddress::from(ip.dst_addr())
    ));
    assert!(!tcp.rst());
    tcp
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn raw_fd_tcp_sniffs_http_and_replays_through_packet_ingress() {
    let (wire, tun) = UnixDatagram::pair().unwrap();
    wire.set_nonblocking(true).unwrap();
    let wire = AsyncDatagram::from_std(wire).unwrap();
    let exit = TcpListener::bind("0.0.0.0:0").await.unwrap();
    let resolver: Arc<dyn Resolver> = Arc::new(crate::resolver::NativeResolver::new());
    let rule = crate::config::test_support::from_yaml(&format!(
        "masks: sniff.example\naction: allow\noverride_address: 127.0.0.1:{}",
        exit.local_addr().unwrap().port(),
    ))
    .unwrap();
    let selector = Arc::new(
        create_test_selector(vec![rule], resolver.clone())
            .unwrap()
            .with_sniff(true),
    );
    let config = TunServerConfig::new()
        .raw_fd(tun.as_raw_fd())
        .close_fd_on_drop(false)
        .packet_information(false);
    let (shutdown, shutdown_rx) = oneshot::channel();
    wire.send(&packet(100, None, false, &[])).await.unwrap();
    let server = tokio::spawn(run_tun_server(config, selector, resolver, shutdown_rx));
    let outcome = AssertUnwindSafe(timeout(Duration::from_secs(10), async {
        let payload = crate::sniff::tests::http_request();
        let response = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";
        let upstream = async {
            let (mut stream, _) = exit.accept().await.unwrap();
            let mut received = Vec::new();
            stream.read_to_end(&mut received).await.unwrap();
            assert_eq!(received, payload);
            stream.write_all(response).await.unwrap();
            stream.shutdown().await.unwrap();
        };
        let client = async {
            let mut buffer = [0; 2048];
            let length = wire.recv(&mut buffer).await.unwrap();
            let syn_ack = reply(&buffer[..length]);
            assert!(syn_ack.syn() && syn_ack.ack());
            assert_eq!(syn_ack.ack_number().0, 101);
            let mut ack = (syn_ack.seq_number().0 as u32).wrapping_add(1);
            let mut sequence = 101;
            wire.send(&packet(sequence, Some(ack), false, &[]))
                .await
                .unwrap();
            for fragment in [&payload[..5], &payload[5..]] {
                wire.send(&packet(sequence, Some(ack), false, fragment))
                    .await
                    .unwrap();
                sequence += fragment.len() as u32;
            }
            wire.send(&packet(sequence, Some(ack), true, &[]))
                .await
                .unwrap();
            sequence += 1;
            let mut received = Vec::new();
            loop {
                let length = wire.recv(&mut buffer).await.unwrap();
                let tcp = reply(&buffer[..length]);
                if tcp.payload().is_empty() && !tcp.fin() {
                    continue;
                }
                let offset = tcp.seq_number().0.wrapping_sub(ack as i32);
                if offset < 0 {
                    // A delayed runner may observe a retransmission before its ACK is processed.
                    wire.send(&packet(sequence, Some(ack), false, &[]))
                        .await
                        .unwrap();
                    continue;
                }
                assert_eq!(offset, 0);
                received.extend_from_slice(tcp.payload());
                ack = ack.wrapping_add(tcp.payload().len() as u32 + u32::from(tcp.fin()));
                wire.send(&packet(sequence, Some(ack), false, &[]))
                    .await
                    .unwrap();
                if tcp.fin() {
                    break;
                }
            }
            assert_eq!(received, response);
        };
        tokio::join!(upstream, client);
    }))
    .catch_unwind()
    .await;
    let _ = shutdown.send(());
    timeout(Duration::from_secs(10), server)
        .await
        .expect("TUN shutdown stalled")
        .unwrap()
        .unwrap();
    match outcome {
        Ok(result) => result.expect("raw-FD TCP pipeline stalled"),
        Err(panic) => std::panic::resume_unwind(panic),
    }
}

async fn reset_upstream() -> (Arc<ClientProxySelector>, Arc<dyn Resolver>, TcpListener) {
    let exit = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let resolver: Arc<dyn Resolver> = Arc::new(crate::resolver::NativeResolver::new());
    let rule = crate::config::test_support::from_yaml(&format!(
        "masks: 198.51.100.9\naction: allow\noverride_address: {}",
        exit.local_addr().unwrap(),
    ))
    .unwrap();
    (
        Arc::new(create_test_selector(vec![rule], resolver.clone()).unwrap()),
        resolver,
        exit,
    )
}

async fn reset_peer(exit: TcpListener) {
    let (mut stream, _) = exit.accept().await.unwrap();
    // Waits until the relay is active so the reset cannot race the upstream dial.
    assert_eq!(stream.read_u8().await.unwrap(), b'x');
    socket2::SockRef::from(&stream)
        .set_linger(Some(Duration::ZERO))
        .unwrap();
}

fn is_reset(bytes: &[u8]) -> bool {
    let ip = Ipv4Packet::new_checked(bytes).unwrap();
    let tcp = TcpPacket::new_checked(ip.payload()).unwrap();
    assert!(!tcp.fin());
    tcp.rst()
}

#[tokio::test]
async fn relay_tests_wireguard_stack_resets_on_upstream_error() {
    timeout(Duration::from_secs(5), async {
        let (selector, resolver, exit) = reset_upstream().await;
        let mut stack = crate::ip_stack::driver::PacketStack::new(
            vec!["10.23.0.1".parse().unwrap()],
            1408,
            true,
            Default::default(),
        )
        .unwrap();
        let mut output = stack.output.take().unwrap();
        let mut accepted = stack.tcp.take().unwrap();
        let send = async |data: Vec<u8>| {
            stack
                .input
                .send(PacketBuffer::copy_from_slice(&data))
                .await
                .unwrap();
            stack.handle.wake.notify();
        };
        send(packet(100, None, false, &[])).await;
        let syn_ack = output.recv().await.unwrap();
        let ack = (reply(&syn_ack).seq_number().0 as u32).wrapping_add(1);
        send(packet(101, Some(ack), false, &[])).await;
        let flow = accepted.recv().await.unwrap();
        let task = tokio::spawn(handle_tcp_connection(
            flow.connection,
            NetLocation::from_ip_addr(flow.target.ip(), flow.target.port()),
            selector,
            resolver,
            Some(flow.source),
        ));
        send(packet(101, Some(ack), false, b"x")).await;
        reset_peer(exit).await;
        while !is_reset(&output.recv().await.unwrap()) {}
        task.await.unwrap().unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn relay_tests_raw_tun_resets_on_upstream_error() {
    let (selector, resolver, exit) = reset_upstream().await;
    let (wire, tun) = UnixDatagram::pair().unwrap();
    wire.set_nonblocking(true).unwrap();
    let wire = AsyncDatagram::from_std(wire).unwrap();
    let config = TunServerConfig::new()
        .raw_fd(tun.as_raw_fd())
        .close_fd_on_drop(false)
        .packet_information(false);
    let (shutdown, rx) = oneshot::channel();
    let server = tokio::spawn(run_tun_server(config, selector, resolver, rx));
    let result = timeout(Duration::from_secs(5), async {
        wire.send(&packet(100, None, false, &[])).await.unwrap();
        let mut bytes = [0; 2048];
        let n = wire.recv(&mut bytes).await.unwrap();
        let ack = (reply(&bytes[..n]).seq_number().0 as u32).wrapping_add(1);
        wire.send(&packet(101, Some(ack), false, &[]))
            .await
            .unwrap();
        wire.send(&packet(101, Some(ack), false, b"x"))
            .await
            .unwrap();
        reset_peer(exit).await;
        loop {
            let n = wire.recv(&mut bytes).await.unwrap();
            if is_reset(&bytes[..n]) {
                break;
            }
        }
    })
    .await;
    let _ = shutdown.send(());
    timeout(Duration::from_secs(5), server)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    result.unwrap();
}
