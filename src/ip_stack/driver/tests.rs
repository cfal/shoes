use super::super::test_gate::{GateControl, TestGate};
use super::*;
use shoes_test_support::HANG_LIMIT;
use smoltcp::wire::TcpControl;
use std::time::Duration;

fn queue_device() -> (QueueDevice, OutputReceiver) {
    let drops = Arc::new(PacketDrops::default());
    let (output, packets) = output_queue(OUTPUT_QUEUE_CAPACITY, 1408, drops.clone());
    (
        QueueDevice {
            packet: None,
            output,
            mtu: 1408,
            drops,
        },
        packets,
    )
}

fn pump_entry(
    entries: &mut TcpFlows,
    sockets: &mut SocketSet<'_>,
    handle: SocketHandle,
    at: Instant,
) {
    entries.entries.get_mut(&handle).unwrap().pump(
        handle,
        sockets.get_mut::<TcpSocket>(handle),
        at,
    );
}

#[test]
fn local_allocation_preserves_family_order_wraps_and_skips_both_flow_types() {
    let ipv4 = "10.77.0.1".parse().unwrap();
    let ipv6 = "fd77::1".parse().unwrap();
    let addresses = [ipv6, ipv4, "10.77.0.3".parse().unwrap()];
    let target = "10.77.0.2:443".parse().unwrap();
    let mut sockets = SocketSet::new(vec![]);
    let mut tcp = TcpFlows::default();
    tcp.insert(
        sockets.add(tcp_socket(4096)),
        TcpEntry {
            control: Arc::new(TcpConnectionControl::new(4096, 4096)),
            remote: target,
            local: SocketAddr::new(ipv4, LAST_EPHEMERAL_PORT),
            outbound: true,
            established: false,
            pending_connect: None,
            pending_accept: None,
        },
    );
    let local = SocketAddr::new(ipv4, FIRST_EPHEMERAL_PORT);
    let udp = HashMap::from([(
        local,
        UdpEntry(Arc::new(Mutex::new(UdpControl {
            local,
            remote: target,
            incoming: Default::default(),
            outgoing: Default::default(),
            reader: None,
            writer: None,
            closed: false,
            budget: Arc::new(Budget::new(None)),
        }))),
    )]);
    let mut next_port = LAST_EPHEMERAL_PORT;
    assert_eq!(
        allocate_local(&addresses, target, &mut next_port, &tcp, &udp).unwrap(),
        SocketAddr::new(ipv4, FIRST_EPHEMERAL_PORT + 1),
    );
    assert_eq!(next_port, FIRST_EPHEMERAL_PORT + 2);
    let error = allocate_local(&[ipv6], target, &mut next_port, &tcp, &udp).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::AddrNotAvailable);
    assert_eq!(
        error.to_string(),
        "WireGuard endpoint has no local address for this family",
    );
    assert_eq!(next_port, FIRST_EPHEMERAL_PORT + 2);
    next_port = LAST_EPHEMERAL_PORT;
    assert_eq!(
        allocate_local(
            &addresses,
            "[fd77::2]:443".parse().unwrap(),
            &mut next_port,
            &tcp,
            &udp,
        )
        .unwrap(),
        SocketAddr::new(ipv6, LAST_EPHEMERAL_PORT),
    );
    assert_eq!(next_port, FIRST_EPHEMERAL_PORT);
}

fn port_offset(port: u16) -> usize {
    assert!((FIRST_EPHEMERAL_PORT..=LAST_EPHEMERAL_PORT).contains(&port));
    usize::from(port - FIRST_EPHEMERAL_PORT)
}

#[tokio::test]
async fn canceled_commands_still_advance_the_local_port_cursor() {
    tokio::time::timeout(HANG_LIMIT, async {
        let stack = PacketStack::new(
            vec!["10.77.0.1".parse().unwrap()],
            1408,
            false,
            TunResourceLimits::default(),
        )
        .unwrap();
        let target = "10.77.0.2:443".parse().unwrap();
        let probe = stack.handle.open_udp(target).await.unwrap();
        let first = probe.control.lock().local.port();
        let (tcp, canceled) = oneshot::channel();
        drop(canceled);
        stack.handle.send(Command::Tcp(target, tcp)).await.unwrap();
        let (udp, canceled) = oneshot::channel();
        drop(canceled);
        stack.handle.send(Command::Udp(target, udp)).await.unwrap();
        let connection = stack.handle.open_udp(target).await.unwrap();
        let range = usize::from(LAST_EPHEMERAL_PORT - FIRST_EPHEMERAL_PORT) + 1;
        let last = connection.control.lock().local.port();
        assert_eq!((port_offset(last) + range - port_offset(first)) % range, 3);
    })
    .await
    .unwrap();
}

fn tcp_segment(
    source: SocketAddr,
    target: SocketAddr,
    sequence: u32,
    control: TcpControl,
    ack: Option<u32>,
) -> PacketBuffer {
    tcp_segment_with_data(source, target, sequence, control, ack, &[])
}

fn tcp_segment_with_data(
    source: SocketAddr,
    target: SocketAddr,
    sequence: u32,
    control: TcpControl,
    ack: Option<u32>,
    payload: &[u8],
) -> PacketBuffer {
    let mut tcp = etherparse::TcpHeader::new(source.port(), target.port(), sequence, 65535);
    tcp.syn = control == TcpControl::Syn;
    tcp.rst = control == TcpControl::Rst;
    tcp.fin = control == TcpControl::Fin;
    tcp.ack = ack.is_some();
    tcp.acknowledgment_number = ack.unwrap_or(0);
    let builder = match (source.ip(), target.ip()) {
        (IpAddr::V4(source), IpAddr::V4(target)) => {
            etherparse::PacketBuilder::ipv4(source.octets(), target.octets(), 64)
        }
        (IpAddr::V6(source), IpAddr::V6(target)) => {
            etherparse::PacketBuilder::ipv6(source.octets(), target.octets(), 64)
        }
        _ => unreachable!(),
    }
    .tcp_header(tcp);
    let mut packet = PacketBuffer::with_capacity(builder.size(payload.len()));
    packet.resize(builder.size(payload.len()));
    builder.write(&mut &mut packet[..], payload).unwrap();
    packet
}

#[tokio::test]
async fn inbound_publication_waits_for_handshake_and_preserves_final_ack_data_and_fin() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    tokio::time::timeout(HANG_LIMIT, async {
        for (source, target) in [
            ("10.77.0.2:40000", "198.18.0.1:443"),
            ("[fd77::2]:40000", "[fd77::1]:443"),
        ] {
            for fin in [false, true] {
                let source: SocketAddr = source.parse().unwrap();
                let target: SocketAddr = target.parse().unwrap();
                let mut stack =
                    PacketStack::new(vec![target.ip()], 1408, true, TunResourceLimits::default())
                        .unwrap();
                let mut accepted = stack.tcp.take().unwrap();
                let mut output = stack.output.take().unwrap();
                let syn = tcp_segment(source, target, 1000, TcpControl::Syn, None);
                stack
                    .input
                    .send(PacketBuffer::copy_from_slice(&syn))
                    .await
                    .unwrap();
                stack.input.send(syn).await.unwrap();
                stack.handle.wake.notify();
                let reply = output.recv().await.unwrap();
                let info = packet_info(&reply).unwrap();
                let tcp =
                    TcpPacket::new_checked(&reply[info.transport_offset..info.length]).unwrap();
                assert!(tcp.syn() && tcp.ack() && !tcp.rst());
                assert!(matches!(
                    accepted.try_recv(),
                    Err(mpsc::error::TryRecvError::Empty)
                ));
                stack
                    .input
                    .send(tcp_segment_with_data(
                        source,
                        target,
                        1001,
                        if fin {
                            TcpControl::Fin
                        } else {
                            TcpControl::None
                        },
                        Some((tcp.seq_number() + 1).0 as u32),
                        b"request",
                    ))
                    .await
                    .unwrap();
                stack.handle.wake.notify();
                let mut flow = accepted.recv().await.unwrap();
                assert_eq!(flow.source, source);
                assert_eq!(flow.target, target);
                let mut data = [0; 7];
                flow.connection.read_exact(&mut data).await.unwrap();
                assert_eq!(&data, b"request");
                if fin {
                    assert_eq!(flow.connection.read(&mut [0; 1]).await.unwrap(), 0);
                }
                flow.connection.write_all(b"response").await.unwrap();
                loop {
                    let reply = output.recv().await.unwrap();
                    let info = packet_info(&reply).unwrap();
                    let tcp =
                        TcpPacket::new_checked(&reply[info.transport_offset..info.length]).unwrap();
                    assert!(!tcp.rst());
                    if !tcp.payload().is_empty() {
                        assert_eq!(tcp.payload(), b"response");
                        break;
                    }
                }
                assert!(matches!(
                    accepted.try_recv(),
                    Err(mpsc::error::TryRecvError::Empty)
                ));
            }
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn unknown_tcp_segments_receive_resets_without_admitting_flows() {
    tokio::time::timeout(HANG_LIMIT, async {
        for inbound in [false, true] {
            for (local, source, transparent) in [
                ("10.77.0.1", "10.77.0.2:40000", "198.18.0.1"),
                ("fd77::1", "[fd77::2]:40000", "2001:db8::1"),
            ] {
                let mut stack = PacketStack::new(
                    vec![local.parse().unwrap()],
                    1408,
                    inbound,
                    TunResourceLimits::default(),
                )
                .unwrap();
                let source = source.parse().unwrap();
                let target = SocketAddr::new(
                    if inbound { transparent } else { local }.parse().unwrap(),
                    49152,
                );
                let mut output = stack.output.take().unwrap();
                let mut accepted = stack.tcp.take().unwrap();
                stack
                    .input
                    .send(tcp_segment(source, target, 5000, TcpControl::Rst, None))
                    .await
                    .unwrap();
                for control in [TcpControl::None, TcpControl::Fin, TcpControl::Syn] {
                    stack
                        .input
                        .send(tcp_segment(source, target, 5000, control, Some(7000)))
                        .await
                        .unwrap();
                    stack.handle.wake.notify();
                    let packet = output.recv().await.unwrap();
                    let info = packet_info(&packet).unwrap();
                    assert_eq!(info.source, target);
                    assert_eq!(info.target, source);
                    let tcp = TcpPacket::new_checked(&packet[info.transport_offset..]).unwrap();
                    assert!(tcp.rst());
                    assert_eq!(tcp.seq_number().0, 7000);
                    assert!(!tcp.ack());
                    assert!(matches!(
                        accepted.try_recv(),
                        Err(mpsc::error::TryRecvError::Empty)
                    ));
                }
                // FIFO processing makes the ACK reply a barrier for the preceding RST.
                assert!(output.try_recv().is_none());
            }
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn inbound_rejects_mapped_ipv4_packet_addresses() {
    tokio::time::timeout(HANG_LIMIT, async {
        let mut stack = PacketStack::new(
            vec!["fd77::1".parse().unwrap()],
            1408,
            true,
            TunResourceLimits::default(),
        )
        .unwrap();
        let mut accepted = stack.tcp.take().unwrap();
        let mut inbound_udp = stack.udp.take().unwrap();
        let source: SocketAddr = "[fd77::2]:40000".parse().unwrap();
        let target: SocketAddr = "[2001:db8::1]:443".parse().unwrap();
        let barrier =
            crate::tun::udp_handler::build_udp_packet(b"barrier", source, target).unwrap();

        for mapped in ["::ffff:0.0.0.0", "::ffff:224.0.0.251", "::ffff:127.0.0.1"] {
            let mapped = mapped.parse().unwrap();
            for (source, target) in [
                (source, SocketAddr::new(mapped, target.port())),
                (SocketAddr::new(mapped, source.port()), target),
            ] {
                stack
                    .input
                    .send(tcp_segment(source, target, 1000, TcpControl::Syn, None))
                    .await
                    .unwrap();
                stack
                    .input
                    .send(
                        crate::tun::udp_handler::build_udp_packet(b"rejected", source, target)
                            .unwrap(),
                    )
                    .await
                    .unwrap();
                stack
                    .input
                    .send(PacketBuffer::copy_from_slice(&barrier))
                    .await
                    .unwrap();
                stack.handle.wake.notify();
                // Receiving the sentinel proves both preceding packets were processed.
                assert_eq!(&*inbound_udp.recv().await.unwrap(), &*barrier);
                assert!(matches!(
                    accepted.try_recv(),
                    Err(mpsc::error::TryRecvError::Empty)
                ));
            }
        }
        assert_eq!(stack.drops.invalid_packet.load(Ordering::Relaxed), 12);
        assert_eq!(stack.drops.total(), 12);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn full_accept_queue_drops_syn_before_sending_synack() {
    tokio::time::timeout(HANG_LIMIT, async {
        let mut stack = PacketStack::new(
            vec!["10.77.0.1".parse().unwrap()],
            1408,
            true,
            TunResourceLimits::default(),
        )
        .unwrap();
        let mut accepted = stack.tcp.take().unwrap();
        let mut output = stack.output.take().unwrap();
        let mut inbound_udp = stack.udp.take().unwrap();
        let target = "198.18.0.1:443".parse().unwrap();
        let mut first_ack = None;
        for port in 40000..40000 + ACCEPT_QUEUE_CAPACITY as u16 {
            let source = SocketAddr::new("10.77.0.2".parse().unwrap(), port);
            stack
                .input
                .send(tcp_segment(source, target, 1000, TcpControl::Syn, None))
                .await
                .unwrap();
            stack.handle.wake.notify();
            let reply = output.recv().await.unwrap();
            if first_ack.is_none() {
                let ip = Ipv4Packet::new_checked(&*reply).unwrap();
                let tcp = TcpPacket::new_checked(ip.payload()).unwrap();
                first_ack = Some((tcp.seq_number() + 1).0 as u32);
            }
        }
        assert!(matches!(
            accepted.try_recv(),
            Err(mpsc::error::TryRecvError::Empty)
        ));
        let overflow = "10.77.0.2:50000".parse().unwrap();
        stack
            .input
            .send(tcp_segment(overflow, target, 1000, TcpControl::Syn, None))
            .await
            .unwrap();
        // The UDP sentinel is delivered only after the preceding SYN has been processed.
        stack
            .input
            .send(crate::tun::udp_handler::build_udp_packet(b"barrier", overflow, target).unwrap())
            .await
            .unwrap();
        stack.handle.wake.notify();
        inbound_udp.recv().await.unwrap();
        while let Some(packet) = output.try_recv() {
            let ip = Ipv4Packet::new_checked(&*packet).unwrap();
            assert_ne!(
                TcpPacket::new_checked(ip.payload()).unwrap().dst_port(),
                overflow.port()
            );
        }
        stack
            .input
            .send(tcp_segment(
                "10.77.0.2:40000".parse().unwrap(),
                target,
                1001,
                TcpControl::None,
                first_ack,
            ))
            .await
            .unwrap();
        stack.handle.wake.notify();
        let _first = accepted.recv().await.unwrap();
        stack
            .input
            .send(tcp_segment(overflow, target, 2000, TcpControl::Syn, None))
            .await
            .unwrap();
        stack.handle.wake.notify();
        loop {
            let packet = output.recv().await.unwrap();
            let ip = Ipv4Packet::new_checked(&*packet).unwrap();
            let tcp = TcpPacket::new_checked(ip.payload()).unwrap();
            if tcp.dst_port() == overflow.port() {
                assert!(tcp.syn() && tcp.ack());
                assert_eq!(tcp.ack_number().0, 2001);
                break;
            }
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn inbound_handshakes_use_the_configured_limit_not_the_packet_queue_limit() {
    tokio::time::timeout(HANG_LIMIT, async {
        let mut stack = PacketStack::new(
            vec!["10.77.0.1".parse().unwrap()],
            1408,
            true,
            TunResourceLimits {
                max_tcp_connections: Some(128),
                ..Default::default()
            },
        )
        .unwrap();
        let mut output = stack.output.take().unwrap();
        let mut accepted = stack.tcp.take().unwrap();
        let target = "198.18.0.1:443".parse().unwrap();
        let mut acknowledgments = Vec::new();
        for port in 40000..40096 {
            let source = SocketAddr::new("10.77.0.2".parse().unwrap(), port);
            stack
                .input
                .send(tcp_segment(source, target, 1000, TcpControl::Syn, None))
                .await
                .unwrap();
            stack.handle.wake.notify();
            loop {
                let reply = output.recv().await.unwrap();
                let ip = Ipv4Packet::new_checked(&*reply).unwrap();
                let tcp = TcpPacket::new_checked(ip.payload()).unwrap();
                assert!(tcp.syn() && tcp.ack() && !tcp.rst());
                if tcp.dst_port() == port {
                    acknowledgments.push((source, (tcp.seq_number() + 1).0 as u32));
                    break;
                }
            }
            assert!(matches!(
                accepted.try_recv(),
                Err(mpsc::error::TryRecvError::Empty)
            ));
        }
        let mut connections = Vec::new();
        for (source, ack) in acknowledgments {
            stack
                .input
                .send(tcp_segment(
                    source,
                    target,
                    1001,
                    TcpControl::None,
                    Some(ack),
                ))
                .await
                .unwrap();
            stack.handle.wake.notify();
            let connection = accepted.recv().await.unwrap();
            assert_eq!(connection.source, source);
            connections.push(connection);
        }
        assert_eq!(connections.len(), 96);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn accept_receiver_dropped_during_handshake_resets_the_connection() {
    tokio::time::timeout(HANG_LIMIT, async {
        let mut stack = PacketStack::new(
            vec!["10.77.0.1".parse().unwrap()],
            1408,
            true,
            TunResourceLimits {
                max_tcp_connections: Some(1),
                ..Default::default()
            },
        )
        .unwrap();
        let mut output = stack.output.take().unwrap();
        let source = "10.77.0.2:40000".parse().unwrap();
        let target = "198.18.0.1:443".parse().unwrap();
        stack
            .input
            .send(tcp_segment(source, target, 1000, TcpControl::Syn, None))
            .await
            .unwrap();
        stack.handle.wake.notify();
        let reply = output.recv().await.unwrap();
        let ip = Ipv4Packet::new_checked(&*reply).unwrap();
        let tcp = TcpPacket::new_checked(ip.payload()).unwrap();
        assert!(tcp.syn() && tcp.ack());
        let ack = (tcp.seq_number() + 1).0 as u32;
        drop(stack.tcp.take());
        stack
            .input
            .send(tcp_segment_with_data(
                source,
                target,
                1001,
                TcpControl::None,
                Some(ack),
                b"request",
            ))
            .await
            .unwrap();
        stack.handle.wake.notify();
        loop {
            let reply = output.recv().await.unwrap();
            let ip = Ipv4Packet::new_checked(&*reply).unwrap();
            if TcpPacket::new_checked(ip.payload()).unwrap().rst() {
                break;
            }
        }
        // Commands run before ingress, so two barriers also observe post-egress cleanup.
        for port in [53, 54] {
            let _barrier = stack
                .handle
                .open_udp(SocketAddr::new(target.ip(), port))
                .await
                .unwrap();
        }
        assert_eq!(stack.counts.tcp.load(Ordering::Relaxed), 0);
    })
    .await
    .unwrap();
}

#[test]
fn orphaned_fin_wait_releases_admission_even_when_peer_keeps_sending_acks() {
    use super::super::{TCP_ORPHAN_TIMEOUT, tcp_conn::TcpSocketState, tcp_poll_delay};
    use smoltcp::time::Duration as SmolDuration;

    for live_peer in [false, true] {
        let (mut device, mut packets) = queue_device();
        let start = now();
        let mut iface = Interface::new(Config::new(HardwareAddress::Ip), &mut device, start);
        let source: SocketAddr = "10.77.0.2:40000".parse().unwrap();
        let target: SocketAddr = "10.77.0.1:443".parse().unwrap();
        iface.update_ip_addrs(|ips| ips.push(IpCidr::new(target.ip().into(), 24)).unwrap());
        let mut socket = tcp_socket(4096);
        socket.listen(target).unwrap();
        let mut sockets = SocketSet::new(vec![]);
        let handle = sockets.add(socket);
        let control = Arc::new(TcpConnectionControl::new(4096, 4096));
        let connection = TcpConnection::new(control.clone(), Wake::new().unwrap().0);
        let mut entries = TcpFlows::default();
        entries.insert(
            handle,
            TcpEntry {
                control: control.clone(),
                remote: source,
                local: target,
                outbound: false,
                established: false,
                pending_connect: None,
                pending_accept: None,
            },
        );
        let counts = FlowCounts::default();
        device.packet = Some(tcp_segment(source, target, 1000, TcpControl::Syn, None));
        iface.poll(start, &mut device, &mut sockets);
        let synack = packets.try_recv().unwrap();
        let ip = Ipv4Packet::new_checked(&*synack).unwrap();
        let ack = (TcpPacket::new_checked(ip.payload()).unwrap().seq_number() + 1).0 as u32;
        device.packet = Some(tcp_segment(
            source,
            target,
            1001,
            TcpControl::None,
            Some(ack),
        ));
        iface.poll(start, &mut device, &mut sockets);
        pump_entry(&mut entries, &mut sockets, handle, start);
        sockets.get_mut::<TcpSocket>(handle).close();
        control.set_send_state(TcpSocketState::Closing);
        drop(connection);
        let deadline = control.orphan_deadline().unwrap();
        let abandoned = deadline - TCP_ORPHAN_TIMEOUT;
        pump_entry(&mut entries, &mut sockets, handle, abandoned);
        iface.poll_egress(abandoned, &mut device, &mut sockets);
        let fin = packets.try_recv().unwrap();
        let ip = Ipv4Packet::new_checked(&*fin).unwrap();
        assert!(TcpPacket::new_checked(ip.payload()).unwrap().fin());
        let ack = ack.wrapping_add(1);
        device.packet = Some(tcp_segment(
            source,
            target,
            1001,
            TcpControl::None,
            Some(ack),
        ));
        iface.poll(abandoned, &mut device, &mut sockets);
        assert_eq!(sockets.get::<TcpSocket>(handle).state(), State::FinWait2);
        assert!(!entries.entries[&handle].needs_abort());
        assert_eq!(sockets.get::<TcpSocket>(handle).keep_alive(), None);
        assert!(!reconcile_tcp(
            &mut entries,
            &mut sockets,
            &counts,
            &iface,
            abandoned
        ));
        assert_eq!(counts.tcp.load(Ordering::Relaxed), 1);

        for seconds in [1, 29, 59, 60] {
            let timestamp = abandoned + SmolDuration::from_secs(seconds);
            if live_peer {
                device.packet = Some(tcp_segment(
                    source,
                    target,
                    1001,
                    TcpControl::None,
                    Some(ack),
                ));
                iface.poll_ingress_single(timestamp, &mut device, &mut sockets);
            }
            assert_eq!(
                tcp_poll_delay(timestamp, None, std::iter::once(&*control)),
                Some(SmolDuration::from_secs(60 - seconds)),
            );
            pump_entry(&mut entries, &mut sockets, handle, timestamp);
            iface.poll_egress(timestamp, &mut device, &mut sockets);
            assert!(!reconcile_tcp(
                &mut entries,
                &mut sockets,
                &counts,
                &iface,
                timestamp
            ));
            assert_eq!(
                counts.tcp.load(Ordering::Relaxed),
                usize::from(seconds < 60)
            );
        }
        assert_eq!(entries.len(), 0);
        assert!(!entries.uses_local(target));
        assert_eq!(control.recv_state(), TcpSocketState::Closed);
    }
}

#[tokio::test]
async fn reset_releases_half_open_and_established_flows_before_the_next_syn() {
    for established in [false, true] {
        tokio::time::timeout(HANG_LIMIT, async {
            let mut stack = PacketStack::new(
                vec!["10.77.0.1".parse().unwrap()],
                1408,
                true,
                TunResourceLimits {
                    max_tcp_connections: Some(1),
                    ..Default::default()
                },
            )
            .unwrap();
            let mut accepted = stack.tcp.take().unwrap();
            let mut output = stack.output.take().unwrap();
            let target = "198.18.0.1:443".parse().unwrap();
            let first = "10.77.0.2:40000".parse().unwrap();
            let second = if established {
                first
            } else {
                "10.77.0.3:50000".parse().unwrap()
            };
            stack
                .input
                .send(tcp_segment(first, target, 1000, TcpControl::Syn, None))
                .await
                .unwrap();
            stack.handle.wake.notify();
            let reply = output.recv().await.unwrap();
            let ip = Ipv4Packet::new_checked(&*reply).unwrap();
            let tcp = TcpPacket::new_checked(ip.payload()).unwrap();
            assert!(tcp.syn() && tcp.ack());
            assert_eq!(tcp.ack_number().0, 1001);
            assert!(matches!(
                accepted.try_recv(),
                Err(mpsc::error::TryRecvError::Empty)
            ));
            let mut previous = if established {
                stack
                    .input
                    .send(tcp_segment(
                        first,
                        target,
                        1001,
                        TcpControl::None,
                        Some((tcp.seq_number() + 1).0 as u32),
                    ))
                    .await
                    .unwrap();
                stack.handle.wake.notify();
                Some(accepted.recv().await.unwrap())
            } else {
                None
            };

            // An abandoned connect responds to SYN-ACK with RST and no ACK flag.
            stack
                .input
                .try_send(tcp_segment(first, target, 1001, TcpControl::Rst, None))
                .unwrap();
            stack
                .input
                .try_send(tcp_segment(second, target, 5000, TcpControl::Syn, None))
                .unwrap();
            stack.handle.wake.notify();
            let reply = output.recv().await.unwrap();
            let ip = Ipv4Packet::new_checked(&*reply).unwrap();
            let tcp = TcpPacket::new_checked(ip.payload()).unwrap();
            assert_eq!(tcp.dst_port(), second.port());
            assert!(tcp.syn() && tcp.ack());
            stack
                .input
                .send(tcp_segment(
                    second,
                    target,
                    5001,
                    TcpControl::None,
                    Some((tcp.seq_number() + 1).0 as u32),
                ))
                .await
                .unwrap();
            stack.handle.wake.notify();
            let next = accepted.recv().await.unwrap();
            assert_eq!(next.source, second);
            assert_eq!(next.target, target);
            if let Some(previous) = &mut previous {
                use tokio::io::AsyncReadExt;
                assert_eq!(previous.connection.read(&mut [0; 1]).await.unwrap(), 0);
            }
            for port in [53, 54] {
                let _barrier = stack
                    .handle
                    .open_udp(SocketAddr::new(target.ip(), port))
                    .await
                    .unwrap();
            }
            assert_eq!(stack.counts.tcp.load(Ordering::Relaxed), 1);
            assert!(accepted.try_recv().is_err());
        })
        .await
        .unwrap();
    }
}

#[test]
fn inbound_handshake_timeout_is_lifted_only_after_establishment() {
    for complete in [false, true] {
        let (mut device, mut packets) = queue_device();
        let start = Instant::from_secs(1);
        let mut iface = Interface::new(Config::new(HardwareAddress::Ip), &mut device, start);
        let source: SocketAddr = "10.77.0.2:40000".parse().unwrap();
        let target: SocketAddr = "10.77.0.1:443".parse().unwrap();
        iface.update_ip_addrs(|ips| ips.push(IpCidr::new(target.ip().into(), 24)).unwrap());
        let mut socket = tcp_socket(4096);
        socket.listen(target).unwrap();
        let mut sockets = SocketSet::new(vec![]);
        let handle = sockets.add(socket);
        let control = Arc::new(TcpConnectionControl::new(4096, 4096));
        let (accepted, mut accepted_rx) = mpsc::channel(1);
        let mut entry = TcpEntry {
            control: control.clone(),
            remote: source,
            local: target,
            outbound: false,
            established: false,
            pending_connect: None,
            pending_accept: Some((
                accepted.clone().try_reserve_owned().unwrap(),
                TcpConnection::new(control, Wake::new().unwrap().0),
            )),
        };
        device.packet = Some(tcp_segment(source, target, 1000, TcpControl::Syn, None));
        iface.poll(start, &mut device, &mut sockets);
        let socket = sockets.get_mut::<TcpSocket>(handle);
        entry.pump(handle, socket, start);
        assert_eq!(socket.state(), State::SynReceived);
        assert_eq!(socket.timeout(), Some(TCP_HANDSHAKE_TIMEOUT));
        assert!(matches!(
            accepted_rx.try_recv(),
            Err(mpsc::error::TryRecvError::Empty)
        ));
        assert_eq!(accepted.capacity(), 0);
        if complete {
            let reply = packets.try_recv().unwrap();
            let ip = Ipv4Packet::new_checked(&*reply).unwrap();
            let tcp = TcpPacket::new_checked(ip.payload()).unwrap();
            let ack = (tcp.seq_number() + 1).0 as u32;
            device.packet = Some(tcp_segment(
                source,
                target,
                1001,
                TcpControl::None,
                Some(ack),
            ));
            iface.poll(start, &mut device, &mut sockets);
            let socket = sockets.get_mut::<TcpSocket>(handle);
            entry.pump(handle, socket, start);
            assert!(entry.established);
            assert_eq!(
                socket.timeout(),
                Some(super::super::TCP_PEER_SILENCE_TIMEOUT)
            );
        }
        iface.poll(
            start + TCP_HANDSHAKE_TIMEOUT + smoltcp::time::Duration::from_secs(1),
            &mut device,
            &mut sockets,
        );
        assert_eq!(
            sockets.get::<TcpSocket>(handle).state(),
            if complete {
                State::Established
            } else {
                State::Closed
            }
        );
        let flow = accepted_rx.try_recv().ok();
        assert_eq!(flow.is_some(), complete);
        drop(entry);
        assert_eq!(accepted.capacity(), 1);
    }
}

#[tokio::test]
async fn dropping_after_write_shutdown_finishes_the_fin_exchange_without_reset() {
    use tokio::io::AsyncWriteExt;

    tokio::time::timeout(Duration::from_secs(3), async {
        let mut stack = PacketStack::new(
            vec!["10.77.0.1".parse().unwrap()],
            1408,
            true,
            TunResourceLimits::default(),
        )
        .unwrap();
        let mut accepted = stack.tcp.take().unwrap();
        let mut output = stack.output.take().unwrap();
        let target = "198.18.0.1:443".parse().unwrap();
        let source = "10.77.0.2:40000".parse().unwrap();
        stack
            .input
            .send(tcp_segment(source, target, 1000, TcpControl::Syn, None))
            .await
            .unwrap();
        stack.handle.wake.notify();
        let synack = output.recv().await.unwrap();
        let ip = Ipv4Packet::new_checked(&*synack).unwrap();
        let tcp = TcpPacket::new_checked(ip.payload()).unwrap();
        let ack = (tcp.seq_number() + 1).0 as u32;
        stack
            .input
            .send(tcp_segment(
                source,
                target,
                1001,
                TcpControl::None,
                Some(ack),
            ))
            .await
            .unwrap();
        stack.handle.wake.notify();
        let mut flow = accepted.recv().await.unwrap();
        flow.connection.shutdown().await.unwrap();
        drop(flow);

        let fin = output.recv().await.unwrap();
        let ip = Ipv4Packet::new_checked(&*fin).unwrap();
        let tcp = TcpPacket::new_checked(ip.payload()).unwrap();
        assert!(tcp.fin() && !tcp.rst());
        let ack = (tcp.seq_number() + 1).0 as u32;
        stack
            .input
            .send(tcp_segment(
                source,
                target,
                1001,
                TcpControl::Fin,
                Some(ack),
            ))
            .await
            .unwrap();
        stack.handle.wake.notify();
        let reply = output.recv().await.unwrap();
        let ip = Ipv4Packet::new_checked(&*reply).unwrap();
        let tcp = TcpPacket::new_checked(ip.payload()).unwrap();
        assert!(tcp.ack() && !tcp.rst());
        assert_eq!(tcp.ack_number().0, 1002);
    })
    .await
    .unwrap();
}

fn single_command_channel() -> (StackHandle, mpsc::Receiver<Command>, WakeReceiver) {
    let (commands, receiver) = mpsc::channel(1);
    let (wake, wake_rx) = Wake::new().unwrap();
    let handle = StackHandle {
        commands,
        wake,
        running: Arc::new(AtomicBool::new(true)),
    };
    (handle, receiver, wake_rx)
}

#[tokio::test]
async fn command_channel_waits_for_capacity_and_rejects_closed_stack() {
    let (handle, mut receiver, _wake_rx) = single_command_channel();
    let target = "10.77.0.1:53".parse().unwrap();
    let command = || Command::Udp(target, oneshot::channel().0);
    handle.commands.try_send(command()).unwrap();
    let mut opening = Box::pin(handle.open_udp(target));
    assert!(futures::poll!(&mut opening).is_pending());
    receiver.try_recv().unwrap();
    assert!(futures::poll!(&mut opening).is_pending());
    let Command::Udp(_, result) = receiver.try_recv().unwrap() else {
        panic!("expected UDP open");
    };
    let _ = result.send(Err(io::ErrorKind::AddrNotAvailable.into()));
    assert_eq!(
        opening.await.err().unwrap().kind(),
        io::ErrorKind::AddrNotAvailable
    );
    handle.commands.try_send(command()).unwrap();
    let mut opening = Box::pin(handle.open_udp(target));
    assert!(futures::poll!(&mut opening).is_pending());
    drop(receiver);
    assert_eq!(
        opening.await.err().unwrap().kind(),
        io::ErrorKind::NotConnected
    );
    assert_eq!(
        handle.open_udp(target).await.err().unwrap().kind(),
        io::ErrorKind::NotConnected
    );
}

#[tokio::test]
async fn refused_outbound_handshakes_report_connection_refused() {
    tokio::time::timeout(HANG_LIMIT, async {
        for (local, target) in [("10.77.0.1", "10.77.0.2:443"), ("fd77::1", "[fd77::2]:443")] {
            let target: SocketAddr = target.parse().unwrap();
            let mut stack = PacketStack::new(
                vec![local.parse().unwrap()],
                1408,
                false,
                TunResourceLimits::default(),
            )
            .unwrap();
            let mut output = stack.output.take().unwrap();
            let reject = async {
                let syn = output.recv().await.unwrap();
                let info = packet_info(&syn).unwrap();
                let tcp = TcpPacket::new_checked(&syn[info.transport_offset..info.length]).unwrap();
                assert!(tcp.syn() && !tcp.ack());
                stack
                    .input
                    .send(tcp_segment(
                        target,
                        info.source,
                        0,
                        TcpControl::Rst,
                        Some((tcp.seq_number() + 1).0 as u32),
                    ))
                    .await
                    .unwrap();
                stack.handle.wake.notify();
            };
            let (result, ()) = tokio::join!(stack.handle.connect(target), reject);
            assert_eq!(
                result.err().unwrap().kind(),
                io::ErrorKind::ConnectionRefused
            );
        }
    })
    .await
    .unwrap();
}

#[tokio::test(start_paused = true)]
async fn tcp_connect_timeout_includes_waiting_for_command_capacity() {
    let (handle, mut receiver, _wake_rx) = single_command_channel();
    let target = "10.77.0.1:443".parse().unwrap();
    handle
        .commands
        .try_send(Command::Tcp(target, oneshot::channel().0))
        .unwrap();
    let error = handle.connect(target).await.err().unwrap();
    assert_eq!(error.kind(), io::ErrorKind::TimedOut);
    assert_eq!(error.to_string(), "WireGuard TCP connect timed out");
    receiver.try_recv().unwrap();
    assert!(matches!(
        receiver.try_recv(),
        Err(mpsc::error::TryRecvError::Empty)
    ));
}

#[tokio::test]
async fn udp_open_bursts_respect_flow_limits_not_queue_capacity() {
    tokio::time::timeout(HANG_LIMIT, async {
        let limit = COMMAND_QUEUE_CAPACITY * 4;
        let stack = PacketStack::new(
            vec!["10.77.0.1".parse().unwrap()],
            1408,
            false,
            TunResourceLimits {
                max_udp_sessions: Some(limit),
                max_udp_destinations: Some(limit),
                ..Default::default()
            },
        )
        .unwrap();
        let target = "10.77.0.2:53".parse().unwrap();
        let connections =
            futures::future::join_all((0..limit).map(|_| stack.handle.open_udp(target)))
                .await
                .into_iter()
                .collect::<io::Result<Vec<_>>>()
                .unwrap();
        assert_eq!(connections.len(), limit);
        assert_eq!(
            stack.handle.open_udp(target).await.err().unwrap().kind(),
            crate::resources::exhausted().kind()
        );
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn malformed_syns_do_not_admit_flows_or_capture_later_peers() {
    tokio::time::timeout(HANG_LIMIT, async {
        let mut stack = PacketStack::new(
            vec!["10.77.0.1".parse().unwrap()],
            1408,
            true,
            TunResourceLimits {
                max_tcp_connections: Some(1),
                ..Default::default()
            },
        )
        .unwrap();
        let mut accepted = stack.tcp.take().unwrap();
        let mut output = stack.output.take().unwrap();
        for malformed in 0..5 {
            let source = if malformed < 4 {
                "10.77.0.2"
            } else {
                "10.77.0.3"
            }
            .parse()
            .unwrap();
            let target = "198.18.0.1".parse().unwrap();
            let mut packet = PacketBuffer::with_capacity(44);
            packet.resize(44);
            let mut ip = Ipv4Packet::new_unchecked(&mut *packet);
            smoltcp::wire::Ipv4Repr {
                src_addr: source,
                dst_addr: target,
                next_header: IpProtocol::Tcp,
                payload_len: 24,
                hop_limit: 64,
            }
            .emit(&mut ip, &Default::default());
            let mut tcp = TcpPacket::new_unchecked(ip.payload_mut());
            tcp.set_header_len(24);
            tcp.set_src_port(if malformed == 2 { 0 } else { 40000 });
            tcp.set_dst_port(443);
            tcp.set_seq_number(smoltcp::wire::TcpSeqNumber(1000));
            tcp.set_syn(true);
            tcp.set_fin(malformed == 0);
            tcp.set_rst(malformed == 1);
            tcp.set_window_len(65535);
            if malformed == 3 {
                tcp.options_mut().copy_from_slice(&[2, 1, 0, 0]);
            }
            tcp.fill_checksum(&source.into(), &target.into());
            stack.input.send(packet).await.unwrap();
            stack.handle.wake.notify();
        }
        let reply = output.recv().await.unwrap();
        let ip = Ipv4Packet::new_checked(&*reply).unwrap();
        let tcp = TcpPacket::new_checked(ip.payload()).unwrap();
        assert_eq!(
            ip.dst_addr(),
            "10.77.0.3".parse::<std::net::Ipv4Addr>().unwrap()
        );
        assert!(tcp.syn() && tcp.ack());
        stack
            .input
            .send(tcp_segment(
                "10.77.0.3:40000".parse().unwrap(),
                "198.18.0.1:443".parse().unwrap(),
                1001,
                TcpControl::None,
                Some((tcp.seq_number() + 1).0 as u32),
            ))
            .await
            .unwrap();
        stack.handle.wake.notify();
        let flow = accepted.recv().await.unwrap();
        assert_eq!(flow.source, "10.77.0.3:40000".parse().unwrap());
        assert_eq!(flow.target, "198.18.0.1:443".parse().unwrap());
        // A command is processed after the packet batch, making the count assertion deterministic.
        let _barrier = stack
            .handle
            .open_udp("10.77.0.2:53".parse().unwrap())
            .await
            .unwrap();
        assert_eq!(stack.counts.tcp.load(Ordering::Relaxed), 1);
        assert!(accepted.try_recv().is_err());
    })
    .await
    .unwrap();
}

#[test]
fn classification_tracks_transport_offset_and_length() {
    for (source, target, offset) in [
        ("10.0.0.1:1", "10.0.0.2:2", 20),
        ("[fd77::1]:1", "[fd77::2]:2", 40),
    ] {
        let source = source.parse().unwrap();
        let target = target.parse().unwrap();
        let packet = crate::tun::udp_handler::build_udp_packet(b"data", source, target).unwrap();
        let info = packet_info(&packet).unwrap();
        assert_eq!(info.protocol, IpProtocol::Udp);
        assert_eq!(info.source, source);
        assert_eq!(info.target, target);
        assert!(!info.syn);
        assert_eq!(info.transport_offset, offset);
        assert_eq!(info.length, packet.len());
        assert_eq!(&packet[info.transport_offset + 8..info.length], b"data");

        if source.is_ipv4() {
            let mut options = packet[..offset].to_vec();
            options.extend_from_slice(&[0; 4]);
            options.extend_from_slice(&packet[offset..]);
            let length = options.len();
            let mut ip = Ipv4Packet::new_unchecked(&mut options);
            ip.set_header_len(24);
            ip.set_total_len(length as u16);
            ip.fill_checksum();
            let info = packet_info(&options).unwrap();
            assert_eq!(info.transport_offset, 24);
            assert_eq!(info.length, length);
            assert_eq!(&options[info.transport_offset + 8..info.length], b"data");
        }
    }
}

#[test]
fn classification_rejects_fragments_extensions_and_bad_checksums() {
    let packet = || {
        crate::tun::udp_handler::build_udp_packet(
            b"data",
            "10.0.0.1:1".parse().unwrap(),
            "10.0.0.2:2".parse().unwrap(),
        )
        .unwrap()
    };
    assert!(packet_info(&packet()).is_some());
    for offset in [0, 1] {
        let mut bytes = packet();
        let mut ip = Ipv4Packet::new_unchecked(&mut *bytes);
        ip.set_more_frags(true);
        ip.set_frag_offset(offset);
        ip.fill_checksum();
        assert!(packet_info(&bytes).is_none());
    }
    let mut bytes = packet();
    bytes[31] ^= 1;
    assert!(packet_info(&bytes).is_none());
    let mut bytes = packet();
    bytes[10] ^= 1;
    assert!(packet_info(&bytes).is_none());
    let mut bytes = crate::tun::udp_handler::build_udp_packet(
        b"data",
        "[fd77::1]:1".parse().unwrap(),
        "[fd77::2]:2".parse().unwrap(),
    )
    .unwrap();
    assert!(packet_info(&bytes).is_some());
    bytes[6] = 44;
    assert!(packet_info(&bytes).is_none());
}

fn tcp_segment_with_timestamp(
    source: SocketAddr,
    target: SocketAddr,
    sequence: u32,
    ack: u32,
    timestamp: Option<(u32, u32)>,
) -> PacketBuffer {
    let mut tcp = etherparse::TcpHeader::new(source.port(), target.port(), sequence, 65535);
    tcp.syn = true;
    tcp.ack = true;
    tcp.acknowledgment_number = ack;
    if let Some((tsval, tsecr)) = timestamp {
        tcp.set_options(&[etherparse::TcpOptionElement::Timestamp(tsval, tsecr)])
            .unwrap();
    }
    let (IpAddr::V4(source), IpAddr::V4(target)) = (source.ip(), target.ip()) else {
        unreachable!();
    };
    let builder =
        etherparse::PacketBuilder::ipv4(source.octets(), target.octets(), 64).tcp_header(tcp);
    let mut packet = PacketBuffer::with_capacity(builder.size(0));
    packet.resize(builder.size(0));
    builder.write(&mut &mut packet[..], &[]).unwrap();
    packet
}

/// Parses an emitted segment as smoltcp sees it, including TCP options.
fn tcp_repr(packet: &[u8]) -> (PacketInfo, smoltcp::wire::TcpRepr<'_>) {
    let info = packet_info(packet).unwrap();
    assert_eq!(info.protocol, IpProtocol::Tcp);
    let tcp = TcpPacket::new_checked(&packet[info.transport_offset..info.length]).unwrap();
    let repr = smoltcp::wire::TcpRepr::parse(
        &tcp,
        &info.source.ip().into(),
        &info.target.ip().into(),
        &Default::default(),
    )
    .unwrap();
    (info, repr)
}

async fn write_datagram(connection: &mut UdpConnection, data: &[u8]) {
    use crate::async_stream::AsyncWriteMessage;
    futures::future::poll_fn(|cx| {
        std::pin::Pin::new(&mut *connection).poll_write_message(cx, data)
    })
    .await
    .unwrap();
}

async fn wait_until(mut condition: impl FnMut() -> bool) {
    tokio::time::timeout(HANG_LIMIT, async {
        while !condition() {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    })
    .await
    .unwrap();
}

/// Queues UDP datagrams until `output` holds `len` undrained packets.
async fn fill_output(datagrams: &mut UdpConnection, output: &OutputReceiver, len: usize) {
    for _ in output.len()..len {
        write_datagram(datagrams, &[0xdd; 1200]).await;
    }
    wait_until(|| output.len() == len).await;
}

fn is_udp(packet: &[u8]) -> bool {
    packet_info(packet).unwrap().protocol == IpProtocol::Udp
}

#[tokio::test]
async fn fq_codel_prioritizes_new_tcp_connect_over_saturated_output_queue() {
    tokio::time::timeout(HANG_LIMIT, async {
        let mut stack = PacketStack::new(
            vec!["10.77.0.1".parse().unwrap()],
            1408,
            false,
            TunResourceLimits::default(),
        )
        .unwrap();
        let mut output = stack.output.take().unwrap();
        let mut datagrams = stack
            .handle
            .open_udp("10.77.0.2:53".parse().unwrap())
            .await
            .unwrap();
        // Saturates the queue with one bulk UDP flow and drains three 1228-byte packets so the
        // bulk bucket exhausts its quantum and rotates into old_flows.
        fill_output(&mut datagrams, &output, OUTPUT_QUEUE_CAPACITY).await;
        let bulk_sample = output.recv().await.unwrap();
        assert!(is_udp(&bulk_sample));
        assert!(is_udp(&output.recv().await.unwrap()));
        assert!(is_udp(&output.recv().await.unwrap()));
        fill_output(&mut datagrams, &output, OUTPUT_QUEUE_CAPACITY).await;
        assert_eq!(stack.drops.total(), 0);

        // Picks a target port whose 5-tuple hashes to a distinct bucket from the bulk UDP flow so
        // the test does not depend on random hash-seed collisions.
        let udp_local = datagrams.control.lock().local;
        let next_local_port = if udp_local.port() == LAST_EPHEMERAL_PORT {
            FIRST_EPHEMERAL_PORT
        } else {
            udp_local.port() + 1
        };
        let next_local = SocketAddr::new(udp_local.ip(), next_local_port);
        let bulk_bucket = output.bucket_of(&bulk_sample);
        let target = (443u16..1024)
            .map(|port| SocketAddr::new("10.77.0.2".parse().unwrap(), port))
            .find(|&candidate| {
                let probe_syn = tcp_segment(next_local, candidate, 1, TcpControl::Syn, None);
                output.bucket_of(&probe_syn) != bulk_bucket
            })
            .unwrap();

        let handle = stack.handle.clone();
        let connect = tokio::spawn(async move { handle.connect(target).await });
        wait_until(|| stack.drops.output_full.load(Ordering::Relaxed) >= 1).await;

        let syn = output.recv().await.unwrap();
        assert!(!is_udp(&syn), "new TCP SYN did not jump ahead of bulk UDP");
        let (syn_info, syn_repr) = tcp_repr(&syn);
        assert_eq!(syn_repr.control, TcpControl::Syn);
        assert_eq!(syn_info.target, target);

        stack
            .input
            .send(tcp_segment(
                target,
                syn_info.source,
                5000,
                TcpControl::Syn,
                Some((syn_repr.seq_number + 1).0 as u32),
            ))
            .await
            .unwrap();
        stack.handle.wake.notify();
        let _connection = connect.await.unwrap().unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn outbound_syn_includes_tcp_timestamp_and_echoes_peer_tsval() {
    use tokio::io::AsyncWriteExt;

    tokio::time::timeout(HANG_LIMIT, async {
        for peer_timestamps in [true, false] {
            let mut stack = PacketStack::new(
                vec!["10.77.0.1".parse().unwrap()],
                1408,
                false,
                TunResourceLimits::default(),
            )
            .unwrap();
            let mut output = stack.output.take().unwrap();
            let target: SocketAddr = "10.77.0.2:443".parse().unwrap();
            let handle = stack.handle.clone();
            let connect = tokio::spawn(async move { handle.connect(target).await });
            let syn = output.recv().await.unwrap();
            let (info, repr) = tcp_repr(&syn);
            let timestamp = repr.timestamp.unwrap();
            assert_ne!(timestamp.tsval, 0);
            assert_eq!(timestamp.tsecr, 0);
            assert!(
                super::super::tcp_timestamp_ms().wrapping_sub(timestamp.tsval) < 5_000,
                "timestamps follow the shared millisecond clock"
            );
            stack
                .input
                .send(tcp_segment_with_timestamp(
                    target,
                    info.source,
                    5000,
                    (repr.seq_number + 1).0 as u32,
                    peer_timestamps.then_some((777, timestamp.tsval)),
                ))
                .await
                .unwrap();
            stack.handle.wake.notify();
            let mut connection = connect.await.unwrap().unwrap();
            let ack = tcp_repr(&output.recv().await.unwrap()).1.timestamp;
            connection.write_all(b"after handshake").await.unwrap();
            let data = loop {
                let packet = output.recv().await.unwrap();
                if !tcp_repr(&packet).1.payload.is_empty() {
                    break packet;
                }
            };
            let (_, data) = tcp_repr(&data);
            assert_eq!(data.payload, b"after handshake");
            if peer_timestamps {
                assert_eq!(ack.unwrap().tsecr, 777);
                assert_eq!(data.timestamp.unwrap().tsecr, 777);
            } else {
                assert!(ack.is_none());
                assert!(data.timestamp.is_none());
            }
        }
    })
    .await
    .unwrap();
}

type Segments = Vec<(smoltcp::wire::TcpSeqNumber, Vec<u8>)>;

/// Polls the interface and returns emitted SYN and data segments.
fn poll_segments(
    iface: &mut Interface,
    device: &mut QueueDevice,
    sockets: &mut SocketSet<'_>,
    packets: &mut OutputReceiver,
    at: Instant,
) -> Segments {
    iface.poll(at, device, sockets);
    let mut segments = Vec::new();
    while let Some(packet) = packets.try_recv() {
        let (_, repr) = tcp_repr(&packet);
        if repr.control == TcpControl::Syn || !repr.payload.is_empty() {
            segments.push((repr.seq_number, repr.payload.to_vec()));
        }
    }
    segments
}

#[test]
fn tcp_retransmit_uses_200ms_min_rto_after_rtt_sample() {
    use smoltcp::time::Duration as SmolDuration;

    let (mut device, mut packets) = queue_device();
    let start = Instant::from_secs(1);
    let mut iface = Interface::new(Config::new(HardwareAddress::Ip), &mut device, start);
    let local: SocketAddr = "10.77.0.1:49152".parse().unwrap();
    let remote: SocketAddr = "10.77.0.2:443".parse().unwrap();
    iface.update_ip_addrs(|ips| ips.push(IpCidr::new(local.ip().into(), 24)).unwrap());
    let mut socket = tcp_socket(4096);
    assert_eq!(socket.min_rto(), SmolDuration::from_millis(200));
    assert_eq!(socket.initial_rto(), SmolDuration::from_secs(1));
    socket.connect(iface.context(), remote, local).unwrap();
    let mut sockets = SocketSet::new(vec![]);
    let handle = sockets.add(socket);
    let syn = poll_segments(&mut iface, &mut device, &mut sockets, &mut packets, start);
    assert_eq!(syn.len(), 1);
    let isn = syn[0].0;
    let at = start + SmolDuration::from_millis(1);
    device.packet = Some(tcp_segment(
        remote,
        local,
        5000,
        TcpControl::Syn,
        Some((isn + 1).0 as u32),
    ));
    poll_segments(&mut iface, &mut device, &mut sockets, &mut packets, at);
    sockets
        .get_mut::<TcpSocket>(handle)
        .send_slice(b"first")
        .unwrap();
    let first = poll_segments(&mut iface, &mut device, &mut sockets, &mut packets, at);
    assert_eq!(first, [(isn + 1, b"first".to_vec())]);
    let at = at + SmolDuration::from_millis(1);
    device.packet = Some(tcp_segment(
        remote,
        local,
        5001,
        TcpControl::None,
        Some((isn + 6).0 as u32),
    ));
    poll_segments(&mut iface, &mut device, &mut sockets, &mut packets, at);
    sockets
        .get_mut::<TcpSocket>(handle)
        .send_slice(b"lost")
        .unwrap();
    let lost = poll_segments(&mut iface, &mut device, &mut sockets, &mut packets, at);
    assert_eq!(lost, [(isn + 6, b"lost".to_vec())]);
    let early = at + SmolDuration::from_millis(199);
    assert!(poll_segments(&mut iface, &mut device, &mut sockets, &mut packets, early).is_empty());
    let expired = at + SmolDuration::from_millis(201);
    assert_eq!(
        poll_segments(&mut iface, &mut device, &mut sockets, &mut packets, expired),
        lost
    );
}

#[tokio::test]
async fn ephemeral_port_cursor_randomizes_across_stack_instances() {
    tokio::time::timeout(HANG_LIMIT, async {
        let mut ports = Vec::new();
        for _ in 0..8 {
            let stack = PacketStack::new(
                vec!["10.77.0.1".parse().unwrap()],
                1408,
                false,
                TunResourceLimits::default(),
            )
            .unwrap();
            let connection = stack
                .handle
                .open_udp("10.77.0.2:53".parse().unwrap())
                .await
                .unwrap();
            let port = connection.control.lock().local.port();
            port_offset(port);
            ports.push(port);
        }
        ports.sort_unstable();
        ports.dedup();
        // Eight sequential starts would all pick 49152; random starts collide with negligible odds.
        assert!(ports.len() > 1, "ports did not vary: {ports:?}");
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn drop_counters_distinguish_mtu_invalid_and_udp_drops() {
    tokio::time::timeout(HANG_LIMIT, async {
        let mut stack = PacketStack::new(
            vec!["10.77.0.1".parse().unwrap()],
            1408,
            false,
            TunResourceLimits::default(),
        )
        .unwrap();
        let _output = stack.output.take().unwrap();
        let remote: SocketAddr = "10.77.0.2:53".parse().unwrap();
        let mut connection = stack.handle.open_udp(remote).await.unwrap();
        let local = connection.control.lock().local;

        let mut corrupted =
            crate::tun::udp_handler::build_udp_packet(b"bad", remote, local).unwrap();
        let last = corrupted.len() - 1;
        corrupted[last] ^= 1;
        stack.input.send(corrupted).await.unwrap();
        let oversized =
            crate::tun::udp_handler::build_udp_packet(&[0; 1400], remote, local).unwrap();
        assert!(oversized.len() > 1408);
        stack.input.send(oversized).await.unwrap();
        for _ in 0..=crate::ip_stack::udp::RX_QUEUE_CAPACITY {
            stack
                .input
                .send(crate::tun::udp_handler::build_udp_packet(b"queued", remote, local).unwrap())
                .await
                .unwrap();
        }
        stack.handle.wake.notify();
        write_datagram(&mut connection, &[0; 1400]).await;
        wait_until(|| stack.drops.udp_rx_full.load(Ordering::Relaxed) == 1).await;

        let drops = &stack.drops;
        assert_eq!(drops.invalid_packet.load(Ordering::Relaxed), 1);
        assert_eq!(drops.mtu_exceeded.load(Ordering::Relaxed), 2);
        assert_eq!(drops.udp_rx_full.load(Ordering::Relaxed), 1);
        assert_eq!(drops.output_full.load(Ordering::Relaxed), 0);
        assert_eq!(drops.detour_dropped.load(Ordering::Relaxed), 0);
        assert_eq!(drops.total(), 4);
        assert_eq!(
            drops.to_string(),
            "packet_drops=4 output_drops=0 mtu_drops=2 invalid_drops=1 udp_drops=1 detour_drops=0 \
             udp_rx_full=1 udp_rx_closed=0 udp_rx_budget=0 udp_tx_budget=0 udp_inbound_full=0 udp_inbound_closed=0"
        );
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn udp_inbound_channel_drops_distinguish_full_and_closed() {
    tokio::time::timeout(HANG_LIMIT, async {
        let mut stack = PacketStack::new(
            vec!["10.77.0.1".parse().unwrap()],
            1408,
            true,
            TunResourceLimits::default(),
        )
        .unwrap();
        let source = "10.77.0.2:1000".parse().unwrap();
        let target = "10.77.0.1:53".parse().unwrap();
        let inject = || async {
            let packet = crate::tun::udp_handler::build_udp_packet(b"in", source, target).unwrap();
            stack.input.send(packet).await.unwrap();
            stack.handle.wake.notify();
        };
        for _ in 0..=UDP_QUEUE_CAPACITY {
            inject().await;
        }
        wait_until(|| stack.drops.udp_inbound_full.load(Ordering::Relaxed) == 1).await;
        drop(stack.udp.take());
        inject().await;
        wait_until(|| stack.drops.udp_inbound_closed.load(Ordering::Relaxed) == 1).await;
        assert_eq!(stack.drops.total(), 2);
    })
    .await
    .unwrap();
}

#[test]
fn pending_write_shutdown_counts_as_local_work() {
    use super::super::tcp_conn::TcpSocketState;

    let (mut device, mut packets) = queue_device();
    let start = Instant::from_secs(1);
    let mut iface = Interface::new(Config::new(HardwareAddress::Ip), &mut device, start);
    let source: SocketAddr = "10.77.0.2:40000".parse().unwrap();
    let target: SocketAddr = "10.77.0.1:443".parse().unwrap();
    iface.update_ip_addrs(|ips| ips.push(IpCidr::new(target.ip().into(), 24)).unwrap());
    let mut socket = tcp_socket(4096);
    socket.listen(target).unwrap();
    let mut sockets = SocketSet::new(vec![]);
    let handle = sockets.add(socket);
    let control = Arc::new(TcpConnectionControl::new(4096, 4096));
    let mut entries = TcpFlows::default();
    entries.insert(
        handle,
        TcpEntry {
            control: control.clone(),
            remote: source,
            local: target,
            outbound: false,
            established: false,
            pending_connect: None,
            pending_accept: None,
        },
    );
    let counts = FlowCounts::default();
    device.packet = Some(tcp_segment(source, target, 1000, TcpControl::Syn, None));
    iface.poll(start, &mut device, &mut sockets);
    let synack = packets.try_recv().unwrap();
    let ip = Ipv4Packet::new_checked(&*synack).unwrap();
    let ack = (TcpPacket::new_checked(ip.payload()).unwrap().seq_number() + 1).0 as u32;
    device.packet = Some(tcp_segment(
        source,
        target,
        1001,
        TcpControl::None,
        Some(ack),
    ));
    iface.poll(start, &mut device, &mut sockets);
    assert_eq!(sockets.get::<TcpSocket>(handle).state(), State::Established);
    control.set_send_state(TcpSocketState::Close);

    // A shutdown observed after the pump must keep the loop awake until the pump closes the socket.
    assert!(reconcile_tcp(
        &mut entries,
        &mut sockets,
        &counts,
        &iface,
        start
    ));
    assert_eq!(sockets.get::<TcpSocket>(handle).state(), State::Established);
    pump_entry(&mut entries, &mut sockets, handle, start);
    assert_eq!(control.send_state(), TcpSocketState::Closing);
    assert_eq!(sockets.get::<TcpSocket>(handle).state(), State::FinWait1);
    iface.poll_egress(start, &mut device, &mut sockets);
    let fin = packets.try_recv().unwrap();
    let ip = Ipv4Packet::new_checked(&*fin).unwrap();
    assert!(TcpPacket::new_checked(ip.payload()).unwrap().fin());
}

#[test]
fn expired_orphan_at_output_capacity_emits_rst_and_reclaims() {
    use crate::ip_stack::{TCP_ORPHAN_TIMEOUT, tcp_conn::TcpSocketState, tcp_poll_delay};

    let (mut device, mut packets) = queue_device();
    let mut iface = Interface::new(Config::new(HardwareAddress::Ip), &mut device, now());
    iface.update_ip_addrs(|list| {
        list.push(IpCidr::new(
            IpAddr::V4("10.77.0.1".parse().unwrap()).into(),
            0,
        ))
        .unwrap();
    });
    iface
        .routes_mut()
        .add_default_ipv4_route("10.77.0.1".parse().unwrap())
        .unwrap();
    iface.set_any_ip(true);

    let source: SocketAddr = "10.77.0.2:40000".parse().unwrap();
    let target: SocketAddr = "10.77.0.1:443".parse().unwrap();
    let mut sockets = SocketSet::new(vec![]);
    let mut socket = tcp_socket(32 * 1024);
    socket.listen(target).unwrap();
    let handle = sockets.add(socket);
    let start = now();
    device.packet = Some(tcp_segment(source, target, 1000, TcpControl::Syn, None));
    iface.poll_ingress_single(start, &mut device, &mut sockets);
    iface.poll_egress(start, &mut device, &mut sockets);
    let syn_ack = packets.try_recv().unwrap();
    let ip = Ipv4Packet::new_checked(&*syn_ack).unwrap();
    let ack = (TcpPacket::new_checked(ip.payload()).unwrap().seq_number() + 1).0 as u32;
    device.packet = Some(tcp_segment(
        source,
        target,
        1001,
        TcpControl::None,
        Some(ack),
    ));
    iface.poll(start, &mut device, &mut sockets);

    let (wake, _wake_rx) = Wake::new().unwrap();
    let control = Arc::new(TcpConnectionControl::new(32 * 1024, 32 * 1024));
    let connection = TcpConnection::new(control.clone(), wake);
    let mut entries = TcpFlows::default();
    entries.insert(
        handle,
        TcpEntry {
            control: control.clone(),
            remote: source,
            local: target,
            outbound: false,
            established: true,
            pending_connect: None,
            pending_accept: None,
        },
    );
    let counts = FlowCounts::default();
    sockets.get_mut::<TcpSocket>(handle).close();
    control.set_send_state(TcpSocketState::Closing);
    drop(connection);
    let deadline = control.orphan_deadline().unwrap();
    let abandoned = deadline - TCP_ORPHAN_TIMEOUT;
    pump_entry(&mut entries, &mut sockets, handle, abandoned);
    iface.poll_egress(abandoned, &mut device, &mut sockets);
    let _fin = packets.try_recv().unwrap();

    // Fills the output queue to capacity with another flow before the orphan expires.
    let bulk_packet = crate::tun::udp_handler::build_udp_packet(
        &[0xaa; 1200],
        "10.77.0.1:53".parse().unwrap(),
        "10.77.0.2:5353".parse().unwrap(),
    )
    .unwrap();
    for _ in 0..OUTPUT_QUEUE_CAPACITY {
        device.emit(PacketBuffer::copy_from_slice(&bulk_packet));
    }
    assert_eq!(packets.len(), OUTPUT_QUEUE_CAPACITY);

    pump_entry(&mut entries, &mut sockets, handle, deadline);
    assert_eq!(sockets.get::<TcpSocket>(handle).state(), State::Closed);
    iface.poll_egress(deadline, &mut device, &mut sockets);
    assert!(sockets.get::<TcpSocket>(handle).remote_endpoint().is_none());
    assert_eq!(device.drops.output_full.load(Ordering::Relaxed), 1);

    let mut saw_rst = false;
    while let Some(packet) = packets.try_recv() {
        if !is_udp(&packet) && tcp_repr(&packet).1.control == TcpControl::Rst {
            saw_rst = true;
            break;
        }
    }
    assert!(saw_rst, "final orphan RST was not retained in output queue");

    assert!(!reconcile_tcp(
        &mut entries,
        &mut sockets,
        &counts,
        &iface,
        deadline
    ));
    assert_eq!(entries.len(), 0);
    assert_eq!(counts.tcp.load(Ordering::Relaxed), 0);
    assert_eq!(
        tcp_poll_delay(
            deadline,
            iface.poll_delay(deadline, &sockets),
            entries.entries.values().map(|entry| &*entry.control),
        ),
        None
    );
}

#[tokio::test(start_paused = true)]
async fn only_expired_outbound_handshakes_report_driver_timeout() {
    use io::ErrorKind::{ConnectionRefused, NotConnected, TimedOut};

    enum Case {
        Silence,
        SourceLost,
        Reset,
        EarlyAbort,
    }

    // Only smoltcp advances, keeping the Tokio wrapper from supplying the error.
    for (case, expected) in [
        (Case::Silence, TimedOut),
        (Case::SourceLost, NotConnected),
        (Case::Reset, ConnectionRefused),
        (Case::EarlyAbort, NotConnected),
    ] {
        let (mut device, mut packets) = queue_device();
        let start = Instant::from_secs(1);
        let mut iface = Interface::new(Config::new(HardwareAddress::Ip), &mut device, start);
        let local: SocketAddr = "10.77.0.1:49152".parse().unwrap();
        let remote = "10.77.0.2:443".parse().unwrap();
        iface.update_ip_addrs(|ips| ips.push(IpCidr::new(local.ip().into(), 0)).unwrap());
        let mut socket = tcp_socket(4096);
        socket.connect(iface.context(), remote, local).unwrap();
        let mut sockets = SocketSet::new(vec![]);
        let handle = sockets.add(socket);
        let (stack, mut rx, _wake_rx) = single_command_channel();
        let mut dial = Box::pin(stack.connect(remote));
        assert!(futures::poll!(&mut dial).is_pending());
        let Command::Tcp(_, result) = rx.try_recv().unwrap() else {
            unreachable!()
        };
        let mut entries = TcpFlows::default();
        entries.insert(
            handle,
            TcpEntry::outbound(local, remote, 4096, stack.wake.clone(), result, start),
        );
        let counts = FlowCounts::default();
        iface.poll_egress(start, &mut device, &mut sockets);
        let syn = packets.try_recv().unwrap();
        let (_, segment) = tcp_repr(&syn);
        assert_eq!(segment.control, TcpControl::Syn);
        let at = match case {
            Case::EarlyAbort => start + smoltcp::time::Duration::from_secs(1),
            _ => start + TCP_HANDSHAKE_TIMEOUT,
        };
        if matches!(case, Case::Reset) {
            device.packet = Some(tcp_segment(
                remote,
                local,
                0,
                TcpControl::Rst,
                Some((segment.seq_number + 1).0 as u32),
            ));
            iface.poll_ingress_single(at, &mut device, &mut sockets);
        }
        pump_entry(&mut entries, &mut sockets, handle, at);
        if matches!(case, Case::SourceLost) {
            iface.update_ip_addrs(|ips| ips.clear());
        } else if matches!(case, Case::EarlyAbort) {
            // A non-timer close between pump and cleanup must not look like expiry.
            sockets.get_mut::<TcpSocket>(handle).abort();
        }
        iface.poll_egress(at, &mut device, &mut sockets);
        assert!(!reconcile_tcp(
            &mut entries,
            &mut sockets,
            &counts,
            &iface,
            at
        ));
        assert_eq!(entries.len(), 0);
        let std::task::Poll::Ready(Err(error)) = futures::poll!(&mut dial) else {
            panic!("missing dial error");
        };
        assert_eq!(error.kind(), expected);
        assert_eq!(
            counts.tcp_expired.load(Ordering::Relaxed),
            u64::from(expected == TimedOut)
        );
    }
}

#[tokio::test]
async fn shutdown_during_pending_connect_stays_not_connected() {
    tokio::time::timeout(HANG_LIMIT, async {
        let mut stack = PacketStack::new(
            vec!["10.77.0.1".parse().unwrap()],
            1408,
            false,
            TunResourceLimits::default(),
        )
        .unwrap();
        let handle = stack.handle.clone();
        let mut dial = Box::pin(handle.connect("10.77.0.2:443".parse().unwrap()));
        assert!(futures::poll!(&mut dial).is_pending());
        let syn = stack.output.as_mut().unwrap().recv().await.unwrap();
        assert_eq!(tcp_repr(&syn).1.control, TcpControl::Syn);
        drop(stack);
        assert_eq!(
            dial.await.err().unwrap().kind(),
            io::ErrorKind::NotConnected
        );
    })
    .await
    .unwrap();
}

fn single_slot_stack() -> PacketStack {
    PacketStack::new(
        vec!["10.77.0.1".parse().unwrap()],
        1408,
        false,
        TunResourceLimits {
            max_tcp_connections: Some(1),
            ..Default::default()
        },
    )
    .unwrap()
}

fn gate_next_batch(stack: &PacketStack, egress_polls: usize) -> GateControl {
    let (gate, paused) = TestGate::new();
    *stack.counts.before_commands.lock() = Some((gate, egress_polls));
    stack.handle.wake.notify();
    paused
}

fn queue_tcp(
    stack: &PacketStack,
    target: SocketAddr,
) -> oneshot::Receiver<io::Result<TcpConnection>> {
    let (tx, rx) = oneshot::channel();
    stack
        .handle
        .commands
        .try_send(Command::Tcp(target, tx))
        .unwrap();
    stack.handle.wake.notify();
    rx
}

#[tokio::test]
async fn cancelled_connect_releases_capacity_for_the_fifo_head() {
    for delivered in [false, true] {
        tokio::time::timeout(HANG_LIMIT, async {
            let mut stack = single_slot_stack();
            let target = "10.77.0.2:443".parse().unwrap();
            let mut output = stack.output.take().unwrap();
            let original = queue_tcp(&stack, target);
            let initial = output.recv().await.unwrap();
            let (first, syn) = tcp_repr(&initial);
            assert_eq!(syn.control, TcpControl::Syn);
            if delivered {
                stack
                    .input
                    .send(tcp_segment(
                        target,
                        first.source,
                        5000,
                        TcpControl::Syn,
                        Some((syn.seq_number + 1).0 as u32),
                    ))
                    .await
                    .unwrap();
                stack.handle.wake.notify();
                // Leaves the established connection inside the unread oneshot.
                wait_until(|| !original.is_empty()).await;
            }

            // Forces cancellation and replacement into the same command batch.
            let paused = gate_next_batch(&stack, EGRESS_POLL_LIMIT);
            paused.wait();
            assert_eq!(stack.counts.tcp.load(Ordering::Relaxed), 1);
            while output.try_recv().is_some() {}
            drop(original);
            let replacement = queue_tcp(&stack, target);
            let batch = if delivered { COMMAND_QUEUE_CAPACITY } else { 1 };
            let trailing: Vec<_> = (1..batch).map(|_| queue_tcp(&stack, target)).collect();
            drop(paused);

            let mut saw_reset = false;
            let mut reply = None;
            for _ in 0..2 {
                let packet = output.recv().await.unwrap();
                let (info, segment) = tcp_repr(&packet);
                if segment.control == TcpControl::Rst {
                    assert_eq!(info.source, first.source);
                    saw_reset = true;
                } else {
                    assert_eq!(segment.control, TcpControl::Syn);
                    assert_ne!(info.source, first.source);
                    reply = Some(tcp_segment(
                        target,
                        info.source,
                        6000,
                        TcpControl::Syn,
                        Some((segment.seq_number + 1).0 as u32),
                    ));
                }
            }
            assert!(saw_reset);
            for rx in trailing {
                let error = rx.await.unwrap().err().unwrap();
                assert!(crate::resources::is_exhausted(&error));
            }
            stack.input.send(reply.unwrap()).await.unwrap();
            stack.handle.wake.notify();
            let _live = replacement.await.unwrap().unwrap();
            let error = stack.handle.connect(target).await.err().unwrap();
            assert!(crate::resources::is_exhausted(&error));
            assert_eq!(stack.counts.tcp.load(Ordering::Relaxed), 1);
            assert_eq!(stack.counts.tcp_limit_deferred.load(Ordering::Relaxed), 1);
            assert_eq!(
                stack.counts.tcp_limit_rejected.load(Ordering::Relaxed),
                batch as u64
            );
            assert_eq!(stack.counts.tcp_expired.load(Ordering::Relaxed), 0);
        })
        .await
        .unwrap();
    }
}

#[tokio::test]
async fn failed_reclamation_does_not_defer_the_rest_of_the_batch() {
    tokio::time::timeout(HANG_LIMIT, async {
        let mut stack = single_slot_stack();
        let target = "10.77.0.2:443".parse().unwrap();
        let original = queue_tcp(&stack, target);
        let mut output = stack.output.take().unwrap();
        assert_eq!(
            tcp_repr(&output.recv().await.unwrap()).1.control,
            TcpControl::Syn
        );

        // Keeps the aborted socket's tuple until the pass after the retry.
        let paused = gate_next_batch(&stack, 0);
        paused.wait();
        while output.try_recv().is_some() {}
        drop(original);
        let requests = [(); 3].map(|_| queue_tcp(&stack, target));
        let (tx, udp) = oneshot::channel();
        stack
            .handle
            .commands
            .try_send(Command::Udp(target, tx))
            .unwrap();
        let retry = gate_next_batch(&stack, EGRESS_POLL_LIMIT);
        drop(paused);
        retry.wait();
        // This dial arrived after the snapshot. It can reuse the slot after the reset.
        let _late = queue_tcp(&stack, target);
        drop(retry);

        let _udp = udp.await.unwrap().unwrap();
        assert_eq!(stack.counts.tcp_limit_deferred.load(Ordering::Relaxed), 1);
        assert_eq!(stack.counts.tcp_limit_rejected.load(Ordering::Relaxed), 3);
        for mut request in requests {
            let error = request.try_recv().unwrap().err().unwrap();
            assert!(crate::resources::is_exhausted(&error));
        }
        let packets = [output.recv().await.unwrap(), output.recv().await.unwrap()];
        let controls = packets.map(|packet| tcp_repr(&packet).1.control);
        assert!(controls.contains(&TcpControl::Rst));
        assert!(controls.contains(&TcpControl::Syn));
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn synack_outcomes_require_matching_tuple_and_state_transition() {
    tokio::time::timeout(HANG_LIMIT, async {
        for (local, target) in [("10.77.0.1", "10.77.0.2:443"), ("fd77::1", "[fd77::2]:443")] {
            let mut stack = PacketStack::new(
                vec![local.parse().unwrap()],
                1408,
                false,
                TunResourceLimits::default(),
            )
            .unwrap();
            let wire_target: SocketAddr = target.parse().unwrap();
            let mut target = wire_target;
            if let SocketAddr::V6(addr) = &mut target {
                addr.set_flowinfo(123);
                addr.set_scope_id(7);
            }
            let mut dial = Box::pin(stack.handle.connect(target));
            assert!(futures::poll!(&mut dial).is_pending());
            let packet = stack.output.as_mut().unwrap().recv().await.unwrap();
            let (info, syn) = tcp_repr(&packet);
            assert_eq!(info.target, wire_target);
            let reply = |port, ack: usize| {
                tcp_segment(
                    SocketAddr::new(target.ip(), port),
                    info.source,
                    1234,
                    TcpControl::Syn,
                    Some((syn.seq_number + ack).0 as u32),
                )
            };
            let mut corrupt = reply(443, 1);
            corrupt[info.transport_offset + 16] ^= 1;
            let mut reset = reply(443, 1);
            let mut tcp = TcpPacket::new_unchecked(&mut reset[info.transport_offset..]);
            tcp.set_rst(true);
            tcp.fill_checksum(&wire_target.ip().into(), &info.source.ip().into());
            assert!(!packet_info(&reset).unwrap().synack);
            // Processes the duplicate before the pump clears the pending dial.
            let paused = gate_next_batch(&stack, EGRESS_POLL_LIMIT);
            paused.wait();
            stack.input.try_send(corrupt).unwrap();
            for (port, ack) in [(444, 1), (443, 2), (443, 1), (443, 1)] {
                stack.input.try_send(reply(port, ack)).unwrap();
            }
            drop(paused);
            let _connected = dial.await.unwrap();
            assert_eq!(stack.drops.invalid_packet.load(Ordering::Relaxed), 1);
            for counter in [
                &stack.counts.synack_unmatched,
                &stack.counts.synack_ignored,
                &stack.counts.synack_established,
                &stack.counts.synack_late,
            ] {
                assert_eq!(counter.load(Ordering::Relaxed), 1);
            }
        }
    })
    .await
    .unwrap();
}

fn echo(source: IpAddr, target: IpAddr) -> PacketBuffer {
    let mut bytes = Vec::new();
    match (source, target) {
        (IpAddr::V4(src), IpAddr::V4(dst)) => {
            etherparse::PacketBuilder::ipv4(src.octets(), dst.octets(), 64)
                .icmpv4_echo_request(123, 456)
                .write(&mut bytes, b"hello")
                .unwrap()
        }
        (IpAddr::V6(src), IpAddr::V6(dst)) => {
            etherparse::PacketBuilder::ipv6(src.octets(), dst.octets(), 64)
                .icmpv6_echo_request(123, 456)
                .write(&mut bytes, b"hello")
                .unwrap()
        }
        _ => unreachable!(),
    }
    PacketBuffer::copy_from_slice(&bytes)
}

#[tokio::test]
async fn echo_only_answers_valid_local_unicast_requests() {
    tokio::time::timeout(HANG_LIMIT, async {
        for [local, remote, other, multicast, unspecified] in [
            [
                "10.77.0.1",
                "10.77.0.2",
                "10.77.0.3",
                "224.0.0.1",
                "0.0.0.0",
            ],
            ["fd77::1", "fd77::2", "fd77::3", "ff02::1", "::"],
        ]
        .map(|row| row.map(|ip| ip.parse::<IpAddr>().unwrap()))
        {
            let mut stack =
                PacketStack::new(vec![local], 1408, true, TunResourceLimits::default()).unwrap();
            let mut output = stack.output.take().unwrap();
            for (src, dst) in [
                (remote, other),
                (remote, multicast),
                (remote, unspecified),
                (multicast, local),
                (unspecified, local),
            ] {
                stack.input.send(echo(src, dst)).await.unwrap();
            }
            let mut corrupt = echo(remote, local);
            *corrupt.last_mut().unwrap() ^= 1;
            stack.input.send(corrupt).await.unwrap();
            stack.input.send(echo(remote, local)).await.unwrap();
            stack.handle.wake.notify();
            let reply = output.recv().await.unwrap();
            let body = match (local, remote) {
                (IpAddr::V4(src), IpAddr::V4(dst)) => {
                    let ip = Ipv4Packet::new_checked(&*reply).unwrap();
                    assert_eq!((ip.src_addr(), ip.dst_addr()), (src, dst));
                    assert!(ip.verify_checksum());
                    assert!(
                        Icmpv4Packet::new_checked(ip.payload())
                            .unwrap()
                            .verify_checksum()
                    );
                    assert_eq!(ip.payload()[0], 0);
                    ip.payload()
                }
                (IpAddr::V6(src), IpAddr::V6(dst)) => {
                    let ip = Ipv6Packet::new_checked(&*reply).unwrap();
                    assert_eq!((ip.src_addr(), ip.dst_addr()), (src, dst));
                    assert!(
                        Icmpv6Packet::new_checked(ip.payload())
                            .unwrap()
                            .verify_checksum(&src, &dst)
                    );
                    assert_eq!(ip.payload()[0], 129);
                    ip.payload()
                }
                _ => unreachable!(),
            };
            assert_eq!(body[1], 0);
            assert_eq!(&body[4..], &echo(remote, local)[reply.len() - 9..]);
            assert!(output.try_recv().is_none());
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn oversized_datagrams_report_mtu_and_quote_invoking_packet() {
    tokio::time::timeout(HANG_LIMIT, async {
        for (local, remote) in [
            ("10.77.0.1:53", "10.77.0.2:1234"),
            ("[fd77::1]:53", "[fd77::2]:1234"),
        ] {
            let local: SocketAddr = local.parse().unwrap();
            let remote: SocketAddr = remote.parse().unwrap();
            let mut stack =
                PacketStack::new(vec![local.ip()], 1408, true, TunResourceLimits::default())
                    .unwrap();
            let mut output = stack.output.take().unwrap();
            let mut packet =
                crate::tun::udp_handler::build_udp_packet(&[42; 1450], remote, local).unwrap();
            if local.is_ipv4() {
                let mut ip = Ipv4Packet::new_unchecked(&mut *packet);
                ip.set_dont_frag(false);
                ip.fill_checksum();
                assert!(super::super::icmp::too_big(&packet, 1408).is_none());
                let mut ip = Ipv4Packet::new_unchecked(&mut *packet);
                ip.set_dont_frag(true);
                ip.fill_checksum();
            }
            stack
                .input
                .send(PacketBuffer::copy_from_slice(&packet))
                .await
                .unwrap();
            stack.handle.wake.notify();
            let reply = output.recv().await.unwrap();
            let body = if local.is_ipv4() {
                let ip = Ipv4Packet::new_checked(&*reply).unwrap();
                assert!(ip.verify_checksum());
                assert_eq!(IpAddr::V4(ip.dst_addr()), remote.ip());
                assert!(
                    Icmpv4Packet::new_checked(ip.payload())
                        .unwrap()
                        .verify_checksum()
                );
                assert_eq!(&ip.payload()[..2], &[3, 4]);
                assert_eq!(&ip.payload()[8..], &packet[..28]);
                ip.payload()
            } else {
                let ip = Ipv6Packet::new_checked(&*reply).unwrap();
                assert_eq!(IpAddr::V6(ip.dst_addr()), remote.ip());
                assert!(
                    Icmpv6Packet::new_checked(ip.payload())
                        .unwrap()
                        .verify_checksum(&ip.src_addr(), &ip.dst_addr())
                );
                assert_eq!(&ip.payload()[..2], &[2, 0]);
                assert_eq!(&ip.payload()[8..], &packet[..1232]);
                ip.payload()
            };
            assert_eq!(&body[4..8], &1408u32.to_be_bytes());
            assert_eq!(stack.drops.mtu_exceeded.load(Ordering::Relaxed), 1);
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn tunnel_mtu_update_limits_existing_udp_and_new_tcp_sockets() {
    tokio::time::timeout(HANG_LIMIT, async {
        let local = "10.77.0.1:80".parse::<SocketAddr>().unwrap();
        let remote = "10.77.0.2:1234".parse().unwrap();
        let mut stack =
            PacketStack::new(vec![local.ip()], 1408, true, TunResourceLimits::default()).unwrap();
        let mut output = stack.output.take().unwrap();
        let mut udp = stack.handle.open_udp(remote).await.unwrap();
        stack.handle.set_mtu(1200).await.unwrap();
        stack.handle.set_mtu(1450).await.unwrap();
        let next = stack.handle.open_udp(remote).await.unwrap();
        assert_eq!(next.mtu, 1200);
        write_datagram(&mut udp, &[0; 1173]).await;
        write_datagram(&mut udp, &[0; 1172]).await;
        assert_eq!(output.recv().await.unwrap().len(), 1200);
        assert_eq!(stack.drops.mtu_exceeded.load(Ordering::Relaxed), 1);
        stack
            .input
            .send(tcp_segment(remote, local, 42, TcpControl::Syn, None))
            .await
            .unwrap();
        stack.handle.wake.notify();
        let reply = output.recv().await.unwrap();
        assert_eq!(tcp_repr(&reply).1.max_seg_size, Some(1160));
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn only_valid_local_path_errors_reduce_tcp_mss() {
    tokio::time::timeout(HANG_LIMIT, async {
        for (local, remote, mtu, overhead) in [
            ("10.77.0.1:443", "10.77.0.2:1234", 1100usize, 40),
            ("[fd77::1]:443", "[fd77::2]:1234", 1300usize, 60),
        ] {
            let local: SocketAddr = local.parse().unwrap();
            let remote: SocketAddr = remote.parse().unwrap();
            let mut stack =
                PacketStack::new(vec![local.ip()], 1408, true, TunResourceLimits::default())
                    .unwrap();
            let mut output = stack.output.take().unwrap();
            let mut packet =
                crate::tun::udp_handler::build_udp_packet(&[1; 1340], local, remote).unwrap();
            if local.is_ipv4() {
                let mut ip = Ipv4Packet::new_unchecked(&mut *packet);
                ip.set_dont_frag(true);
                ip.fill_checksum();
            }
            let error = |mtu| super::super::icmp::too_big(&packet, mtu).unwrap();
            let valid = error(mtu);
            let mut corrupt = error(mtu);
            *corrupt.last_mut().unwrap() ^= 1;
            stack.input.send(corrupt).await.unwrap();
            stack
                .input
                .send(error(if local.is_ipv4() { 575 } else { 1279 }))
                .await
                .unwrap();
            let offset = packet_info(&valid).unwrap().transport_offset;
            let body = &valid[offset..];
            assert_eq!(
                super::super::icmp::reported_mtu(local.ip(), body),
                Some(mtu)
            );
            assert_eq!(super::super::icmp::reported_mtu(remote.ip(), body), None);
            assert_eq!(
                super::super::icmp::reported_mtu(local.ip(), &body[..16]),
                None
            );
            for (port, expected) in [(1234, 1408), (1235, mtu)] {
                if port == 1235 {
                    stack.input.send(error(mtu)).await.unwrap();
                }
                let peer = SocketAddr::new(remote.ip(), port);
                stack
                    .input
                    .send(tcp_segment(peer, local, 42, TcpControl::Syn, None))
                    .await
                    .unwrap();
                stack.handle.wake.notify();
                let reply = output.recv().await.unwrap();
                assert_eq!(
                    tcp_repr(&reply).1.max_seg_size,
                    Some((expected - overhead) as u16)
                );
            }
        }
    })
    .await
    .unwrap();
}
