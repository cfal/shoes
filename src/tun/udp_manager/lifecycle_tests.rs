use super::*;
use crate::async_stream::{
    AsyncFlushMessage, AsyncPing, AsyncReadMessage, AsyncShutdownMessage, AsyncWriteMessage,
};
use std::sync::atomic::{AtomicU8, Ordering};
use std::task::Context;

#[derive(Default)]
struct FlushState {
    mode: AtomicU8,
    entered: tokio::sync::Notify,
    waker: futures::task::AtomicWaker,
}

struct StalledFlush(Arc<FlushState>);

impl AsyncReadMessage for StalledFlush {
    fn poll_read_message(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
        _: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Poll::Pending
    }
}

impl AsyncWriteMessage for StalledFlush {
    fn poll_write_message(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<()>> {
        assert_eq!(data, b"packet");
        Poll::Ready(Ok(()))
    }
}

impl AsyncFlushMessage for StalledFlush {
    fn poll_flush_message(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.0.waker.register(cx.waker());
        self.0.entered.notify_one();
        match self.0.mode.load(Ordering::Acquire) {
            1 => Poll::Ready(Ok(())),
            2 => Poll::Ready(Err(io::ErrorKind::BrokenPipe.into())),
            _ => Poll::Pending,
        }
    }
}

impl AsyncShutdownMessage for StalledFlush {
    fn poll_shutdown_message(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

impl AsyncPing for StalledFlush {
    fn supports_ping(&self) -> bool {
        false
    }
    fn poll_write_ping(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<bool>> {
        Poll::Ready(Ok(false))
    }
}

impl AsyncMessageStream for StalledFlush {}

async fn buffered_xudp_replies(count: u16) -> Box<dyn AsyncMessageStream> {
    use crate::xudp::frame::{FrameMetadata, FrameOption, SessionStatus};
    use bytes::{BufMut, BytesMut};
    use tokio::io::AsyncWriteExt;

    let mut frames = BytesMut::new();
    for sequence in 0..count {
        FrameMetadata {
            session_id: 0,
            status: SessionStatus::Keep,
            option: FrameOption::new().with_data(),
            target: None,
            network: None,
        }
        .encode(&mut frames)
        .unwrap();
        frames.put_u16(2);
        frames.put_u16(sequence);
    }
    let (inner, mut peer) = tokio::io::duplex(frames.len());
    peer.write_all(&frames).await.unwrap();
    Box::new(crate::xudp::client_stream::XudpClientStream::new(
        Box::new(inner),
        NetLocation::UNSPECIFIED,
    ))
}

#[tokio::test(start_paused = true)]
async fn buffered_xudp_replies_survive_response_queue_backpressure() {
    const COUNT: u16 = 128;
    let peer = "10.0.0.2:1234".parse().unwrap();
    let source = "1.1.1.1:443".parse().unwrap();
    let (_write_tx, write_rx) = mpsc::channel(1);
    let (response_tx, mut response_rx) = mpsc::channel(RESPONSE_CHANNEL_SIZE);
    let slots = Arc::new(Budget::new(Some(1)));
    let mut tasks = tokio::task::JoinSet::new();
    tasks.spawn(destination_task(
        peer,
        source,
        buffered_xudp_replies(COUNT).await,
        write_rx,
        response_tx,
        slots.acquire(1).unwrap(),
        None,
    ));
    tokio::time::timeout(Duration::from_secs(1), async {
        for sequence in 0..COUNT {
            let (payload, actual_source, actual_peer) = response_rx.recv().await.unwrap();
            assert_eq!(&*payload, &sequence.to_be_bytes());
            assert_eq!((actual_source, actual_peer), (source, peer));
        }
        tasks.join_next().await.unwrap().unwrap();
    })
    .await
    .unwrap();
    assert_eq!(slots.available_permits(), 1);
}

#[tokio::test(start_paused = true)]
async fn manager_replies_survive_tun_queue_backpressure() {
    const COUNT: u16 = 128;
    let (_input, from_tun) = mpsc::channel(1);
    let (to_tun, output) = mpsc::channel(1);
    let (wake, _receiver) = super::super::wake::Wake::new().unwrap();
    let (reader, writer) =
        super::super::udp_handler::UdpHandler::new(from_tun, to_tun, wake.clone()).split();
    let manager = TunUdpManager::new(
        reader,
        writer,
        Arc::new(ClientProxySelector::new(Vec::new())),
        Arc::new(crate::resolver::NativeResolver::new()),
        TunResourceLimits::default(),
    );
    let (unused, _) = mpsc::channel(1);
    let (mut received, _) =
        super::super::udp_handler::UdpHandler::new(output, unused, wake).split();
    let responses = manager.response_tx.clone();
    let mut tasks = tokio::task::JoinSet::new();
    tasks.spawn(manager.run());
    tasks.spawn(async move {
        for sequence in 0..COUNT {
            responses
                .send((
                    PacketBuffer::copy_from_slice(&sequence.to_be_bytes()),
                    "1.1.1.1:443".parse().unwrap(),
                    "10.0.0.2:1234".parse().unwrap(),
                ))
                .await
                .unwrap();
        }
        Ok(())
    });
    tokio::time::timeout(Duration::from_secs(1), async {
        for sequence in 0..COUNT {
            let (payload, _, _) = received.next().await.unwrap();
            assert_eq!(&*payload, &sequence.to_be_bytes());
        }
    })
    .await
    .unwrap();
    tasks.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn backpressured_reply_releases_destination_on_every_exit_path() {
    for completion in ["success", "closed", "timeout", "cancel"] {
        let peer = "10.0.0.2:1234".parse().unwrap();
        let source = "1.1.1.1:443".parse().unwrap();
        let (_write_tx, write_rx) = mpsc::channel(1);
        let (response_tx, mut response_rx) = mpsc::channel(1);
        response_tx
            .send((PacketBuffer::copy_from_slice(b"occupied"), source, peer))
            .await
            .unwrap();
        let slots = Arc::new(Budget::new(Some(1)));
        let mut task = Box::pin(destination_task(
            peer,
            source,
            buffered_xudp_replies(1).await,
            write_rx,
            response_tx,
            slots.acquire(1).unwrap(),
            None,
        ));
        assert!(futures::poll!(task.as_mut()).is_pending());
        assert_eq!(slots.available_permits(), 0);
        assert_eq!(response_rx.len(), 1);
        match completion {
            "success" => {
                response_rx.recv().await.unwrap();
                task.await;
                let (payload, _, _) = response_rx.recv().await.unwrap();
                assert_eq!(&*payload, &0u16.to_be_bytes());
            }
            "closed" => {
                drop(response_rx);
                task.await;
            }
            "timeout" => {
                tokio::time::advance(WRITE_TIMEOUT).await;
                task.await;
                assert_eq!(response_rx.len(), 1);
            }
            "cancel" => drop(task),
            _ => unreachable!(),
        }
        assert_eq!(slots.available_permits(), 1);
    }
}

#[tokio::test(start_paused = true)]
async fn buffered_reply_bursts_share_capacity_without_losing_other_flows() {
    const COUNT: u16 = 128;
    const FLOWS: usize = 4;
    let (responses, mut received) = mpsc::channel(1);
    let slots = Arc::new(Budget::new(Some(FLOWS)));
    let mut tasks = tokio::task::JoinSet::new();
    let mut writers = Vec::new();
    for flow in 0..FLOWS {
        let (tx, rx) = mpsc::channel(1);
        writers.push(tx);
        tasks.spawn(destination_task(
            SocketAddr::from(([10, 0, 0, 2], 1000 + flow as u16)),
            "1.1.1.1:443".parse().unwrap(),
            buffered_xudp_replies(COUNT).await,
            rx,
            responses.clone(),
            slots.acquire(1).unwrap(),
            None,
        ));
    }
    drop(responses);
    let mut next = [0u16; FLOWS];
    tokio::time::timeout(Duration::from_secs(1), async {
        while let Some((payload, _, peer)) = received.recv().await {
            let sequence = &mut next[usize::from(peer.port() - 1000)];
            assert_eq!(&*payload, &sequence.to_be_bytes());
            *sequence += 1;
        }
        while let Some(result) = tasks.join_next().await {
            result.unwrap();
        }
    })
    .await
    .unwrap();
    assert_eq!(next, [COUNT; FLOWS]);
    assert_eq!(slots.available_permits(), FLOWS);
}

#[tokio::test(start_paused = true)]
async fn closed_tun_output_stops_the_udp_manager() {
    let (_input, from_tun) = mpsc::channel(1);
    let (to_tun, output) = mpsc::channel(1);
    let (wake, _receiver) = super::super::wake::Wake::new().unwrap();
    let (reader, writer) =
        super::super::udp_handler::UdpHandler::new(from_tun, to_tun, wake).split();
    let manager = TunUdpManager::new(
        reader,
        writer,
        Arc::new(ClientProxySelector::new(Vec::new())),
        Arc::new(crate::resolver::NativeResolver::new()),
        TunResourceLimits::default(),
    );
    manager
        .response_tx
        .send((
            PacketBuffer::copy_from_slice(b"reply"),
            "1.1.1.1:443".parse().unwrap(),
            "10.0.0.2:1234".parse().unwrap(),
        ))
        .await
        .unwrap();
    drop(output);
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(1), manager.run())
            .await
            .unwrap()
            .unwrap_err()
            .kind(),
        io::ErrorKind::BrokenPipe
    );
}

#[tokio::test(start_paused = true)]
async fn queued_fake_dns_writes_continue_polling_delayed_replies() {
    use hickory_resolver::proto::{
        op::{Message, Query},
        rr::{Name, RecordType},
    };
    #[derive(Debug)]
    struct DelayedDns;
    impl Resolver for DelayedDns {
        fn resolve_location(&self, _: &NetLocation) -> crate::resolver::ResolveFuture {
            unreachable!()
        }
        fn exchange(&self, bytes: Vec<u8>) -> crate::resolver::DnsExchangeFuture {
            Box::pin(async move {
                tokio::time::sleep(Duration::from_millis(20)).await;
                Ok(Message::from_vec(&bytes)
                    .unwrap()
                    .into_response()
                    .to_vec()
                    .unwrap())
            })
        }
    }
    let context =
        Arc::new(crate::dns::DnsContext::new(Default::default(), Arc::new(DelayedDns)).unwrap());
    let budget = Arc::new(Budget::new(Some(4096)));
    let slots = Arc::new(Budget::new(Some(1)));
    let (tx, rx) = mpsc::channel(8);
    let (responses, mut received) = mpsc::channel(8);
    for id in 0..8 {
        let mut query = Message::query();
        query.metadata.id = id;
        query.add_query(Query::query(
            Name::from_ascii("queued.example.").unwrap(),
            if id % 2 == 0 {
                RecordType::TXT
            } else {
                RecordType::A
            },
        ));
        assert!(
            tx.try_send(
                QueuedPacket::reserve(
                    PacketBuffer::copy_from_slice(&query.to_vec().unwrap()),
                    &budget,
                    true,
                )
                .unwrap(),
            )
            .is_ok()
        );
    }
    let task = tokio::spawn(destination_task(
        "10.0.0.2:1234".parse().unwrap(),
        "198.18.0.1:53".parse().unwrap(),
        context.udp_stream(),
        rx,
        responses,
        slots.acquire(1).unwrap(),
        None,
    ));
    tokio::time::timeout(Duration::from_secs(1), async {
        for id in 0..8 {
            let (bytes, source, peer) = received.recv().await.unwrap();
            assert_eq!(source, "198.18.0.1:53".parse().unwrap());
            assert_eq!(peer, "10.0.0.2:1234".parse().unwrap());
            assert_eq!(Message::from_vec(&bytes).unwrap().metadata.id, id);
        }
    })
    .await
    .unwrap();
    drop(tx);
    task.await.unwrap();
    assert_eq!(budget.available_permits(), 4096);
    assert_eq!(slots.available_permits(), 1);
}

#[tokio::test(start_paused = true)]
async fn packet_permit_survives_pending_flush_and_all_termination_paths() {
    for completion in ["success", "error", "timeout", "cancel"] {
        let budget = Arc::new(Budget::new(Some(6)));
        let slots = Arc::new(Budget::new(Some(1)));
        let state = Arc::new(FlushState::default());
        let (write_tx, write_rx) = mpsc::channel(1);
        let (response_tx, _response_rx) = mpsc::channel(1);
        let packet =
            QueuedPacket::reserve(PacketBuffer::copy_from_slice(b"packet"), &budget, true).unwrap();
        assert!(write_tx.try_send(packet).is_ok());
        let task = tokio::spawn(destination_task(
            "127.0.0.1:1234".parse().unwrap(),
            "127.0.0.1:4321".parse().unwrap(),
            Box::new(StalledFlush(state.clone())),
            write_rx,
            response_tx,
            slots.acquire(1).unwrap(),
            None,
        ));
        state.entered.notified().await;
        assert_eq!(budget.available_permits(), 0);
        assert_eq!(slots.available_permits(), 0);
        match completion {
            "success" | "error" => {
                state.mode.store(
                    if completion == "success" { 1 } else { 2 },
                    Ordering::Release,
                );
                state.waker.wake();
            }
            "timeout" => tokio::time::advance(WRITE_TIMEOUT + Duration::from_secs(1)).await,
            "cancel" => task.abort(),
            _ => unreachable!(),
        }
        drop(write_tx);
        let result = task.await;
        assert!(result.is_ok() || completion == "cancel" && result.unwrap_err().is_cancelled());
        assert_eq!(budget.available_permits(), 6);
        assert_eq!(slots.available_permits(), 1);
    }
}

#[test]
fn rejected_queue_packets_release_their_payload_permits() {
    let budget = Arc::new(Budget::new(Some(64)));
    let packet =
        || QueuedPacket::reserve(PacketBuffer::copy_from_slice(b"packet"), &budget, true).unwrap();
    let (tx, mut rx) = mpsc::channel(1);
    assert!(tx.try_send(packet()).is_ok());
    assert!(tx.try_send(packet()).is_err());
    assert_eq!(budget.available_permits(), 58);
    rx.close();
    assert!(tx.try_send(packet()).is_err());
    assert_eq!(budget.available_permits(), 58);
    drop(rx);
    assert_eq!(budget.available_permits(), 64);
}

#[tokio::test]
async fn manager_shares_setup_limit_across_sockets() {
    let (_, from_tun) = mpsc::channel(1);
    let (to_tun, _) = mpsc::channel(1);
    let (wake, _receiver) = super::super::wake::Wake::new().unwrap();
    let (reader, writer) =
        super::super::udp_handler::UdpHandler::new(from_tun, to_tun, wake).split();
    let mut manager = TunUdpManager::new(
        reader,
        writer,
        Arc::new(ClientProxySelector::new(Vec::new())),
        Arc::new(crate::resolver::NativeResolver::new()),
        TunResourceLimits::default(),
    );
    manager.total_setup.destinations = Arc::new(Budget::new(Some(1)));
    let budget = manager.total_setup.destinations.clone();
    let (started, mut attempts) = mpsc::unbounded_channel();
    manager.setup_gate = Some(started);
    let addr = |port| SocketAddr::from(([127, 0, 0, 1], port));
    let send = |manager: &mut TunUdpManager, source, target| {
        manager.handle_packet(
            addr(source),
            addr(target),
            PacketBuffer::copy_from_slice(b"x"),
        );
    };
    tokio::time::timeout(Duration::from_secs(5), async {
        send(&mut manager, 1000, 1);
        let (port, first) = attempts.recv().await.unwrap();
        assert_eq!(port, 1);
        assert_eq!(budget.snapshot().active, 1);
        send(&mut manager, 2000, 2);
        let (port, _exempt) = attempts.recv().await.unwrap();
        assert_eq!(port, 2);
        assert_eq!(budget.snapshot().rejected, 1);
        send(&mut manager, 2000, 3);
        while budget.snapshot().rejected < 2 {
            tokio::task::yield_now().await;
        }
        assert_eq!(manager.destination_slots.snapshot().active, 2);
        assert!(attempts.is_empty());
        drop(first);
        while budget.snapshot().active != 0 {
            tokio::task::yield_now().await;
        }
        send(&mut manager, 2000, 3);
        let (port, _retry) = attempts.recv().await.unwrap();
        assert_eq!(port, 3);
        assert_eq!(budget.snapshot().active, 1);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn default_session_admission_does_not_evict_at_the_old_limit() {
    let (_, from_tun) = mpsc::channel(1);
    let (to_tun, _) = mpsc::channel(1);
    let (wake, _receiver) = super::super::wake::Wake::new().unwrap();
    let (reader, writer) =
        super::super::udp_handler::UdpHandler::new(from_tun, to_tun, wake).split();
    let mut manager = TunUdpManager::new(
        reader,
        writer,
        Arc::new(ClientProxySelector::new(Vec::new())),
        Arc::new(crate::resolver::NativeResolver::new()),
        TunResourceLimits::default(),
    );
    for port in 10000..10300 {
        manager.create_session(SocketAddr::from(([127, 0, 0, 1], port)));
    }
    assert_eq!(manager.sessions.len(), 300);
    assert!(
        manager
            .sessions
            .contains(&SocketAddr::from(([127, 0, 0, 1], 10000)))
    );
}

#[test]
fn session_limit_does_not_preallocate_entries() {
    let limits = TunResourceLimits {
        max_udp_sessions: Some(usize::MAX),
        ..Default::default()
    };
    limits.validate().unwrap();
    let (_, from_tun) = mpsc::channel(1);
    let (to_tun, _) = mpsc::channel(1);
    let (wake, _receiver) = super::super::wake::Wake::new().unwrap();
    let (reader, writer) =
        super::super::udp_handler::UdpHandler::new(from_tun, to_tun, wake).split();
    let manager = TunUdpManager::new(
        reader,
        writer,
        Arc::new(ClientProxySelector::new(Vec::new())),
        Arc::new(crate::resolver::NativeResolver::new()),
        limits,
    );
    assert!(manager.sessions.is_empty());
    assert_eq!(manager.sessions.cap().get(), usize::MAX);
}

#[tokio::test]
async fn burst_packets_share_a_byte_budget_across_both_queue_stages() {
    const BURST: usize = 128;
    let budget = Arc::new(Budget::new(Some(BURST * 10)));
    let (session_tx, mut session_rx) = mpsc::channel(CHANNEL_SIZE);
    let (destination_tx, destination_rx) = mpsc::channel(CHANNEL_SIZE);
    for _ in 0..BURST {
        let packet =
            QueuedPacket::reserve(PacketBuffer::copy_from_slice(&[0; 10]), &budget, true).unwrap();
        assert!(session_tx.try_send(packet).is_ok());
    }
    assert_eq!(budget.available_permits(), 0);
    assert!(QueuedPacket::reserve(PacketBuffer::copy_from_slice(&[0]), &budget, true).is_none());
    for _ in 0..BURST {
        assert!(
            destination_tx
                .try_send(session_rx.recv().await.unwrap())
                .is_ok()
        );
    }
    assert_eq!(budget.available_permits(), 0);
    drop(destination_rx);
    assert_eq!(budget.available_permits(), BURST * 10);
    assert!(
        QueuedPacket::reserve(
            PacketBuffer::copy_from_slice(&[0; BURST * 10 + 1]),
            &budget,
            true
        )
        .is_none()
    );
    let empty = QueuedPacket::reserve(PacketBuffer::copy_from_slice(&[]), &budget, true).unwrap();
    assert_eq!(budget.available_permits(), BURST * 10 - 1);
    drop(empty);
    assert_eq!(budget.available_permits(), BURST * 10);
}

#[tokio::test]
async fn empty_udp_reply_does_not_close_destination() {
    let remote = tokio::net::UdpSocket::bind("0.0.0.0:0").await.unwrap();
    let socket = tokio::net::UdpSocket::bind("0.0.0.0:0").await.unwrap();
    let source = SocketAddr::from(([127, 0, 0, 1], remote.local_addr().unwrap().port()));
    socket.connect(source).await.unwrap();
    let budget = Arc::new(Budget::new(Some(64)));
    let (write_tx, write_rx) = mpsc::channel(CHANNEL_SIZE);
    let (response_tx, mut response_rx) = mpsc::channel(RESPONSE_CHANNEL_SIZE);
    let permit = Arc::new(Budget::new(Some(1))).acquire(1).unwrap();
    let mut tasks = tokio::task::JoinSet::new();
    tasks.spawn(destination_task(
        "127.0.0.1:1234".parse().unwrap(),
        source,
        Box::new(socket),
        write_rx,
        response_tx,
        permit,
        None,
    ));
    for payload in [b"".as_slice(), b"still open".as_slice()] {
        assert!(
            write_tx
                .try_send(
                    QueuedPacket::reserve(PacketBuffer::copy_from_slice(payload), &budget, true)
                        .unwrap()
                )
                .is_ok()
        );
        let mut bytes = [0; 64];
        let (length, peer) =
            tokio::time::timeout(Duration::from_secs(1), remote.recv_from(&mut bytes))
                .await
                .unwrap()
                .unwrap();
        remote.send_to(&bytes[..length], peer).await.unwrap();
        let (response, _, _) = tokio::time::timeout(Duration::from_secs(1), response_rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&*response, payload);
    }
}

#[tokio::test(start_paused = true)]
async fn reply_only_sessions_expire_only_after_inactivity() {
    let (_input, from_tun) = mpsc::channel(1);
    let (to_tun, mut output) = mpsc::channel(1);
    let (wake, _receiver) = super::super::wake::Wake::new().unwrap();
    let (reader, writer) =
        super::super::udp_handler::UdpHandler::new(from_tun, to_tun, wake).split();
    let mut manager = TunUdpManager::new(
        reader,
        writer,
        Arc::new(ClientProxySelector::new(Vec::new())),
        Arc::new(crate::resolver::NativeResolver::new()),
        TunResourceLimits::default(),
    );
    let (tx, _rx) = mpsc::channel(1);
    let (alive, mut closed) = tokio::sync::oneshot::channel::<()>();
    let handle = tokio::spawn(async move {
        let _alive = alive;
        std::future::pending::<()>().await;
    });
    let local = "10.0.0.2:1234".parse().unwrap();
    manager.sessions.push(
        local,
        Session {
            tx,
            handle,
            last_active: Instant::now(),
        },
    );
    let responses = manager.response_tx.clone();
    let mut tasks = tokio::task::JoinSet::new();
    tasks.spawn(manager.run());
    for _ in 0..12 {
        tokio::time::advance(Duration::from_secs(30)).await;
        responses
            .send((
                PacketBuffer::copy_from_slice(b""),
                "1.1.1.1:443".parse().unwrap(),
                local,
            ))
            .await
            .unwrap();
        output.recv().await.unwrap();
        assert!(matches!(
            closed.try_recv(),
            Err(tokio::sync::oneshot::error::TryRecvError::Empty)
        ));
    }
    tokio::time::advance(SESSION_TIMEOUT + Duration::from_secs(31)).await;
    assert!(
        tokio::time::timeout(Duration::from_secs(1), closed)
            .await
            .unwrap()
            .is_err()
    );
    tasks.shutdown().await;
}

#[tokio::test]
async fn lru_eviction_aborts_stalled_session() {
    let marker = Arc::new(());
    let weak = Arc::downgrade(&marker);
    let make_session = |marker| {
        let (tx, _rx) = mpsc::channel(1);
        Session {
            tx,
            handle: tokio::spawn(async move {
                let _marker = marker;
                std::future::pending::<()>().await;
            }),
            last_active: Instant::now(),
        }
    };
    let mut sessions = LruCache::new(NonZeroUsize::new(1).unwrap());
    sessions.push(1, make_session(marker));
    tokio::task::yield_now().await;
    sessions.push(2, make_session(Arc::new(())));
    tokio::task::yield_now().await;
    assert_eq!(weak.strong_count(), 0);
}

struct TestSession {
    session: Session,
    started: mpsc::UnboundedReceiver<u16>,
    release: Arc<tokio::sync::Notify>,
    bytes: Arc<Budget>,
    slots: Arc<Budget>,
    remote: tokio::net::UdpSocket,
}
impl TestSession {
    async fn new(limit: Option<usize>) -> Self {
        Self::with_budget(limit, SetupBudget::new(2)).await
    }

    async fn with_budget(limit: Option<usize>, total: SetupBudget) -> Self {
        let (tx, rx) = mpsc::channel(CHANNEL_SIZE);
        let (responses, _) = mpsc::channel(1);
        let (events, started) = mpsc::unbounded_channel();
        let release = Arc::new(tokio::sync::Notify::new());
        let gate = release.clone();
        let slots = Arc::new(Budget::new(None));
        let remote = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = remote.local_addr().unwrap();
        let handle = tokio::spawn(session_task(
            addr,
            rx,
            responses,
            move |dest, packet| {
                let gate = gate.clone();
                let events = events.clone();
                async move {
                    events.send(dest.port()).unwrap();
                    match dest.port() {
                        1 | 1000.. => return Err(io::ErrorKind::ConnectionRefused.into()),
                        2 => (),
                        _ => gate.notified().await,
                    }
                    let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await?;
                    socket.connect(addr).await?;
                    Ok((Box::new(socket) as Box<dyn AsyncMessageStream>, packet))
                }
            },
            slots.clone(),
            limit,
            total,
        ));
        Self {
            session: Session {
                tx,
                handle,
                last_active: Instant::now(),
            },
            started,
            release,
            slots,
            remote,
            bytes: Arc::new(Budget::new(Some(1 << 24))),
        }
    }
    async fn send(&self, port: u16, data: &[u8]) {
        let packet =
            QueuedPacket::reserve(PacketBuffer::copy_from_slice(data), &self.bytes, true).unwrap();
        self.session
            .tx
            .send((SocketAddr::from(([127, 0, 0, 1], port)), packet))
            .await
            .unwrap();
    }
    async fn receive(&self) -> u8 {
        let mut buf = [0; 2];
        // A paused clock jumps ahead while the runtime is idle, but loopback delivery takes real
        // time on some platforms. Yielding keeps the runtime busy.
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        let n = loop {
            match self.remote.try_recv(&mut buf) {
                Err(error)
                    if error.kind() == io::ErrorKind::WouldBlock
                        && std::time::Instant::now() < deadline =>
                {
                    tokio::task::yield_now().await
                }
                result => break result.unwrap(),
            }
        };
        assert_eq!(n, 1);
        buf[0]
    }

    async fn next(&mut self) -> u16 {
        tokio::time::timeout(Duration::from_secs(1), self.started.recv())
            .await
            .unwrap()
            .unwrap()
    }
}

#[tokio::test(start_paused = true)]
async fn concurrent_setup_keeps_first_packets_in_order() {
    let mut s = TestSession::new(None).await;
    for i in 0..128 {
        s.send(3, &[i]).await;
    }
    assert_eq!(s.next().await, 3);
    s.send(2, &[255]).await;
    assert_eq!(s.next().await, 2);
    assert_eq!(s.receive().await, 255);
    assert_eq!(s.bytes.snapshot().active, 128);
    s.release.notify_one();
    for i in 0..128 {
        assert_eq!(s.receive().await, i);
    }
    let mut buf = [0; 2];
    assert!(s.remote.try_recv(&mut buf).is_err());
    assert_eq!(s.bytes.snapshot().active, 0);
}

#[tokio::test(start_paused = true)]
async fn concurrent_setup_reclaims_failed_destination() {
    let mut s = TestSession::new(Some(1)).await;
    s.send(1, b"x").await;
    assert_eq!(s.next().await, 1);
    s.send(2, b"x").await;
    assert_eq!(s.next().await, 2);
}

#[tokio::test(start_paused = true)]
async fn concurrent_setup_bounds_and_cancellation() {
    let total = SetupBudget::new(2);
    let mut s = TestSession::with_budget(None, total.clone()).await;
    let mut other = TestSession::with_budget(None, total.clone()).await;
    for session in [&mut s, &mut other] {
        session.send(9, b"x").await;
        assert_eq!(session.next().await, 9);
        for port in 10..138 {
            session.send(port, b"x").await;
        }
        for _ in 0..128 {
            session.next().await;
        }
        session.send(200, b"x").await;
        for port in 10..138 {
            session.send(port, b"a").await;
            session.send(port, b"b").await;
        }
        drop(session.session.tx.reserve_many(CHANNEL_SIZE).await.unwrap());
        assert_eq!(session.slots.snapshot().active, 129);
    }
    assert_eq!(total.destinations.snapshot().active, 258);
    assert_eq!(total.packets.snapshot().active, 512);
    let mut third = TestSession::with_budget(None, total.clone()).await;
    third.send(2, b"z").await;
    assert_eq!(third.next().await, 2);
    assert_eq!(third.receive().await, b'z');
    third.send(3, b"x").await;
    assert_eq!(third.next().await, 3);
    third.send(4, b"y").await;
    drop(third.session.tx.reserve_many(CHANNEL_SIZE).await.unwrap());
    assert_eq!(third.slots.snapshot().active, 2);
    drop(third);
    drop(s.session);
    drop(other.session);
    tokio::time::timeout(Duration::from_secs(1), async {
        while total.destinations.snapshot().active != 0 {
            total.destinations.released().await;
        }
    })
    .await
    .unwrap();
    assert_eq!(total.bytes.snapshot().active, 0);
    assert_eq!(total.packets.snapshot().active, 0);
    assert_eq!(s.slots.snapshot().active, 0);
    assert_eq!(s.bytes.snapshot().active, 0);
}

#[tokio::test(start_paused = true)]
async fn concurrent_setup_timeout_and_eviction_release_queues() {
    for evict in [false, true] {
        let mut s = TestSession::new(None).await;
        for port in 3..6 {
            s.send(port, b"first").await;
            s.send(port, b"second").await;
        }
        for _ in 3..6 {
            s.next().await;
        }
        let mut sessions = LruCache::new(NonZeroUsize::new(1).unwrap());
        sessions.push(1, s.session);
        if evict {
            sessions.push(2, TestSession::new(None).await.session);
        } else {
            tokio::time::advance(WRITE_TIMEOUT).await;
        }
        tokio::time::timeout(Duration::from_secs(1), async {
            while s.slots.snapshot().active != 0 {
                s.slots.released().await;
            }
        })
        .await
        .unwrap();
        assert_eq!(s.bytes.snapshot().active, 0);
    }
}

#[tokio::test(start_paused = true)]
async fn concurrent_setup_reclaims_finished_destination() {
    let mut s = TestSession::new(Some(1)).await;
    s.send(2, b"x").await;
    assert_eq!(s.next().await, 2);
    s.receive().await;
    tokio::time::advance(Duration::from_secs(1)).await;
    s.send(2, b"y").await;
    s.receive().await;
    tokio::time::advance(CONNECTION_TIMEOUT).await;
    tokio::task::yield_now().await;
    assert_eq!(s.slots.snapshot().active, 0);
    s.send(3, b"z").await;
    assert_eq!(s.next().await, 3);
}

#[tokio::test(start_paused = true)]
async fn concurrent_setup_packet_and_byte_limits() {
    for size in [1, 65535] {
        let total = SetupBudget::new(2);
        let mut sessions = Vec::new();
        let payload = vec![0; size];
        let capacity = if size == 1 { 256 } else { 128 };
        for i in 0..3 {
            let s = TestSession::with_budget(None, total.clone()).await;
            for n in 0..=capacity + 3 {
                s.send(10 + (n % 3) as u16, &payload).await;
            }
            drop(s.session.tx.reserve_many(CHANNEL_SIZE).await.unwrap());
            let expected = (3 + if i == 2 { 0 } else { capacity }) * size;
            assert_eq!(s.bytes.snapshot().active, expected);
            sessions.push(s);
        }
        assert_eq!(total.packets.snapshot().active, capacity * 2);
        assert_eq!(total.bytes.snapshot().active, capacity * size * 2);
        drop(sessions);
        tokio::time::advance(WRITE_TIMEOUT).await;
        tokio::task::yield_now().await;
        assert_eq!(total.bytes.snapshot().active, 0);
        assert_eq!(total.packets.snapshot().active, 0);
    }
}

#[tokio::test(start_paused = true)]
async fn concurrent_setup_prunes_failures_without_waiting_for_timer() {
    let mut s = TestSession::new(None).await;
    let now = Instant::now();
    for port in 1000..2000 {
        s.send(port, b"x").await;
        assert_eq!(s.next().await, port);
        assert!(ENTRY_COUNT.get() <= 32);
    }
    assert_eq!(Instant::now(), now);
}
