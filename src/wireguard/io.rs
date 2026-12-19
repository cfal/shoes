use crate::{
    ip_stack::{driver::PacketDrops, egress::OutputReceiver, packet::PacketBuffer, wake::Wake},
    socket_util::UdpBufferSizes,
};
use gotatun::{
    packet::{Ip, Packet, PacketBufPool},
    tun::{IpRecv, IpSend, MtuWatcher},
    udp::{UdpRecv, UdpSend, UdpTransportFactory, UdpTransportFactoryParams},
};
use parking_lot::Mutex;
use std::{
    io,
    net::SocketAddr,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};
use tokio::sync::{Notify, mpsc, oneshot};

const IP_BATCH_SIZE: usize = 64;
// Caps direct WireGuard SO_SNDBUF so unpaced smoltcp bursts remain below NIC qdisc limits
// while still fitting a full 64-packet sendmmsg batch without blocking on uncongested links.
pub(super) const WIREGUARD_MAX_SEND_BUFFER_SIZE: usize = 128 << 10;
// Target in-flight window through GotaTun's internal queues while the UDP socket is congested
// so excess queuing stays in the stack's FQ-CoDel scheduler.
const CONGESTED_WINDOW: usize = 16;
const CONGESTED_BATCH: usize = 8;
// Exceeds the kernel EPOLLOUT refill interval on 5-10 Mbps links so TxGate does not flap
// back to full 64-packet bursts between consecutive WouldBlock wakeups.
const CONGESTION_HOLD: Duration = Duration::from_millis(200);
const CONGESTION_STALL_TIMEOUT: Duration = Duration::from_millis(20);

/// Bridges outer UDP socket congestion back to `IpSource` with an advisory in-flight target
/// so GotaTun's internal FIFO queues do not accumulate thousands of packets downstream of
/// the stack's FQ-CoDel scheduler.
pub(super) struct TxGate {
    congested: AtomicBool,
    state: Mutex<TxGateState>,
    available: Notify,
}

struct TxGateState {
    in_flight: usize,
    blocked_writers: usize,
    last_congestion: Option<Instant>,
}

impl TxGate {
    pub fn new() -> Self {
        Self {
            congested: AtomicBool::new(false),
            state: Mutex::new(TxGateState {
                in_flight: 0,
                blocked_writers: 0,
                last_congestion: None,
            }),
            available: Notify::new(),
        }
    }

    fn clear_if_recovered(&self, state: &mut TxGateState, now: Instant) -> bool {
        if state.blocked_writers > 0
            || state
                .last_congestion
                .is_some_and(|at| now.saturating_duration_since(at) < CONGESTION_HOLD)
        {
            return false;
        }
        state.in_flight = 0;
        state.last_congestion = None;
        self.congested.store(false, Ordering::Release);
        true
    }

    fn mark_congested(&self, state: &mut TxGateState) {
        state.last_congestion = Some(Instant::now());
        state.in_flight = state.in_flight.max(CONGESTED_WINDOW);
        self.congested.store(true, Ordering::Release);
    }

    fn available_budget(&self, state: &mut TxGateState, now: Instant) -> Option<usize> {
        if self.clear_if_recovered(state, now) {
            return Some(IP_BATCH_SIZE);
        }
        if state.blocked_writers > 0 {
            return None;
        }
        let budget = CONGESTED_WINDOW
            .saturating_sub(state.in_flight)
            .min(CONGESTED_BATCH);
        (budget > 0).then_some(budget)
    }

    fn try_acquire(&self) -> Option<usize> {
        if !self.congested.load(Ordering::Acquire) {
            return Some(IP_BATCH_SIZE);
        }
        let mut state = self.state.lock();
        self.available_budget(&mut state, Instant::now())
    }

    async fn acquire(&self) -> usize {
        loop {
            let notified = self.available.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            let blocked_writers = {
                let mut state = self.state.lock();
                if let Some(budget) = self.available_budget(&mut state, Instant::now()) {
                    return budget;
                }
                state.blocked_writers
            };
            if blocked_writers > 0 {
                notified.await;
            } else if tokio::time::timeout(CONGESTION_STALL_TIMEOUT, notified)
                .await
                .is_err()
            {
                // Recovers credit if GotaTun dropped packets internally before reaching UDP.
                let mut state = self.state.lock();
                if state.blocked_writers == 0 {
                    state.in_flight = 0;
                }
            }
        }
    }

    fn on_enqueued(&self, count: usize) {
        if !self.congested.load(Ordering::Acquire) {
            return;
        }
        let mut state = self.state.lock();
        if self.congested.load(Ordering::Relaxed) {
            state.in_flight = state.in_flight.saturating_add(count);
        }
    }

    fn on_blocked(&self) {
        let mut state = self.state.lock();
        state.blocked_writers += 1;
        self.mark_congested(&mut state);
    }

    fn refresh_congestion(&self) {
        let mut state = self.state.lock();
        self.mark_congested(&mut state);
    }

    fn on_unblocked(&self) {
        let wake = {
            let mut state = self.state.lock();
            state.blocked_writers = state.blocked_writers.saturating_sub(1);
            state.blocked_writers == 0
        };
        if wake {
            self.available.notify_one();
        }
    }

    fn on_completed(&self, count: usize) {
        if !self.congested.load(Ordering::Acquire) {
            return;
        }
        let wake = {
            let mut state = self.state.lock();
            state.in_flight = state.in_flight.saturating_sub(count);
            self.clear_if_recovered(&mut state, Instant::now());
            // Recovery resets `in_flight` to 0, so this covers both recovered and gated wakes.
            state.blocked_writers == 0 && state.in_flight < CONGESTED_WINDOW
        };
        if wake {
            self.available.notify_one();
        }
    }
}

struct BlockedGuard<'a> {
    gate: &'a TxGate,
    active: bool,
}

impl<'a> BlockedGuard<'a> {
    fn new(gate: &'a TxGate) -> Self {
        Self {
            gate,
            active: false,
        }
    }

    fn mark_blocked(&mut self) {
        if !self.active {
            self.active = true;
            self.gate.on_blocked();
        } else {
            self.gate.refresh_congestion();
        }
    }
}

impl Drop for BlockedGuard<'_> {
    fn drop(&mut self) {
        if self.active {
            self.gate.on_unblocked();
        }
    }
}

pub(super) struct IpSink {
    pub sender: mpsc::Sender<PacketBuffer>,
    pub wake: Wake,
    pub mtu: u16,
    pub drops: Arc<PacketDrops>,
}
impl IpSend for IpSink {
    async fn send(&mut self, packet: Packet<Ip>) -> io::Result<()> {
        let packet = packet.into_bytes();
        if packet.len() > self.mtu as usize {
            self.drops.mtu_exceeded.fetch_add(1, Ordering::Relaxed);
            return Ok(());
        }
        self.sender
            .send(PacketBuffer::copy_from_slice(&packet))
            .await
            .map_err(|_| io::ErrorKind::BrokenPipe)?;
        self.wake.notify();
        Ok(())
    }
}

pub(super) struct IpSource {
    receiver: OutputReceiver,
    gate: Option<Arc<TxGate>>,
    batch: Vec<PacketBuffer>,
    mtu: u16,
}
impl IpSource {
    pub fn new(receiver: OutputReceiver, gate: Option<Arc<TxGate>>, mtu: u16) -> Self {
        Self {
            receiver,
            gate,
            batch: Vec::with_capacity(IP_BATCH_SIZE),
            mtu,
        }
    }

    async fn batch_limit(&self) -> io::Result<usize> {
        let Some(gate) = &self.gate else {
            return Ok(IP_BATCH_SIZE);
        };
        if let Some(limit) = gate.try_acquire() {
            return Ok(limit);
        }
        tokio::select! {
            biased;
            _ = self.receiver.closed() => Err(io::Error::from(io::ErrorKind::BrokenPipe)),
            limit = gate.acquire() => Ok(limit),
        }
    }
}
impl IpRecv for IpSource {
    async fn recv<'a>(
        &'a mut self,
        pool: &mut PacketBufPool,
    ) -> io::Result<impl Iterator<Item = Packet<Ip>> + Send + 'a> {
        self.batch.clear();
        let limit = self.batch_limit().await?;
        let count = self.receiver.recv_batch(&mut self.batch, limit).await;
        if count == 0 {
            return Err(io::ErrorKind::BrokenPipe.into());
        }
        if let Some(gate) = &self.gate {
            gate.on_enqueued(count);
        }
        let mut packets = Vec::with_capacity(self.batch.len());
        for packet in self.batch.drain(..) {
            packets.push(
                pool.get()
                    .overwrite_with(&*packet)
                    .try_into_ip()
                    .map_err(io::Error::other)?,
            );
        }
        Ok(packets.into_iter())
    }
    fn mtu(&self) -> MtuWatcher {
        MtuWatcher::new(self.mtu)
    }
}

/// Reports once every socket sharing it is closed.
struct Closed(Option<oneshot::Sender<()>>);
impl Drop for Closed {
    fn drop(&mut self) {
        if let Some(closed) = self.0.take() {
            let _ = closed.send(());
        }
    }
}

struct Socket {
    socket: Option<tokio::net::UdpSocket>,
    closed: Arc<Closed>,
    ipv6: bool,
    gate: Arc<TxGate>,
    receive_errors: AtomicUsize,
    send_errors: AtomicUsize,
}
impl Drop for Socket {
    fn drop(&mut self) {
        // Releases the bind before dropping `closed` notifies shutdown waiters.
        drop(self.socket.take());
    }
}
fn log_rate_limited(counter: &AtomicUsize, action: &str, error: &io::Error) {
    let count = counter.fetch_add(1, Ordering::Relaxed) + 1;
    if count.is_power_of_two() {
        log::warn!("WireGuard UDP {action}: {error} ({count} total)");
    } else {
        log::debug!("WireGuard UDP {action}: {error}");
    }
}

fn send_target(mut target: SocketAddr, ipv6: bool) -> SocketAddr {
    if ipv6 && let std::net::IpAddr::V4(ip) = target.ip() {
        target.set_ip(ip.to_ipv6_mapped().into());
    }
    target
}

impl Socket {
    fn socket(&self) -> &tokio::net::UdpSocket {
        self.socket.as_ref().unwrap()
    }

    /// Runs a raw non-blocking send closure under Tokio writable readiness while tracking
    /// `WouldBlock` congestion on `self.gate`. The guard drops before returning so completion
    /// accounting observes the writer as unblocked.
    async fn send_writable<T>(&self, mut op: impl FnMut() -> io::Result<T>) -> io::Result<T> {
        let mut guard = BlockedGuard::new(&self.gate);
        self.socket()
            .async_io(tokio::io::Interest::WRITABLE, || {
                let result = op();
                if matches!(&result, Err(error) if error.kind() == io::ErrorKind::WouldBlock) {
                    guard.mark_blocked();
                }
                result
            })
            .await
    }

    /// Reports whether a receive error is per-datagram and the socket remains usable.
    fn retry_receive(&self, error: &io::Error) -> bool {
        if error.kind() == io::ErrorKind::Interrupted {
            return true;
        }
        if !matches!(
            error.raw_os_error(),
            Some(
                libc::ENOBUFS
                    | libc::ENOMEM
                    | libc::EMSGSIZE
                    | libc::ECONNREFUSED
                    | libc::EHOSTUNREACH
                    | libc::ENETUNREACH
            )
        ) {
            return false;
        }
        log_rate_limited(&self.receive_errors, "receive error ignored", error);
        true
    }

    /// Reports whether a batched send error is specific to the failing datagram so the rest of
    /// the batch for healthy peers can still be sent.
    fn skip_send_error(&self, error: &io::Error) -> bool {
        if !matches!(
            error.raw_os_error(),
            Some(
                libc::EHOSTUNREACH
                    | libc::ENETUNREACH
                    | libc::ECONNREFUSED
                    | libc::EMSGSIZE
                    | libc::EPERM
                    | libc::EACCES
                    | libc::EINVAL
                    | libc::EADDRNOTAVAIL
                    | libc::EAFNOSUPPORT
                    | libc::ENOBUFS
                    | libc::ENOMEM
                    | libc::ENETDOWN
                    | libc::EHOSTDOWN
            )
        ) {
            return false;
        }
        log_rate_limited(&self.send_errors, "send error dropped datagram", error);
        true
    }
}
#[derive(Clone)]
pub(super) struct Udp(Arc<Socket>);
type Transport = (UdpSender, UdpReceiver);
/// Hands the device the transport opened for it. Each one can be bound once.
pub(super) struct Factory(Arc<Mutex<Option<Transport>>>);

#[derive(Clone)]
pub(super) enum UdpSender {
    Direct(Udp),
    Detour(super::detour::Sender),
}

pub(super) enum UdpReceiver {
    Direct(Udp),
    Detour(super::detour::Receiver),
}

impl Udp {
    fn open(
        listen: Option<SocketAddr>,
        interface: Option<String>,
        buffer_size: usize,
        gate: Arc<TxGate>,
        closed: Arc<Closed>,
    ) -> io::Result<(Self, SocketAddr)> {
        let buffers = UdpBufferSizes {
            recv: buffer_size,
            send: buffer_size.min(WIREGUARD_MAX_SEND_BUFFER_SIZE),
        };
        let socket = if let Some(listen) = listen {
            let socket = crate::socket_util::new_outbound_socket2_udp_socket_with_buffers(
                listen.is_ipv6(),
                interface,
                Some(listen),
                Some(buffers),
            )?;
            tokio::net::UdpSocket::from_std(socket.into())?
        } else {
            crate::socket_util::new_hostname_udp_socket_with_buffers(interface, Some(buffers))?
        };
        let local = socket.local_addr()?;
        let udp = Self(Arc::new(Socket {
            socket: Some(socket),
            closed,
            ipv6: local.is_ipv6(),
            gate,
            receive_errors: AtomicUsize::new(0),
            send_errors: AtomicUsize::new(0),
        }));
        Ok((udp, local))
    }

    fn into_transport(self) -> Transport {
        (UdpSender::Direct(self.clone()), UdpReceiver::Direct(self))
    }
}

impl Factory {
    pub fn new(
        listen: Option<SocketAddr>,
        interface: Option<String>,
        buffer_size: usize,
    ) -> io::Result<(Self, oneshot::Receiver<()>, SocketAddr, Arc<TxGate>)> {
        let (closed, released) = oneshot::channel();
        let gate = Arc::new(TxGate::new());
        let (udp, local) = Udp::open(
            listen,
            interface,
            buffer_size,
            Arc::clone(&gate),
            Arc::new(Closed(Some(closed))),
        )?;
        let factory = Self(Arc::new(Mutex::new(Some(udp.into_transport()))));
        Ok((factory, released, local, gate))
    }

    pub fn detour(sender: super::detour::Sender, receiver: super::detour::Receiver) -> Self {
        Self(Arc::new(Mutex::new(Some((
            UdpSender::Detour(sender),
            UdpReceiver::Detour(receiver),
        )))))
    }

    /// A way to replace the socket, which must not be bound yet. `None` for a detour, and for a
    /// port the user chose. The arguments are those the socket was opened with.
    pub fn port_changer(
        &self,
        listen: Option<SocketAddr>,
        interface: Option<String>,
        buffer_size: usize,
    ) -> Option<PortChanger> {
        if listen.is_some_and(|listen| listen.port() != 0) {
            return None;
        }
        let transport = self.0.lock();
        let Some((UdpSender::Direct(Udp(socket)), _)) = &*transport else {
            return None;
        };
        Some(PortChanger {
            next: Arc::clone(&self.0),
            listen,
            interface,
            buffer_size,
            gate: Arc::clone(&socket.gate),
            closed: Arc::clone(&socket.closed),
        })
    }
}

/// Opens further sockets for a [`Factory`], each on another port. The endpoint does not count as
/// released while this exists.
pub(super) struct PortChanger {
    next: Arc<Mutex<Option<Transport>>>,
    listen: Option<SocketAddr>,
    interface: Option<String>,
    buffer_size: usize,
    gate: Arc<TxGate>,
    closed: Arc<Closed>,
}

impl PortChanger {
    /// Opens the socket that the device gets when it binds next. The current one stays open until
    /// then, so the port differs, and a failure leaves the device as it was.
    pub fn open(&self) -> io::Result<SocketAddr> {
        let (udp, local) = Udp::open(
            self.listen,
            self.interface.clone(),
            self.buffer_size,
            Arc::clone(&self.gate),
            Arc::clone(&self.closed),
        )?;
        *self.next.lock() = Some(udp.into_transport());
        Ok(local)
    }
}
impl UdpTransportFactory for Factory {
    type Send = UdpSender;
    type Recv = UdpReceiver;
    async fn bind(
        &mut self,
        _: &UdpTransportFactoryParams,
    ) -> io::Result<(UdpSender, UdpReceiver)> {
        self.0.lock().take().ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::Unsupported,
                "WireGuard socket reconfiguration requires reload",
            )
        })
    }
}

impl UdpSend for UdpSender {
    type SendManyBuf = <Udp as UdpSend>::SendManyBuf;
    async fn send_to(&self, packet: Packet, target: SocketAddr) -> io::Result<()> {
        match self {
            Self::Direct(socket) => socket.send_to(packet, target).await,
            Self::Detour(sender) => sender.send_to(packet, target),
        }
    }
    fn max_number_of_packets_to_send(&self) -> usize {
        match self {
            Self::Direct(socket) => socket.max_number_of_packets_to_send(),
            Self::Detour(_) => 1,
        }
    }
    async fn send_many_to(
        &self,
        buffer: &mut Self::SendManyBuf,
        packets: &mut Vec<(Packet, SocketAddr)>,
    ) -> io::Result<()> {
        match self {
            Self::Direct(socket) => socket.send_many_to(buffer, packets).await,
            Self::Detour(sender) => {
                for (packet, target) in packets.drain(..) {
                    sender.send_to(packet, target)?;
                }
                Ok(())
            }
        }
    }
    fn local_addr(&self) -> io::Result<Option<SocketAddr>> {
        match self {
            Self::Direct(socket) => socket.local_addr(),
            Self::Detour(_) => Ok(None),
        }
    }
}

impl UdpRecv for UdpReceiver {
    type RecvManyBuf = <Udp as UdpRecv>::RecvManyBuf;
    async fn recv_from(&mut self, pool: &mut PacketBufPool) -> io::Result<(Packet, SocketAddr)> {
        match self {
            Self::Direct(socket) => socket.recv_from(pool).await,
            Self::Detour(receiver) => receiver.recv_from(pool).await,
        }
    }
    async fn recv_many_from(
        &mut self,
        buffer: &mut Self::RecvManyBuf,
        pool: &mut PacketBufPool,
        packets: &mut Vec<(Packet, SocketAddr)>,
    ) -> io::Result<()> {
        match self {
            Self::Direct(socket) => socket.recv_many_from(buffer, pool, packets).await,
            Self::Detour(receiver) => receiver.recv_many_from(pool, packets).await,
        }
    }
}

impl UdpSend for Udp {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    type SendManyBuf = batch::DirectSendManyBuf;
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    type SendManyBuf = ();
    async fn send_to(&self, packet: Packet, target: SocketAddr) -> io::Result<()> {
        let target = socket2::SockAddr::from(send_target(target, self.0.ipv6));
        let raw_socket = socket2::SockRef::from(self.0.socket());
        // Calls raw non-blocking `sendto` so Tokio's `async_io` readiness is not nested with
        // `UdpSocket::try_send_to`.
        let result = self
            .0
            .send_writable(|| raw_socket.send_to(&packet, &target))
            .await;
        // BSD and macOS report full interface queues with ENOBUFS instead of WouldBlock.
        #[cfg(unix)]
        if matches!(&result, Err(error) if error.raw_os_error() == Some(libc::ENOBUFS)) {
            self.0.gate.refresh_congestion();
        }
        self.0.gate.on_completed(1);
        let len = result?;
        if len != packet.len() {
            return Err(io::ErrorKind::WriteZero.into());
        }
        Ok(())
    }
    #[cfg(any(target_os = "linux", target_os = "android"))]
    fn max_number_of_packets_to_send(&self) -> usize {
        batch::UDP_BATCH_SIZE
    }
    #[cfg(any(target_os = "linux", target_os = "android"))]
    async fn send_many_to(
        &self,
        buffer: &mut batch::DirectSendManyBuf,
        packets: &mut Vec<(Packet, SocketAddr)>,
    ) -> io::Result<()> {
        use std::os::fd::AsRawFd;
        let fd = self.0.socket().as_raw_fd();
        let mut offset = 0;
        while offset < packets.len() {
            let count = (packets.len() - offset).min(batch::UDP_BATCH_SIZE);
            buffer.prepare(&packets[offset..offset + count], self.0.ipv6);
            match self.0.send_writable(|| buffer.send(fd, count)).await {
                Ok(0) => {
                    let remaining = packets.len() - offset;
                    packets.drain(..offset);
                    self.0.gate.on_completed(remaining);
                    return Err(io::ErrorKind::WriteZero.into());
                }
                Ok(sent) => {
                    offset += sent;
                    self.0.gate.on_completed(sent);
                }
                Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                // On Linux, `sendmmsg` returns an error only when the first message in the slice
                // fails; discard that datagram so remaining peers in the batch still send.
                Err(error) if self.0.skip_send_error(&error) => {
                    offset += 1;
                    self.0.gate.on_completed(1);
                }
                Err(error) => {
                    let remaining = packets.len() - offset;
                    packets.drain(..offset);
                    self.0.gate.on_completed(remaining);
                    return Err(error);
                }
            }
        }
        packets.clear();
        Ok(())
    }
    fn local_addr(&self) -> io::Result<Option<SocketAddr>> {
        self.0.socket().local_addr().map(Some)
    }
}
impl UdpRecv for Udp {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    type RecvManyBuf = batch::DirectRecvManyBuf;
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    type RecvManyBuf = ();
    async fn recv_from(&mut self, pool: &mut PacketBufPool) -> io::Result<(Packet, SocketAddr)> {
        loop {
            let mut packet = pool.get();
            match self.0.socket().recv_from(packet.buf_mut()).await {
                Ok((len, source)) => {
                    packet.truncate(len);
                    return Ok((packet, super::canonical_socket_addr(source)));
                }
                Err(error) if self.0.retry_receive(&error) => {}
                Err(error) => return Err(error),
            }
        }
    }
    #[cfg(any(target_os = "linux", target_os = "android"))]
    async fn recv_many_from(
        &mut self,
        buffer: &mut batch::DirectRecvManyBuf,
        pool: &mut PacketBufPool,
        packets: &mut Vec<(Packet, SocketAddr)>,
    ) -> io::Result<()> {
        use std::os::fd::AsRawFd;
        let socket = self.0.socket();
        let fd = socket.as_raw_fd();
        loop {
            buffer.stage(pool);
            match socket
                .async_io(tokio::io::Interest::READABLE, || buffer.receive(fd))
                .await
            {
                // Batches consisting only of empty or truncated datagrams wait for more input.
                Ok(count) => {
                    if buffer.collect(count, packets) > 0 {
                        return Ok(());
                    }
                }
                Err(error) if self.0.retry_receive(&error) => {}
                Err(error) => return Err(error),
            }
        }
    }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
mod batch {
    use gotatun::packet::{Packet, PacketBufPool};
    use std::{
        io,
        mem::{size_of, zeroed},
        net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV6},
        os::fd::RawFd,
    };

    pub(super) const UDP_BATCH_SIZE: usize = 64;

    struct MessageBatch {
        headers: Box<[libc::mmsghdr; UDP_BATCH_SIZE]>,
        iovecs: Box<[libc::iovec; UDP_BATCH_SIZE]>,
        addresses: Box<[libc::sockaddr_storage; UDP_BATCH_SIZE]>,
    }

    impl MessageBatch {
        fn new() -> Self {
            // SAFETY: These are plain C structs for which all-zero bytes are valid.
            unsafe {
                Self {
                    headers: Box::new(zeroed()),
                    iovecs: Box::new(zeroed()),
                    addresses: Box::new(zeroed()),
                }
            }
        }

        fn set_slot(
            &mut self,
            index: usize,
            buffer: *mut libc::c_void,
            len: usize,
            namelen: libc::socklen_t,
        ) {
            self.iovecs[index] = libc::iovec {
                iov_base: buffer,
                iov_len: len,
            };
            let header = &mut self.headers[index].msg_hdr;
            header.msg_name = (&raw mut self.addresses[index]).cast();
            header.msg_namelen = namelen;
            header.msg_iov = &raw mut self.iovecs[index];
            header.msg_iovlen = 1 as _;
            header.msg_control = std::ptr::null_mut();
            header.msg_controllen = 0 as _;
            header.msg_flags = 0;
        }
    }

    /// Points `recvmmsg` directly at pooled packet buffers, avoiding a scratch copy.
    pub(crate) struct DirectRecvManyBuf {
        messages: MessageBatch,
        staged: Vec<Packet>,
    }

    // SAFETY: The raw pointers only reference buffers owned by this value and are rebuilt
    // before each syscall, which runs while the value is exclusively borrowed.
    unsafe impl Send for DirectRecvManyBuf {}

    impl Default for DirectRecvManyBuf {
        fn default() -> Self {
            Self {
                messages: MessageBatch::new(),
                staged: Vec::with_capacity(UDP_BATCH_SIZE),
            }
        }
    }

    impl DirectRecvManyBuf {
        pub(super) fn stage(&mut self, pool: &PacketBufPool) {
            while self.staged.len() < UDP_BATCH_SIZE {
                self.staged.push(pool.get());
            }
            for (index, packet) in self.staged.iter_mut().enumerate() {
                self.messages.set_slot(
                    index,
                    packet.as_mut_ptr().cast(),
                    packet.len(),
                    size_of::<libc::sockaddr_storage>() as libc::socklen_t,
                );
            }
        }

        pub(super) fn receive(&mut self, fd: RawFd) -> io::Result<usize> {
            // SAFETY: `stage` pointed every header at live buffers owned by `self`.
            let count = unsafe {
                libc::recvmmsg(
                    fd,
                    self.messages.headers.as_mut_ptr(),
                    UDP_BATCH_SIZE as libc::c_uint,
                    libc::MSG_DONTWAIT as _,
                    std::ptr::null_mut::<libc::timespec>(),
                )
            };
            if count < 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(count as usize)
        }

        /// Moves received datagrams into `packets` and returns how many were accepted.
        pub(super) fn collect(
            &mut self,
            count: usize,
            packets: &mut Vec<(Packet, SocketAddr)>,
        ) -> usize {
            let before = packets.len();
            for (index, mut packet) in self.staged.drain(..count).enumerate() {
                let header = &self.messages.headers[index];
                let len = header.msg_len as usize;
                if len == 0 || header.msg_hdr.msg_flags & libc::MSG_TRUNC != 0 {
                    continue;
                }
                let Some(source) =
                    decode_address(&self.messages.addresses[index], header.msg_hdr.msg_namelen)
                else {
                    continue;
                };
                packet.truncate(len);
                packets.push((packet, super::super::canonical_socket_addr(source)));
            }
            packets.len() - before
        }
    }

    pub(crate) struct DirectSendManyBuf {
        messages: MessageBatch,
    }

    // SAFETY: The raw pointers are rebuilt from caller-owned packets before each syscall,
    // which runs while the value is exclusively borrowed.
    unsafe impl Send for DirectSendManyBuf {}
    unsafe impl Sync for DirectSendManyBuf {}

    impl Default for DirectSendManyBuf {
        fn default() -> Self {
            Self {
                messages: MessageBatch::new(),
            }
        }
    }

    impl DirectSendManyBuf {
        pub(super) fn prepare(&mut self, packets: &[(Packet, SocketAddr)], ipv6: bool) {
            for (index, (packet, target)) in packets.iter().enumerate() {
                let target = super::send_target(*target, ipv6);
                let namelen = encode_address(target, &mut self.messages.addresses[index]);
                self.messages.set_slot(
                    index,
                    packet.as_ptr().cast_mut().cast(),
                    packet.len(),
                    namelen,
                );
            }
        }

        pub(super) fn send(&mut self, fd: RawFd, count: usize) -> io::Result<usize> {
            // SAFETY: `prepare` pointed the first `count` headers at live packets and addresses.
            let sent = unsafe {
                libc::sendmmsg(
                    fd,
                    self.messages.headers.as_mut_ptr(),
                    count as libc::c_uint,
                    libc::MSG_DONTWAIT as _,
                )
            };
            if sent < 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(sent as usize)
        }
    }

    fn encode_address(
        address: SocketAddr,
        storage: &mut libc::sockaddr_storage,
    ) -> libc::socklen_t {
        // SAFETY: sockaddr_storage is large and aligned enough for both address families.
        unsafe {
            *storage = zeroed();
            match address {
                SocketAddr::V4(address) => {
                    let raw =
                        &mut *(storage as *mut libc::sockaddr_storage).cast::<libc::sockaddr_in>();
                    raw.sin_family = libc::AF_INET as libc::sa_family_t;
                    raw.sin_port = address.port().to_be();
                    raw.sin_addr = libc::in_addr {
                        s_addr: u32::from_ne_bytes(address.ip().octets()),
                    };
                    size_of::<libc::sockaddr_in>() as libc::socklen_t
                }
                SocketAddr::V6(address) => {
                    let raw =
                        &mut *(storage as *mut libc::sockaddr_storage).cast::<libc::sockaddr_in6>();
                    raw.sin6_family = libc::AF_INET6 as libc::sa_family_t;
                    raw.sin6_port = address.port().to_be();
                    raw.sin6_flowinfo = address.flowinfo();
                    raw.sin6_addr = libc::in6_addr {
                        s6_addr: address.ip().octets(),
                    };
                    raw.sin6_scope_id = address.scope_id();
                    size_of::<libc::sockaddr_in6>() as libc::socklen_t
                }
            }
        }
    }

    fn decode_address(
        storage: &libc::sockaddr_storage,
        len: libc::socklen_t,
    ) -> Option<SocketAddr> {
        let len = len as usize;
        match storage.ss_family as libc::c_int {
            libc::AF_INET if len >= size_of::<libc::sockaddr_in>() => {
                // SAFETY: The kernel reported an AF_INET address of sufficient length.
                let raw = unsafe {
                    &*(storage as *const libc::sockaddr_storage).cast::<libc::sockaddr_in>()
                };
                Some(SocketAddr::new(
                    Ipv4Addr::from(raw.sin_addr.s_addr.to_ne_bytes()).into(),
                    u16::from_be(raw.sin_port),
                ))
            }
            libc::AF_INET6 if len >= size_of::<libc::sockaddr_in6>() => {
                // SAFETY: The kernel reported an AF_INET6 address of sufficient length.
                let raw = unsafe {
                    &*(storage as *const libc::sockaddr_storage).cast::<libc::sockaddr_in6>()
                };
                Some(
                    SocketAddrV6::new(
                        Ipv6Addr::from(raw.sin6_addr.s6_addr),
                        u16::from_be(raw.sin6_port),
                        raw.sin6_flowinfo,
                        raw.sin6_scope_id,
                    )
                    .into(),
                )
            }
            _ => None,
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn addresses_round_trip_through_socket_storage() {
            for address in [
                "192.0.2.1:51820",
                "[2001:db8::1]:51820",
                "[::ffff:192.0.2.1]:51820",
            ] {
                let address: SocketAddr = address.parse().unwrap();
                let mut storage = unsafe { zeroed() };
                let len = encode_address(address, &mut storage);
                assert_eq!(decode_address(&storage, len), Some(address));
                assert_eq!(decode_address(&storage, len - 1), None);
            }
        }
    }
}

#[cfg(test)]
mod tests;
