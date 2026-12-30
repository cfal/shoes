use super::{
    TCP_HANDSHAKE_TIMEOUT,
    egress::{OutputReceiver, OutputSender, output_queue},
    packet::PacketBuffer,
    tcp_conn::{TcpConnection, TcpConnectionControl},
    udp::{UdpConnection, UdpControl},
    wake::{Wake, WakeReceiver},
};
use crate::{atomic::AtomicU64, config::tun::TunResourceLimits, resources::Budget};
use parking_lot::Mutex;
use smoltcp::{
    iface::{Config, Interface, SocketHandle, SocketSet},
    phy::{Device, DeviceCapabilities, Medium, RxToken, TxToken},
    socket::tcp::{Socket as TcpSocket, State},
    time::Instant,
    wire::{
        HardwareAddress, Icmpv4Packet, Icmpv6Packet, IpCidr, IpProtocol, Ipv4Packet, Ipv6Packet,
        TcpPacket, UdpPacket,
    },
};
use std::{
    collections::{HashMap, HashSet},
    io,
    net::{IpAddr, SocketAddr},
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    thread,
};
use tokio::sync::{mpsc, oneshot};

// Bounds the FQ-CoDel output scheduler while leaving headroom for CoDel to react before
// capacity eviction on fast links.
pub(crate) const OUTPUT_QUEUE_CAPACITY: usize = 2048;
pub(crate) const INPUT_QUEUE_CAPACITY: usize = 256;
pub(crate) const REPLIES_QUEUE_CAPACITY: usize = 256;
pub(crate) const UDP_QUEUE_CAPACITY: usize = 256;
pub(crate) const COMMAND_QUEUE_CAPACITY: usize = 256;
const ACCEPT_QUEUE_CAPACITY: usize = 64;
const EGRESS_POLL_LIMIT: usize = 64;
const FIRST_EPHEMERAL_PORT: u16 = 49152;
const LAST_EPHEMERAL_PORT: u16 = 65535;

fn tcp_socket(buffer_size: usize) -> TcpSocket<'static> {
    let mut socket = super::tcp_socket(buffer_size);
    socket.set_timeout(Some(TCP_HANDSHAKE_TIMEOUT));
    socket
}

fn connect_timeout() -> io::Error {
    io::Error::new(io::ErrorKind::TimedOut, "WireGuard TCP connect timed out")
}

enum Command {
    SetMtu(u16),
    Tcp(SocketAddr, oneshot::Sender<io::Result<TcpConnection>>),
    Udp(SocketAddr, oneshot::Sender<io::Result<UdpConnection>>),
}

#[derive(Clone)]
pub(crate) struct StackHandle {
    commands: mpsc::Sender<Command>,
    pub wake: Wake,
    running: Arc<AtomicBool>,
}

struct WakeOnDrop(Wake);
impl Drop for WakeOnDrop {
    fn drop(&mut self) {
        self.0.notify();
    }
}

impl StackHandle {
    async fn send(&self, command: Command) -> io::Result<()> {
        if !self.running.load(Ordering::Acquire) {
            return Err(io::ErrorKind::NotConnected.into());
        }
        self.commands
            .send(command)
            .await
            .map_err(|_| io::Error::from(io::ErrorKind::NotConnected))?;
        self.wake.notify();
        Ok(())
    }
    /// Queue a lower tunnel MTU before subsequent socket commands.
    pub async fn set_mtu(&self, mtu: u16) -> io::Result<()> {
        self.send(Command::SetMtu(mtu)).await
    }

    pub async fn connect(&self, target: SocketAddr) -> io::Result<TcpConnection> {
        let (tx, rx) = oneshot::channel();
        let _cancel = WakeOnDrop(self.wake.clone());
        tokio::time::timeout(TCP_HANDSHAKE_TIMEOUT.into(), async {
            self.send(Command::Tcp(target, tx)).await?;
            rx.await
                .map_err(|_| io::Error::from(io::ErrorKind::NotConnected))?
        })
        .await
        .map_err(|_| connect_timeout())?
    }
    pub async fn open_udp(&self, target: SocketAddr) -> io::Result<UdpConnection> {
        let (tx, rx) = oneshot::channel();
        let _cancel = WakeOnDrop(self.wake.clone());
        self.send(Command::Udp(target, tx)).await?;
        rx.await
            .map_err(|_| io::Error::from(io::ErrorKind::NotConnected))?
    }
}

pub(crate) struct AcceptedTcp {
    pub connection: TcpConnection,
    pub source: SocketAddr,
    pub target: SocketAddr,
}

pub(crate) struct PacketStack {
    thread: Option<thread::JoinHandle<()>>,
    pub handle: StackHandle,
    pub input: mpsc::Sender<PacketBuffer>,
    pub output: Option<OutputReceiver>,
    pub tcp: Option<mpsc::Receiver<AcceptedTcp>>,
    pub udp: Option<mpsc::Receiver<PacketBuffer>>,
    pub replies: mpsc::Sender<PacketBuffer>,
    pub done: oneshot::Receiver<()>,
    pub drops: Arc<PacketDrops>,
    pub counts: Arc<FlowCounts>,
}

#[derive(Default)]
pub(crate) struct FlowCounts {
    pub tcp: AtomicUsize,
    pub outbound_udp: AtomicUsize,
    // Counts handshake expirations in the driver, independent of caller deadlines.
    pub tcp_expired: AtomicU64,
    pub tcp_limit_rejected: AtomicU64,
    pub tcp_limit_deferred: AtomicU64,
    pub synack_established: AtomicU64,
    pub synack_ignored: AtomicU64,
    pub synack_unmatched: AtomicU64,
    pub synack_late: AtomicU64,
    #[cfg(test)]
    before_commands: Mutex<Option<(super::test_gate::TestGate, usize)>>,
}

#[derive(Default)]
pub(crate) struct PacketDrops {
    pub output_full: AtomicU64,
    pub mtu_exceeded: AtomicU64,
    pub invalid_packet: AtomicU64,
    pub udp_rx_full: AtomicU64,
    pub udp_rx_closed: AtomicU64,
    pub udp_rx_budget: AtomicU64,
    pub udp_tx_budget: AtomicU64,
    pub udp_inbound_full: AtomicU64,
    pub udp_inbound_closed: AtomicU64,
    pub detour_dropped: AtomicU64,
}

impl PacketDrops {
    fn udp_counts(&self) -> [u64; 6] {
        [
            &self.udp_rx_full,
            &self.udp_rx_closed,
            &self.udp_rx_budget,
            &self.udp_tx_budget,
            &self.udp_inbound_full,
            &self.udp_inbound_closed,
        ]
        .map(|counter| counter.load(Ordering::Relaxed))
    }

    fn other_counts(&self) -> [u64; 4] {
        [
            &self.output_full,
            &self.mtu_exceeded,
            &self.invalid_packet,
            &self.detour_dropped,
        ]
        .map(|counter| counter.load(Ordering::Relaxed))
    }

    #[cfg(test)]
    pub fn total(&self) -> u64 {
        self.other_counts().iter().sum::<u64>() + self.udp_counts().iter().sum::<u64>()
    }
}

impl std::fmt::Display for PacketDrops {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let udp = self.udp_counts();
        let [
            rx_full,
            rx_closed,
            rx_budget,
            tx_budget,
            inbound_full,
            inbound_closed,
        ] = udp;
        let other = self.other_counts();
        let [output, mtu, invalid, detour] = other;
        let udp_total = udp.iter().sum::<u64>();
        let total = other.iter().sum::<u64>() + udp_total;
        write!(
            f,
            "packet_drops={total} output_drops={output} mtu_drops={mtu} invalid_drops={invalid} \
             udp_drops={udp_total} detour_drops={detour} udp_rx_full={rx_full} udp_rx_closed={rx_closed} \
             udp_rx_budget={rx_budget} udp_tx_budget={tx_budget} udp_inbound_full={inbound_full} \
             udp_inbound_closed={inbound_closed}"
        )
    }
}

impl Drop for PacketStack {
    fn drop(&mut self) {
        self.handle.running.store(false, Ordering::Release);
        self.handle.wake.notify();
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
        self.counts.tcp.store(0, Ordering::Relaxed);
        self.counts.outbound_udp.store(0, Ordering::Relaxed);
    }
}

impl PacketStack {
    pub fn new(
        addresses: Vec<IpAddr>,
        mtu: u16,
        inbound: bool,
        limits: TunResourceLimits,
    ) -> io::Result<Self> {
        limits.validate()?;
        let (wake, wake_rx) = Wake::new()?;
        let running = Arc::new(AtomicBool::new(true));
        let drops = Arc::new(PacketDrops::default());
        let counts = Arc::new(FlowCounts::default());
        let (input, input_rx) = mpsc::channel(INPUT_QUEUE_CAPACITY);
        let (output_tx, output) = output_queue(OUTPUT_QUEUE_CAPACITY, mtu as usize, drops.clone());
        let accept_capacity = limits
            .tcp_connection_limit()
            .map_or(ACCEPT_QUEUE_CAPACITY, |limit| {
                limit.max(ACCEPT_QUEUE_CAPACITY)
            });
        let (tcp_tx, tcp) = mpsc::channel(accept_capacity);
        let (udp_tx, udp) = mpsc::channel(UDP_QUEUE_CAPACITY);
        let (replies, replies_rx) = mpsc::channel(REPLIES_QUEUE_CAPACITY);
        let (commands, command_rx) = mpsc::channel(COMMAND_QUEUE_CAPACITY);
        let (done_tx, done) = oneshot::channel();
        let handle = StackHandle {
            commands,
            wake: wake.clone(),
            running: running.clone(),
        };
        let device = QueueDevice {
            packet: None,
            output: output_tx,
            mtu: mtu as usize,
            drops: drops.clone(),
        };
        let worker_counts = counts.clone();
        let thread = thread::Builder::new()
            .name("shoes-ip-stack".into())
            .spawn(move || {
                struct Stop(Arc<AtomicBool>);
                impl Drop for Stop {
                    fn drop(&mut self) {
                        self.0.store(false, Ordering::Release);
                    }
                }
                let _stop = Stop(running.clone());
                run(
                    device,
                    addresses,
                    inbound,
                    limits,
                    running,
                    wake,
                    wake_rx,
                    input_rx,
                    replies_rx,
                    command_rx,
                    tcp_tx,
                    udp_tx,
                    worker_counts,
                );
                let _ = done_tx.send(());
            })?;
        Ok(Self {
            thread: Some(thread),
            handle,
            input,
            output: Some(output),
            tcp: Some(tcp),
            udp: Some(udp),
            replies,
            done,
            drops,
            counts,
        })
    }
}

struct QueueDevice {
    packet: Option<PacketBuffer>,
    output: OutputSender,
    mtu: usize,
    drops: Arc<PacketDrops>,
}
impl QueueDevice {
    fn emit(&self, packet: PacketBuffer) {
        if packet.len() > self.mtu {
            self.drops.mtu_exceeded.fetch_add(1, Ordering::Relaxed);
        } else {
            self.output.enqueue(packet);
        }
    }
}
struct Rx(PacketBuffer);
struct Tx<'a>(&'a QueueDevice);
impl RxToken for Rx {
    fn consume<R, F: FnOnce(&[u8]) -> R>(self, f: F) -> R {
        f(&self.0)
    }
}
impl TxToken for Tx<'_> {
    fn consume<R, F: FnOnce(&mut [u8]) -> R>(self, len: usize, f: F) -> R {
        let mut packet = PacketBuffer::with_capacity(len);
        packet.resize(len);
        let result = f(&mut packet);
        self.0.emit(packet);
        result
    }
}
impl Device for QueueDevice {
    type RxToken<'a> = Rx;
    type TxToken<'a> = Tx<'a>;
    fn receive(&mut self, _: Instant) -> Option<(Rx, Tx<'_>)> {
        Some((Rx(self.packet.take()?), Tx(self)))
    }
    fn transmit(&mut self, _: Instant) -> Option<Tx<'_>> {
        Some(Tx(self))
    }
    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ip;
        caps.max_transmission_unit = self.mtu;
        caps
    }
}

struct PendingConnect {
    result: oneshot::Sender<io::Result<TcpConnection>>,
    connection: TcpConnection,
    earliest_timeout: Instant,
}

struct TcpEntry {
    control: Arc<TcpConnectionControl>,
    remote: SocketAddr,
    local: SocketAddr,
    outbound: bool,
    established: bool,
    pending_connect: Option<PendingConnect>,
    pending_accept: Option<(mpsc::OwnedPermit<AcceptedTcp>, TcpConnection)>,
}
impl TcpEntry {
    fn outbound(
        local: SocketAddr,
        target: SocketAddr,
        buffer_size: usize,
        wake: Wake,
        result: oneshot::Sender<io::Result<TcpConnection>>,
        admitted_at: Instant,
    ) -> Self {
        let control = Arc::new(TcpConnectionControl::new(buffer_size, buffer_size));
        let connection = TcpConnection::new(control.clone(), wake);
        Self {
            control,
            // smoltcp and the return packet use IP and port only.
            remote: SocketAddr::new(target.ip(), target.port()),
            local,
            outbound: true,
            established: false,
            pending_connect: Some(PendingConnect {
                result,
                connection,
                earliest_timeout: admitted_at + TCP_HANDSHAKE_TIMEOUT,
            }),
            pending_accept: None,
        }
    }

    fn needs_abort(&self) -> bool {
        // Until handoff the driver owns the connection, so it cannot be abandoned.
        if let Some(pending) = &self.pending_connect {
            return pending.result.is_closed();
        }
        self.pending_accept.is_none() && self.control.should_abort()
    }

    fn pump(&mut self, handle: SocketHandle, socket: &mut TcpSocket<'_>, now: Instant) {
        if !self.established && matches!(socket.state(), State::Established | State::CloseWait) {
            self.established = true;
            socket.set_timeout(Some(super::TCP_PEER_SILENCE_TIMEOUT));
        }
        if let Some(pending) = &self.pending_connect {
            if pending.result.is_closed() {
                self.pending_connect = None;
                socket.abort();
            } else if self.established {
                let pending = self.pending_connect.take().unwrap();
                let _ = pending.result.send(Ok(pending.connection));
            } else if socket.state() == State::Closed {
                let result = self.pending_connect.take().unwrap().result;
                let _ = result.send(Err(io::ErrorKind::ConnectionRefused.into()));
            }
        }
        if self.established
            && let Some((permit, connection)) = self.pending_accept.take()
        {
            // Unlike OwnedPermit::send, try_send drops the connection if the receiver is gone.
            let _ = permit.release().try_send(AcceptedTcp {
                connection,
                source: self.remote,
                target: self.local,
            });
        }
        super::pump_tcp(handle, socket, &self.control, now);
    }
}
impl Drop for TcpEntry {
    fn drop(&mut self) {
        self.control.set_closed();
    }
}
/// Indexes TCP entries by tuple and local address so per-packet lookups stay O(1).
#[derive(Default)]
struct TcpFlows {
    entries: HashMap<SocketHandle, TcpEntry>,
    index: TcpIndex,
}
#[derive(Default)]
struct TcpIndex {
    by_tuple: HashMap<(SocketAddr, SocketAddr), SocketHandle>,
    locals: HashMap<SocketAddr, usize>,
    outbound_locals: HashSet<SocketAddr>,
}
impl TcpIndex {
    fn add(&mut self, handle: SocketHandle, entry: &TcpEntry) {
        let previous = self.by_tuple.insert((entry.remote, entry.local), handle);
        debug_assert!(previous.is_none(), "duplicate TCP tuple");
        *self.locals.entry(entry.local).or_default() += 1;
        if entry.outbound {
            let fresh = self.outbound_locals.insert(entry.local);
            debug_assert!(fresh, "duplicate outbound TCP local address");
        }
    }
    fn remove(&mut self, entry: &TcpEntry) {
        self.by_tuple.remove(&(entry.remote, entry.local));
        if let Some(count) = self.locals.get_mut(&entry.local) {
            *count -= 1;
            if *count == 0 {
                self.locals.remove(&entry.local);
            }
        }
        if entry.outbound {
            self.outbound_locals.remove(&entry.local);
        }
    }
}
impl TcpFlows {
    fn insert(&mut self, handle: SocketHandle, entry: TcpEntry) {
        self.index.add(handle, &entry);
        let previous = self.entries.insert(handle, entry);
        debug_assert!(previous.is_none(), "reused TCP socket handle");
    }
    fn remove(&mut self, handle: SocketHandle) {
        if let Some(entry) = self.entries.remove(&handle) {
            self.index.remove(&entry);
        }
    }
    fn retain(&mut self, mut keep: impl FnMut(SocketHandle, &mut TcpEntry) -> bool) {
        let Self { entries, index } = self;
        entries.retain(|handle, entry| {
            let kept = keep(*handle, entry);
            if !kept {
                index.remove(entry);
            }
            kept
        });
        debug_assert_eq!(index.by_tuple.len(), entries.len());
    }
    fn find(&self, remote: SocketAddr, local: SocketAddr) -> Option<SocketHandle> {
        self.index.by_tuple.get(&(remote, local)).copied()
    }
    fn uses_local(&self, local: SocketAddr) -> bool {
        self.index.locals.contains_key(&local)
    }
    fn is_outbound_local(&self, local: SocketAddr) -> bool {
        self.index.outbound_locals.contains(&local)
    }
    fn len(&self) -> usize {
        self.entries.len()
    }
}
struct UdpEntry(Arc<Mutex<UdpControl>>);
impl Drop for UdpEntry {
    fn drop(&mut self) {
        self.0.lock().close();
    }
}

fn now() -> Instant {
    std::time::Instant::now().into()
}

/// Reclaims closed sockets and reports whether any socket has immediate local buffer work.
fn reconcile_tcp(
    tcp: &mut TcpFlows,
    sockets: &mut SocketSet<'_>,
    counts: &FlowCounts,
    iface: &Interface,
    timestamp: Instant,
) -> bool {
    let mut local_work = false;
    tcp.retain(|handle, entry| {
        let socket = sockets.get::<TcpSocket>(handle);
        if socket.state() == State::Closed && socket.remote_endpoint().is_none() {
            // The pump already handled ingress resets and cancellation. Egress can
            // expire the handshake or reset a missing source address. The timer
            // starts on first dispatch, so admission gives a lower bound on expiry.
            if let Some(pending) = entry.pending_connect.take()
                && timestamp >= pending.earliest_timeout
                && socket.timeout() == Some(TCP_HANDSHAKE_TIMEOUT)
                && iface.has_ip_addr(entry.local.ip())
            {
                counts.tcp_expired.fetch_add(1, Ordering::Relaxed);
                let _ = pending.result.send(Err(connect_timeout()));
            }
            sockets.remove(handle);
            return false;
        }
        local_work |= super::tcp_local_work(socket, &entry.control);
        true
    });
    counts.tcp.store(tcp.len(), Ordering::Relaxed);
    local_work
}

struct PacketInfo {
    protocol: IpProtocol,
    source: SocketAddr,
    target: SocketAddr,
    syn: bool,
    synack: bool,
    transport_offset: usize,
    length: usize,
}

/// Rejects fragments and extensions before interpreting any transport header.
fn packet_info(packet: &[u8]) -> Option<PacketInfo> {
    let (protocol, src, dst, payload, offset) = match packet.first()? >> 4 {
        4 => {
            let ip = Ipv4Packet::new_checked(packet).ok()?;
            if ip.frag_offset() != 0 || ip.more_frags() || !ip.verify_checksum() {
                return None;
            }
            (
                ip.next_header(),
                IpAddr::V4(ip.src_addr()),
                IpAddr::V4(ip.dst_addr()),
                ip.payload(),
                ip.header_len() as usize,
            )
        }
        6 => {
            let ip = Ipv6Packet::new_checked(packet).ok()?;
            // Mapped addresses can bypass the checks below and become loopback targets in socket APIs.
            if ip.src_addr().to_ipv4_mapped().is_some() || ip.dst_addr().to_ipv4_mapped().is_some()
            {
                return None;
            }
            (
                ip.next_header(),
                IpAddr::V6(ip.src_addr()),
                IpAddr::V6(ip.dst_addr()),
                ip.payload(),
                40,
            )
        }
        _ => return None,
    };
    if src.is_unspecified() || src.is_multicast() || dst.is_unspecified() || dst.is_multicast() {
        return None;
    }
    let (sport, dport, syn, synack, length) = match protocol {
        IpProtocol::Icmp if src.is_ipv4() && matches!(payload, [8, 0, ..] | [3, 4, ..]) => {
            if !Icmpv4Packet::new_checked(payload).ok()?.verify_checksum() {
                return None;
            }
            (0, 0, false, false, payload.len())
        }
        IpProtocol::Icmpv6 if matches!(payload, [128, 0, ..] | [2, 0, ..]) => {
            let (IpAddr::V6(source), IpAddr::V6(target)) = (src, dst) else {
                return None;
            };
            if !Icmpv6Packet::new_checked(payload)
                .ok()?
                .verify_checksum(&source, &target)
            {
                return None;
            }
            (0, 0, false, false, payload.len())
        }
        IpProtocol::Tcp => {
            let tcp = TcpPacket::new_checked(payload).ok()?;
            if !tcp.verify_checksum(&src.into(), &dst.into()) {
                return None;
            }
            (
                tcp.src_port(),
                tcp.dst_port(),
                tcp.syn() && !tcp.ack(),
                tcp.syn() && tcp.ack() && !tcp.rst(),
                payload.len(),
            )
        }
        IpProtocol::Udp => {
            let udp = UdpPacket::new_checked(payload).ok()?;
            if !udp.verify_checksum(&src.into(), &dst.into()) {
                return None;
            }
            (
                udp.src_port(),
                udp.dst_port(),
                false,
                false,
                udp.len() as usize,
            )
        }
        _ => return None,
    };
    Some(PacketInfo {
        protocol,
        source: SocketAddr::new(src, sport),
        target: SocketAddr::new(dst, dport),
        syn,
        synack,
        transport_offset: offset,
        length: offset + length,
    })
}

fn allocate_local(
    addresses: &[IpAddr],
    target: SocketAddr,
    next_port: &mut u16,
    tcp: &TcpFlows,
    udp: &HashMap<SocketAddr, UdpEntry>,
) -> io::Result<SocketAddr> {
    let ip = addresses
        .iter()
        .find(|ip| ip.is_ipv4() == target.is_ipv4())
        .copied()
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::AddrNotAvailable,
                "WireGuard endpoint has no local address for this family",
            )
        })?;
    for _ in FIRST_EPHEMERAL_PORT..=LAST_EPHEMERAL_PORT {
        let port = *next_port;
        *next_port = if port == LAST_EPHEMERAL_PORT {
            FIRST_EPHEMERAL_PORT
        } else {
            port + 1
        };
        let local = SocketAddr::new(ip, port);
        if !udp.contains_key(&local) && !tcp.uses_local(local) {
            return Ok(local);
        }
    }
    Err(io::Error::new(
        io::ErrorKind::AddrNotAvailable,
        "IP stack ephemeral ports exhausted",
    ))
}

fn make_interface(device: &mut QueueDevice, addresses: &[IpAddr], inbound: bool) -> Interface {
    let mut config = Config::new(HardwareAddress::Ip);
    config.random_seed = rand::random();
    let mut iface = Interface::new(config, device, now());
    // /0 routes and any_ip allow transparent inbound targets; active dials always bind an explicit local address.
    for address in addresses {
        iface.update_ip_addrs(|list| {
            list.push(IpCidr::new((*address).into(), 0)).unwrap();
        });
        match address {
            IpAddr::V4(ip) => {
                iface.routes_mut().add_default_ipv4_route(*ip).unwrap();
            }
            IpAddr::V6(ip) => {
                iface.routes_mut().add_default_ipv6_route(*ip).unwrap();
            }
        }
    }
    iface.set_any_ip(inbound);
    iface
}

#[allow(clippy::too_many_arguments)]
fn run(
    mut device: QueueDevice,
    addresses: Vec<IpAddr>,
    inbound: bool,
    limits: TunResourceLimits,
    running: Arc<AtomicBool>,
    wake: Wake,
    mut wake_rx: WakeReceiver,
    mut input: mpsc::Receiver<PacketBuffer>,
    mut replies: mpsc::Receiver<PacketBuffer>,
    mut commands: mpsc::Receiver<Command>,
    accepted: mpsc::Sender<AcceptedTcp>,
    inbound_udp: mpsc::Sender<PacketBuffer>,
    counts: Arc<FlowCounts>,
) {
    let mut iface = make_interface(&mut device, &addresses, inbound);
    // Both families share one smoltcp device. Keep IPv6 usable on dual-stack tunnels.
    let floor = if addresses.iter().any(IpAddr::is_ipv6) {
        1280
    } else {
        576
    };
    let lower_mtu = |mtu: usize, device: &mut QueueDevice, iface: &mut Interface| {
        let mtu = mtu.max(floor);
        if mtu < device.mtu {
            device.mtu = mtu;
            // smoltcp caches DeviceCapabilities at construction. Keep the SocketSet
            // (including live flows and retransmit queues) across the refresh.
            *iface = make_interface(device, &addresses, inbound);
        }
    };
    let mut sockets = SocketSet::new(vec![]);
    let mut tcp = TcpFlows::default();
    let mut udp: HashMap<SocketAddr, UdpEntry> = HashMap::new();
    let budget = Arc::new(Budget::new(limits.max_udp_queued_bytes));
    // A random start keeps restarts from reusing tuples still in a peer's TIME-WAIT.
    let mut next_port = rand::random_range(FIRST_EPHEMERAL_PORT..=LAST_EPHEMERAL_PORT);
    let tcp_limit = limits.tcp_connection_limit();
    let mut deferred = None;
    while running.load(Ordering::Acquire) {
        if wake_rx.drain().is_err() {
            break;
        }
        let egress_polls = EGRESS_POLL_LIMIT;
        #[cfg(test)]
        let egress_polls = {
            let next = counts.before_commands.lock().take();
            next.map_or(egress_polls, |(gate, limit)| {
                gate.pause();
                limit
            })
        };
        // A resumed batch has already spent its cancellation scan. Keeping its
        // original boundary gives later arrivals a fresh scan after the pump.
        let (mut retry, batch) = match deferred.take() {
            Some((head, remaining)) => (Some(head), remaining),
            None => (None, commands.len().min(COMMAND_QUEUE_CAPACITY)),
        };
        let mut checked_cancellations = retry.is_some();
        for remaining in (1..=batch).rev() {
            let Some(command) = retry.take().or_else(|| commands.try_recv().ok()) else {
                break;
            };
            let at_tcp_limit = tcp_limit.is_some_and(|limit| tcp.len() >= limit);
            if at_tcp_limit
                && !checked_cancellations
                && let Command::Tcp(_, result) = &command
                && !result.is_closed()
            {
                checked_cancellations = true;
                if tcp.entries.values().any(TcpEntry::needs_abort) {
                    // Holds the FIFO head for one pump/egress pass. The retry still
                    // requires a reclaimed slot, including for abandoned connections.
                    counts.tcp_limit_deferred.fetch_add(1, Ordering::Relaxed);
                    deferred = Some((command, remaining));
                    break;
                }
            }
            let mut allocate = |target| {
                // Release dropped UDP flows before replacement opens can hit stale limits.
                udp.retain(|_, entry| !entry.0.lock().closed);
                allocate_local(&addresses, target, &mut next_port, &tcp, &udp)
            };
            match command {
                Command::SetMtu(mtu) => lower_mtu(usize::from(mtu), &mut device, &mut iface),
                Command::Tcp(target, result) => {
                    let local = allocate(target);
                    if result.is_closed() {
                        continue;
                    }
                    let local = match local {
                        Ok(local) => local,
                        Err(error) => {
                            let _ = result.send(Err(error));
                            continue;
                        }
                    };
                    if at_tcp_limit {
                        counts.tcp_limit_rejected.fetch_add(1, Ordering::Relaxed);
                        let _ = result.send(Err(crate::resources::exhausted()));
                        continue;
                    }
                    let mut socket = tcp_socket(limits.tcp_buffer_size);
                    if socket.connect(iface.context(), target, local).is_err() {
                        let _ = result.send(Err(io::ErrorKind::InvalidInput.into()));
                        continue;
                    }
                    tcp.insert(
                        sockets.add(socket),
                        TcpEntry::outbound(
                            local,
                            target,
                            limits.tcp_buffer_size,
                            wake.clone(),
                            result,
                            now(),
                        ),
                    );
                }
                Command::Udp(target, result) => {
                    let local = allocate(target);
                    if result.is_closed() {
                        continue;
                    }
                    let local = match local {
                        Ok(local) => local,
                        Err(error) => {
                            let _ = result.send(Err(error));
                            continue;
                        }
                    };
                    if [limits.max_udp_sessions, limits.max_udp_destinations]
                        .into_iter()
                        .flatten()
                        .any(|limit| udp.len() >= limit)
                    {
                        let _ = result.send(Err(crate::resources::exhausted()));
                        continue;
                    }
                    let control = Arc::new(Mutex::new(UdpControl {
                        local,
                        remote: target,
                        incoming: Default::default(),
                        outgoing: Default::default(),
                        reader: None,
                        writer: None,
                        closed: false,
                        budget: budget.clone(),
                    }));
                    let connection = UdpConnection {
                        control: control.clone(),
                        wake: wake.clone(),
                        mtu: device.mtu,
                        drops: device.drops.clone(),
                    };
                    udp.insert(local, UdpEntry(control));
                    let _ = result.send(Ok(connection));
                }
            }
        }
        iface.poll_maintenance(now());
        for _ in 0..INPUT_QUEUE_CAPACITY {
            let Ok(mut packet) = input.try_recv() else {
                break;
            };
            let Some(info) = packet_info(&packet) else {
                device.drops.invalid_packet.fetch_add(1, Ordering::Relaxed);
                continue;
            };
            if matches!(info.protocol, IpProtocol::Icmp | IpProtocol::Icmpv6) {
                if !addresses.contains(&info.target.ip()) {
                    continue;
                }
                let body = &packet[info.transport_offset..info.length];
                if matches!(body[0], 2 | 3) {
                    if let Some(mtu) = super::icmp::reported_mtu(info.target.ip(), body) {
                        lower_mtu(mtu, &mut device, &mut iface);
                    }
                    continue;
                }
            }
            if packet.len() > device.mtu {
                device.drops.mtu_exceeded.fetch_add(1, Ordering::Relaxed);
                if let Some(reply) = super::icmp::too_big(&packet, device.mtu) {
                    device.emit(reply);
                }
                continue;
            }
            packet.retain_range(0..info.length);
            if matches!(info.protocol, IpProtocol::Icmp | IpProtocol::Icmpv6) {
                device.packet = Some(packet);
                iface.poll_ingress_single(now(), &mut device, &mut sockets);
                continue;
            }
            if info.protocol == IpProtocol::Udp {
                if let Some(entry) = udp.get(&info.target) {
                    let mut control = entry.0.lock();
                    if control.remote == info.source {
                        packet.retain_range(info.transport_offset + 8..info.length);
                        control.receive(packet, &device.drops);
                    }
                } else if inbound && let Err(error) = inbound_udp.try_send(packet) {
                    let counter = match error {
                        mpsc::error::TrySendError::Full(_) => &device.drops.udp_inbound_full,
                        mpsc::error::TrySendError::Closed(_) => &device.drops.udp_inbound_closed,
                    };
                    counter.fetch_add(1, Ordering::Relaxed);
                }
                continue;
            }
            let Some(handle) = tcp.find(info.source, info.target) else {
                if info.synack {
                    counts.synack_unmatched.fetch_add(1, Ordering::Relaxed);
                }
                if !info.syn {
                    // Lets smoltcp reset stale flows without answering RSTs or admitting new flows.
                    device.packet = Some(packet);
                    iface.poll_ingress_single(now(), &mut device, &mut sockets);
                    continue;
                }
                if !inbound || tcp.is_outbound_local(info.target) {
                    continue;
                }
                if tcp_limit.is_some_and(|limit| tcp.len() >= limit) {
                    continue;
                }
                let Ok(permit) = accepted.clone().try_reserve_owned() else {
                    continue;
                };
                let mut socket = tcp_socket(limits.tcp_buffer_size);
                if socket.listen(info.target).is_err() {
                    continue;
                }
                let handle = sockets.add(socket);
                device.packet = Some(packet);
                iface.poll_ingress_single(now(), &mut device, &mut sockets);
                // Admission follows smoltcp validation, not just the packet's SYN flag.
                if sockets.get::<TcpSocket>(handle).state() != State::SynReceived {
                    sockets.remove(handle);
                    continue;
                }
                let control = Arc::new(TcpConnectionControl::new(
                    limits.tcp_buffer_size,
                    limits.tcp_buffer_size,
                ));
                let connection = TcpConnection::new(control.clone(), wake.clone());
                tcp.insert(
                    handle,
                    TcpEntry {
                        control,
                        remote: info.source,
                        local: info.target,
                        outbound: false,
                        established: false,
                        pending_connect: None,
                        pending_accept: Some((permit, connection)),
                    },
                );
                continue;
            };
            let entry = &tcp.entries[&handle];
            // A second SYN-ACK can arrive in the same batch before pump clears the sender.
            let awaiting_reply =
                info.synack && sockets.get::<TcpSocket>(handle).state() == State::SynSent;
            device.packet = Some(packet);
            iface.poll_ingress_single(now(), &mut device, &mut sockets);
            let socket = sockets.get::<TcpSocket>(handle);
            if info.synack {
                let counter = if !awaiting_reply {
                    &counts.synack_late
                } else if socket.state() == State::Established {
                    &counts.synack_established
                } else {
                    &counts.synack_ignored
                };
                counter.fetch_add(1, Ordering::Relaxed);
            }
            // A reset passive open returns to Listen and must not capture the next peer's SYN.
            // Outbound entries stay until pump reports refusal to their pending connects.
            if !entry.outbound
                && matches!(socket.state(), State::Listen | State::Closed)
                && socket.remote_endpoint().is_none()
            {
                sockets.remove(handle);
                tcp.remove(handle);
            }
        }
        for (handle, entry) in &mut tcp.entries {
            let socket = sockets.get_mut::<TcpSocket>(*handle);
            entry.pump(*handle, socket, now());
        }
        udp.retain(|_, entry| {
            let mut control = entry.0.lock();
            if control.closed {
                return false;
            }
            while let Some(datagram) = control.outgoing.pop_front() {
                device.emit(datagram.packet);
            }
            if let Some(writer) = control.writer.take() {
                writer.wake();
            }
            true
        });
        for _ in 0..REPLIES_QUEUE_CAPACITY {
            let Ok(packet) = replies.try_recv() else {
                break;
            };
            device.emit(packet);
        }
        for _ in 0..egress_polls {
            if iface.poll_egress(now(), &mut device, &mut sockets)
                == smoltcp::iface::PollResult::None
            {
                break;
            }
        }
        let timestamp = now();
        let local_work = reconcile_tcp(&mut tcp, &mut sockets, &counts, &iface, timestamp);
        counts.outbound_udp.store(udp.len(), Ordering::Relaxed);
        if !running.load(Ordering::Acquire) {
            break;
        }
        if deferred.is_some()
            || !input.is_empty()
            || !replies.is_empty()
            || !commands.is_empty()
            || local_work
        {
            continue;
        }
        let delay = super::tcp_poll_delay(
            timestamp,
            iface.poll_delay(timestamp, &sockets),
            tcp.entries.values().map(|entry| &*entry.control),
        );
        if let Err(error) = wake_rx.wait(-1, delay.map(Into::into))
            && error.kind() != io::ErrorKind::Interrupted
        {
            break;
        }
    }
}

#[cfg(test)]
mod tests;
