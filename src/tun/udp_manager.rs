//! TUN UDP Session Manager.
//!
//! Provides session-based UDP handling for TUN devices. Each destination
//! connection runs in its own task, blocking on reads and processing writes
//! via channel. This eliminates the busy-polling loop that previously caused
//! CPU runaway under high-churn UDP workloads.

use std::collections::HashMap;
use std::io;
use std::net::SocketAddr;
use std::num::NonZeroUsize;
use std::pin::Pin;
use std::sync::{Arc, LazyLock, Weak};
use std::task::Poll;
use std::time::Duration;

use futures::StreamExt;
use log::debug;
use lru::LruCache;
use tokio::io::ReadBuf;
use tokio::sync::mpsc;
use tokio::time::{Instant, interval};

use crate::address::{Address, NetLocation};
use crate::async_stream::AsyncMessageStream;
use crate::client_proxy_selector::ClientProxySelector;
use crate::config::tun::TunResourceLimits;
use crate::resolver::Resolver;
use crate::resources::{Budget, BudgetPermit};

use super::packet::PacketBuffer;
use super::udp_handler::{UdpMessage, UdpReader, UdpWriter};

/// Session timeout - sessions without activity are expired
const SESSION_TIMEOUT: Duration = Duration::from_secs(300);

/// Holds an upload burst while the next task is waiting to be scheduled.
const CHANNEL_SIZE: usize = 128;

// Leaves room for a second socket even when one full burst stalls.
static TOTAL_SETUP: LazyLock<SetupBudget> = LazyLock::new(|| SetupBudget::new(2));

#[derive(Clone)]
struct SetupBudget {
    destinations: Arc<Budget>,
    packets: Arc<Budget>,
    bytes: Arc<Budget>,
}

impl SetupBudget {
    fn new(bursts: usize) -> Self {
        let count = CHANNEL_SIZE * bursts;
        Self {
            destinations: Arc::new(Budget::new(Some(count + bursts))),
            packets: Arc::new(Budget::new(Some(count * 2))),
            bytes: Arc::new(Budget::new(Some(count * 65536))),
        }
    }

    fn start(&self, total: &Self) -> Option<Arc<SetupPermits>> {
        let local = self.destinations.acquire(1)?;
        let global = total.destinations.acquire(1);
        // The process limit exempts one dial per socket when full.
        // max_udp_sessions bounds the number of sockets eligible for this exception.
        if global.is_none() && self.destinations.snapshot().active > 1 {
            return None;
        }
        Some(Arc::new((local, global)))
    }

    fn reserve_packet(&self, total: &Self, packet: QueuedPacket) -> Option<QueuedPacket> {
        let size = packet.payload.len();
        let permits = [
            self.packets.acquire(1)?,
            total.packets.acquire(1)?,
            self.bytes.acquire(size)?,
            total.bytes.acquire(size)?,
        ];
        Some(QueuedPacket {
            payload: packet.payload.into_payload(true),
            _setup: Some(Box::new(permits)),
            ..packet
        })
    }
}

/// Response channel buffer size. Bounds memory growth when destination
/// tasks produce responses faster than the manager can write to TUN.
const RESPONSE_CHANNEL_SIZE: usize = 32;

/// Per-destination connection timeout (self-enforced by destination tasks)
const CONNECTION_TIMEOUT: Duration = Duration::from_secs(120);

/// Maximum time to wait for a single write to complete before treating
/// the connection as dead. Bounds orphan lifetime if the underlying
/// stream stalls (e.g. unresponsive remote, full TCP send buffer).
const WRITE_TIMEOUT: Duration = Duration::from_secs(30);

/// Convert a SocketAddr to a NetLocation.
fn socket_addr_to_net_location(addr: SocketAddr) -> NetLocation {
    let address = match addr.ip() {
        std::net::IpAddr::V4(v4) => Address::Ipv4(v4),
        std::net::IpAddr::V6(v6) => Address::Ipv6(v6),
    };
    NetLocation::new(address, addr.port())
}

#[cfg(test)]
type SetupGate = mpsc::UnboundedSender<(u16, tokio::sync::oneshot::Sender<()>)>;

/// TUN UDP Manager - handles all UDP traffic through the TUN.
///
/// Sessions are keyed by the local (app) address, ensuring each app's
/// traffic is handled independently and responses are routed correctly.
pub struct TunUdpManager {
    reader: UdpReader,
    writer: UdpWriter,
    sessions: LruCache<SocketAddr, Session>,
    proxy_selector: Arc<ClientProxySelector>,
    resolver: Arc<dyn Resolver>,
    /// Receives responses from destination tasks (across all sessions)
    response_rx: mpsc::Receiver<UdpMessage>,
    /// Cloned into each session, then into each destination task
    response_tx: mpsc::Sender<UdpMessage>,
    destination_slots: Arc<Budget>,
    destinations_per_session: Option<usize>,
    queued_bytes: Arc<Budget>,
    compact_payloads: bool,
    total_setup: SetupBudget,
    #[cfg(test)]
    setup_gate: Option<SetupGate>,
}

struct QueuedPacket {
    payload: PacketBuffer,
    _permit: BudgetPermit,
    _setup: Option<Box<[BudgetPermit; 4]>>,
}

impl QueuedPacket {
    fn reserve(payload: PacketBuffer, budget: &Arc<Budget>, compact: bool) -> Option<Self> {
        let permit = budget.acquire(payload.len().max(1))?;
        Some(Self {
            payload: payload.into_payload(compact),
            _permit: permit,
            _setup: None,
        })
    }
}

/// A UDP session for a single local (app) address.
struct Session {
    /// Channel to send outgoing packets to the session task
    tx: mpsc::Sender<(SocketAddr, QueuedPacket)>,
    /// Handle to the session task
    handle: tokio::task::JoinHandle<()>,
    /// Last activity time
    last_active: Instant,
}

impl Session {
    fn is_alive(&self) -> bool {
        !self.handle.is_finished()
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        self.handle.abort();
    }
}

impl TunUdpManager {
    pub(crate) fn destination_counter(&self) -> Arc<Budget> {
        self.destination_slots.clone()
    }

    /// Create a new TUN UDP manager.
    pub fn new(
        reader: UdpReader,
        writer: UdpWriter,
        proxy_selector: Arc<ClientProxySelector>,
        resolver: Arc<dyn Resolver>,
        limits: TunResourceLimits,
    ) -> Self {
        let (response_tx, response_rx) = mpsc::channel(RESPONSE_CHANNEL_SIZE);
        let mut sessions = LruCache::unbounded();
        if let Some(limit) = limits.max_udp_sessions {
            sessions.resize(NonZeroUsize::new(limit).unwrap());
        }

        Self {
            reader,
            writer,
            sessions,
            proxy_selector,
            resolver,
            response_rx,
            response_tx,
            destination_slots: Arc::new(Budget::new(limits.max_udp_destinations)),
            destinations_per_session: limits.max_udp_destinations_per_session,
            queued_bytes: Arc::new(Budget::new(limits.max_udp_queued_bytes)),
            total_setup: TOTAL_SETUP.clone(),
            #[cfg(test)]
            setup_gate: None,
            compact_payloads: limits.max_udp_queued_bytes.is_some(),
        }
    }

    /// Run the UDP manager until shutdown.
    pub async fn run(mut self) -> io::Result<()> {
        debug!("[TunUdpManager] Starting");

        let mut cleanup_interval = interval(Duration::from_secs(30));

        loop {
            tokio::select! {
                // Handle responses from destination tasks (write to TUN)
                Some((payload, src_addr, dst_addr)) = self.response_rx.recv() => {
                    if let Some(session) = self.sessions.get_mut(&dst_addr) {
                        session.last_active = Instant::now();
                    }
                    debug!(
                        "[TunUdpManager] Response: {} -> {} ({} bytes)",
                        src_addr, dst_addr, payload.len()
                    );

                    if let Err(e) = self.writer.send((payload, src_addr, dst_addr)).await {
                        if e.kind() == io::ErrorKind::BrokenPipe {
                            return Err(e);
                        }
                        debug!("[TunUdpManager] Failed to write response to TUN: {}", e);
                    }
                }

                // Handle packets from TUN (route to sessions)
                packet = self.reader.next() => {
                    match packet {
                        Some((payload, local_addr, remote_addr)) => {
                            debug!(
                                "[TunUdpManager] Packet: {} -> {} ({} bytes)",
                                local_addr, remote_addr, payload.len()
                            );

                            self.handle_packet(local_addr, remote_addr, payload);
                        }
                        None => {
                            debug!("[TunUdpManager] TUN reader closed");
                            break;
                        }
                    }
                }

                // Periodic cleanup
                _ = cleanup_interval.tick() => {
                    self.cleanup_sessions();
                }
            }
        }

        debug!("[TunUdpManager] Stopping");
        Ok(())
    }

    /// Handle an incoming UDP packet from the TUN.
    ///
    /// Uses try_send to avoid blocking the manager event loop on a single
    /// overloaded session (prevents head-of-line blocking at the manager level).
    fn handle_packet(
        &mut self,
        local_addr: SocketAddr,
        remote_addr: SocketAddr,
        payload: PacketBuffer,
    ) {
        let Some(packet) =
            QueuedPacket::reserve(payload, &self.queued_bytes, self.compact_payloads)
        else {
            debug!("[TunUdpManager] UDP queued byte budget exhausted, dropping packet");
            return;
        };
        if let Some(session) = self.sessions.get_mut(&local_addr) {
            session.last_active = Instant::now();

            if !session.is_alive() {
                debug!(
                    "[TunUdpManager] Session for {} died, recreating",
                    local_addr
                );
                self.sessions.pop(&local_addr);
                self.create_session(local_addr);
            }
        } else {
            self.create_session(local_addr);
        }

        let session = self.sessions.get_mut(&local_addr).unwrap();
        match session.tx.try_send((remote_addr, packet)) {
            Ok(()) => {}
            Err(mpsc::error::TrySendError::Full(_)) => {
                debug!(
                    "[TunUdpManager] Session queue full for {}, dropping packet",
                    local_addr
                );
            }
            Err(mpsc::error::TrySendError::Closed(pkt)) => {
                debug!(
                    "[TunUdpManager] Session for {} closed, recreating",
                    local_addr
                );
                self.sessions.pop(&local_addr);
                self.create_session(local_addr);
                // Retry once on the fresh session
                if let Some(session) = self.sessions.get_mut(&local_addr) {
                    let _ = session.tx.try_send(pkt);
                }
            }
        }
    }

    /// Create a new session for a local address.
    fn create_session(&mut self, peer_addr: SocketAddr) {
        debug!("[TunUdpManager] Creating session for {}", peer_addr);

        let (tx, rx) = mpsc::channel(CHANNEL_SIZE);

        let selector = self.proxy_selector.clone();
        let resolver = self.resolver.clone();
        #[cfg(test)]
        let gate = self.setup_gate.clone();
        let handle = crate::network_tasks::spawn(session_task(
            peer_addr,
            rx,
            self.response_tx.clone(),
            move |dest, packet: QueuedPacket| async move {
                #[cfg(test)]
                if let Some(gate) = gate {
                    let (release, wait) = tokio::sync::oneshot::channel();
                    gate.send((dest.port(), release)).unwrap();
                    wait.await.map_err(io::Error::other)?;
                }
                let stream = crate::routing::ingress::connect_udp_packet(
                    &selector,
                    dest,
                    &resolver,
                    Some(peer_addr),
                    &packet.payload,
                )
                .await?;
                Ok((stream, packet))
            },
            self.destination_slots.clone(),
            self.destinations_per_session,
            self.total_setup.clone(),
        ));

        let session = Session {
            tx,
            handle,
            last_active: Instant::now(),
        };

        self.sessions.push(peer_addr, session);
    }

    /// Clean up expired and dead sessions.
    fn cleanup_sessions(&mut self) {
        let now = Instant::now();
        let expired: Vec<SocketAddr> = self
            .sessions
            .iter()
            .filter(|(_, session)| {
                !session.is_alive() || now.duration_since(session.last_active) > SESSION_TIMEOUT
            })
            .map(|(addr, _)| *addr)
            .collect();

        for addr in expired {
            debug!("[TunUdpManager] Removing expired session for {}", addr);
            self.sessions.pop(&addr);
        }
    }
}

type SetupPermits = (BudgetPermit, Option<BudgetPermit>);

#[cfg(test)]
thread_local! {
    static ENTRY_COUNT: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// Per-destination state tracked by the session task.
///
/// Aborts the destination task on drop, ensuring child tasks are cleaned
/// up in all exit paths: graceful shutdown, LRU eviction, abort cancellation.
struct DestinationEntry {
    // The task owns the only strong reference until connect completes.
    setup: Weak<SetupPermits>,
    /// Sends write requests to the destination task
    write_tx: mpsc::Sender<QueuedPacket>,
    /// Aborted on drop to terminate the destination task immediately
    handle: tokio::task::JoinHandle<()>,
}

impl Drop for DestinationEntry {
    fn drop(&mut self) {
        self.handle.abort();
    }
}

/// Session task - handles UDP traffic for one local (app) address.
///
/// Routes outbound packets to per-destination tasks and lets those tasks
/// forward responses directly to the TUN manager. The select loop is fully
/// event-driven with no polling.
async fn session_task<
    F: Future<Output = io::Result<(Box<dyn AsyncMessageStream>, QueuedPacket)>> + Send + 'static,
>(
    peer_addr: SocketAddr,
    mut rx: mpsc::Receiver<(SocketAddr, QueuedPacket)>,
    response_tx: mpsc::Sender<UdpMessage>,
    connect: impl FnOnce(NetLocation, QueuedPacket) -> F + Send + Clone + 'static,
    destination_slots: Arc<Budget>,
    destinations_per_session: Option<usize>,
    total: SetupBudget,
) {
    let session = SetupBudget::new(1);
    debug!("[TunUdpSession {}] Starting", peer_addr);

    let mut prune_at = 32;
    let mut destinations: HashMap<NetLocation, DestinationEntry> = HashMap::new();
    let mut cleanup_interval = interval(Duration::from_secs(30));

    loop {
        tokio::select! {
            packet = rx.recv() => {
                let Some((dest_addr, mut packet)) = packet else {
                    debug!("[TunUdpSession {}] Channel closed", peer_addr);
                    break;
                };

                let dest = socket_addr_to_net_location(dest_addr);

                // Remove dead destination entry so we recreate below
                if let Some(entry) = destinations.get(&dest)
                    && entry.write_tx.is_closed()
                {
                    debug!(
                        "[TunUdpSession {}] Destination task for {} died, recreating",
                        peer_addr, dest
                    );
                    destinations.remove(&dest);
                }

                if !destinations.contains_key(&dest) {
                    // Amortizes scans over live flows while bounding failed destination churn.
                    if destinations.len() >= prune_at || destinations_per_session.is_some_and(|limit| destinations.len() >= limit) {
                        destinations.retain(|_, entry| !entry.write_tx.is_closed());
                        prune_at = (destinations.len() * 2).max(32);
                    }
                    if destinations_per_session.is_some_and(|limit| destinations.len() >= limit) {
                        continue;
                    }
                    let Some(permit) = destination_slots.acquire(1) else {
                        continue;
                    };
                    let Some(permits) = session.start(&total) else {
                        debug!("[TunUdpSession {}] Setup limit reached, dropping packet for {}", peer_addr, dest);
                        continue;
                    };
                    // Each dial already bounds its first packet, including the classification payload.
                    let first = QueuedPacket { payload: packet.payload.into_payload(true), ..packet };
                    let setup = Arc::downgrade(&permits);
                    let (write_tx, write_rx) = mpsc::channel(CHANNEL_SIZE);
                    let responses = response_tx.clone();
                    let connect = connect.clone();
                    let target = dest.clone();
                    let handle = crate::network_tasks::spawn(async move {
                        let result = tokio::time::timeout(WRITE_TIMEOUT, connect(target, first))
                            .await
                            .unwrap_or_else(|_| {
                                Err(io::Error::new(io::ErrorKind::TimedOut, "TUN UDP setup timed out"))
                            });
                        let (stream, first) = match result {
                            Ok(connected) => connected,
                            Err(e) => {
                                debug!("[TunUdpSession {}] Failed to connect to {}: {}", peer_addr, dest_addr, e);
                                return;
                            }
                        };
                        drop(permits);
                        destination_task(peer_addr, dest_addr, stream, write_rx, responses, permit, Some(first)).await;
                    });
                    debug!("[TunUdpSession {}] Created destination task for {}", peer_addr, dest);
                    destinations.insert(dest, DestinationEntry { setup, write_tx, handle });
                    #[cfg(test)]
                    ENTRY_COUNT.set(destinations.len());
                    continue;
                }

                let entry = destinations.get(&dest).unwrap();
                if entry.setup.strong_count() != 0 {
                    let Some(reserved) = session.reserve_packet(&total, packet) else {
                        debug!("[TunUdpSession {}] Setup queue limit reached, dropping packet for {}", peer_addr, dest);
                        continue;
                    };
                    packet = reserved;
                }
                match entry.write_tx.try_send(packet) {
                    Ok(()) => {}
                    Err(mpsc::error::TrySendError::Full(_)) => {
                        debug!(
                            "[TunUdpSession {}] Destination queue full for {}, dropping packet",
                            peer_addr, dest
                        );
                    }
                    Err(mpsc::error::TrySendError::Closed(_)) => {
                        debug!(
                            "[TunUdpSession {}] Destination task for {} died on send",
                            peer_addr, dest
                        );
                        destinations.remove(&dest);
                    }
                }
            }

            // Remove entries whose tasks have exited (timeout, error, etc.)
            _ = cleanup_interval.tick() => {
                destinations.retain(|dest, entry| {
                    let alive = !entry.handle.is_finished();
                    if !alive {
                        debug!(
                            "[TunUdpSession {}] Removing finished destination {}",
                            peer_addr, dest
                        );
                    }
                    alive
                });
                prune_at = (destinations.len() * 2).max(32);
            }
        }
    }

    // `destinations` is dropped here, aborting all destination tasks via
    // DestinationEntry::Drop. This also fires when the session is
    // abort-cancelled, since tokio drops task locals on cancellation.
    debug!("[TunUdpSession {}] Stopping", peer_addr);
}

/// Per-destination task. Owns the proxy stream exclusively, handling both
/// reads (blocking) and writes (via channel). Self-terminates after
/// CONNECTION_TIMEOUT of inactivity. Sends responses directly to the
/// TUN manager, bypassing the session task.
async fn destination_task(
    peer_addr: SocketAddr,
    source_addr: SocketAddr,
    mut stream: Box<dyn AsyncMessageStream>,
    mut write_rx: mpsc::Receiver<QueuedPacket>,
    response_tx: mpsc::Sender<UdpMessage>,
    _permit: BudgetPermit,
    mut pending: Option<QueuedPacket>,
) {
    let mut read_buf = vec![0u8; 65535];
    let sleep = tokio::time::sleep(CONNECTION_TIMEOUT);
    tokio::pin!(sleep);
    let write_timeout = tokio::time::sleep(WRITE_TIMEOUT);
    tokio::pin!(write_timeout);
    let mut flushing = false;

    loop {
        let mut buf = ReadBuf::new(&mut read_buf);

        // All branches return an Action value, deferring stream/buf access
        // to after the select block where all future borrows are released.
        enum Action {
            Read(io::Result<()>),
            Write(Option<QueuedPacket>),
            Written(io::Result<()>),
            Timeout,
        }

        let io = std::future::poll_fn(|cx| {
            // Local DNS writes can depend on the read side finishing an exchange.
            if let Some(packet) = &pending {
                if !flushing {
                    match Pin::new(&mut *stream).poll_write_message(cx, &packet.payload) {
                        Poll::Ready(Ok(())) => flushing = true,
                        Poll::Ready(Err(error)) => return Poll::Ready(Action::Written(Err(error))),
                        Poll::Pending => (),
                    }
                }
                if flushing
                    && let Poll::Ready(result) = Pin::new(&mut *stream).poll_flush_message(cx)
                {
                    return Poll::Ready(Action::Written(result));
                }
            }
            if let Poll::Ready(result) = Pin::new(&mut *stream).poll_read_message(cx, &mut buf) {
                return Poll::Ready(Action::Read(result));
            }
            Poll::Pending
        });
        let action = tokio::select! {
            action = io => action,
            msg = write_rx.recv(), if pending.is_none() => Action::Write(msg),
            _ = &mut write_timeout, if pending.is_some() => Action::Timeout,
            _ = &mut sleep => Action::Timeout,
        };

        match action {
            Action::Read(Ok(())) => {
                let len = buf.filled().len();
                if len == 0 && stream.read_message_eof_on_empty() {
                    break;
                }
                sleep.as_mut().reset(Instant::now() + CONNECTION_TIMEOUT);

                debug!(
                    "[TunUdpSession {}] Response from {}: {} bytes",
                    peer_addr, source_addr, len
                );

                // Buffered proxy frames can fill the queue before its consumer runs.
                // Reserves capacity before copying, retaining at most the current read.
                let Ok(Ok(permit)) =
                    tokio::time::timeout(WRITE_TIMEOUT, response_tx.reserve()).await
                else {
                    break;
                };
                permit.send((
                    PacketBuffer::copy_from_slice(buf.filled()),
                    source_addr,
                    peer_addr,
                ));
            }
            Action::Read(Err(e)) => {
                debug!(
                    "[TunUdpSession {}] Read error from {}: {}",
                    peer_addr, source_addr, e
                );
                break;
            }
            Action::Write(Some(packet)) => {
                sleep.as_mut().reset(Instant::now() + CONNECTION_TIMEOUT);
                write_timeout.as_mut().reset(Instant::now() + WRITE_TIMEOUT);
                pending = Some(packet);
                flushing = false;
            }
            Action::Written(Ok(())) => {
                pending = None;
            }
            Action::Written(Err(error)) => {
                debug!(
                    "[TunUdpSession {}] Send error to {}: {}",
                    peer_addr, source_addr, error
                );
                break;
            }
            Action::Write(None) => break,
            Action::Timeout => {
                debug!(
                    "[TunUdpSession {}] Idle timeout for {}",
                    peer_addr, source_addr
                );
                break;
            }
        }
    }
}

#[cfg(test)]
mod lifecycle_tests;
