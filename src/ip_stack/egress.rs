use super::{driver::PacketDrops, packet::PacketBuffer};
use parking_lot::Mutex;
use std::{
    collections::VecDeque,
    sync::{Arc, atomic::Ordering},
    time::{Duration, Instant},
};
use tokio::sync::Notify;

const NUM_FLOWS: usize = 256;
// Tuned for WAN RTTs and smoltcp's lack of SACK TX: 15 ms target preserves link utilization
// after CUBIC's 0.7x cut while 150 ms interval avoids dropping a second segment inside a single
// fast-recovery episode.
const CODEL_TARGET: Duration = Duration::from_millis(15);
const CODEL_INTERVAL: Duration = Duration::from_millis(150);
const TCP_CONTROL_FLAGS: u8 = 0x01 | 0x02 | 0x04; // FIN | SYN | RST
const MIN_QUANTUM: usize = 576;

fn record_drops(drops: &PacketDrops, count: usize) {
    if count > 0 {
        drops.output_full.fetch_add(count as u64, Ordering::Relaxed);
    }
}

pub(crate) fn output_queue(
    capacity: usize,
    mtu: usize,
    drops: Arc<PacketDrops>,
) -> (OutputSender, OutputReceiver) {
    let inner = Arc::new(OutputQueueInner {
        state: Mutex::new(FqCodel::new(capacity, mtu, rand::random(), drops)),
        readable: Notify::new(),
        closed_notify: Notify::new(),
    });
    (
        OutputSender {
            inner: Arc::clone(&inner),
        },
        OutputReceiver { inner },
    )
}

struct OutputQueueInner {
    state: Mutex<FqCodel>,
    readable: Notify,
    // Kept separate from `readable` so packet enqueues never spuriously wake `closed()` waiters.
    closed_notify: Notify,
}

pub(crate) struct OutputSender {
    inner: Arc<OutputQueueInner>,
}

impl OutputSender {
    pub fn enqueue(&self, packet: PacketBuffer) {
        self.enqueue_at(packet, Instant::now());
    }

    pub(crate) fn enqueue_at(&self, packet: PacketBuffer, now: Instant) {
        let was_empty = self.inner.state.lock().enqueue(packet, now);
        if was_empty {
            self.inner.readable.notify_one();
        }
    }
}

impl Drop for OutputSender {
    fn drop(&mut self) {
        self.inner.state.lock().closed = true;
        self.inner.readable.notify_waiters();
        self.inner.closed_notify.notify_waiters();
    }
}

pub(crate) struct OutputReceiver {
    inner: Arc<OutputQueueInner>,
}

impl OutputReceiver {
    /// Drains up to `limit` packets into `batch`, waiting until at least one packet is ready
    /// or the sender closes. Returns 0 when the sender has closed and the queue is empty.
    pub async fn recv_batch(&mut self, batch: &mut Vec<PacketBuffer>, limit: usize) -> usize {
        if limit == 0 {
            return 0;
        }
        loop {
            let notified = self.inner.readable.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            {
                let mut queue = self.inner.state.lock();
                let count = queue.dequeue_batch(batch, limit, Instant::now());
                if count > 0 {
                    return count;
                }
                if queue.closed {
                    return 0;
                }
            }
            notified.await;
        }
    }

    #[cfg(test)]
    pub async fn recv(&mut self) -> Option<PacketBuffer> {
        let mut batch = Vec::with_capacity(1);
        if self.recv_batch(&mut batch, 1).await == 0 {
            return None;
        }
        batch.pop()
    }

    /// Resolves once the sender has dropped and closed the queue.
    #[cfg(any(unix, test))]
    pub async fn closed(&self) {
        loop {
            let notified = self.inner.closed_notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if self.inner.state.lock().closed {
                return;
            }
            notified.await;
        }
    }

    #[cfg(test)]
    pub fn try_recv(&mut self) -> Option<PacketBuffer> {
        self.try_recv_at(Instant::now())
    }

    #[cfg(test)]
    pub fn try_recv_at(&mut self, now: Instant) -> Option<PacketBuffer> {
        self.inner.state.lock().dequeue_one(now)
    }

    #[cfg(test)]
    pub fn len(&self) -> usize {
        self.inner.state.lock().total_packets
    }

    #[cfg(test)]
    pub fn bucket_of(&self, packet: &[u8]) -> usize {
        classify_packet(packet, self.inner.state.lock().seed).0
    }
}

impl Drop for OutputReceiver {
    fn drop(&mut self) {
        let mut queue = self.inner.state.lock();
        queue.closed = true;
        queue.clear();
    }
}

struct QueuedPacket {
    packet: PacketBuffer,
    enqueued_at: Instant,
    drop_exempt: bool,
}

#[derive(Default)]
struct CodelState {
    first_above_time: Option<Instant>,
    drop_next: Option<Instant>,
    count: u32,
    last_count: u32,
    dropping: bool,
}

impl CodelState {
    fn control_law(time: Instant, count: u32) -> Instant {
        let count = count.max(1) as f64;
        let step_us = (CODEL_INTERVAL.as_micros() as f64 / count.sqrt()) as u64;
        time + Duration::from_micros(step_us.max(1))
    }
}

#[derive(Default)]
struct FlowBucket {
    packets: VecDeque<QueuedPacket>,
    bytes: usize,
    deficit: i32,
    // Tracks membership in `new_flows` or `old_flows`; empty buckets stay active through
    // one old-list round per RFC 8290.
    active: bool,
    codel: CodelState,
}

impl FlowBucket {
    fn push(&mut self, entry: QueuedPacket) {
        self.bytes += entry.packet.len();
        self.packets.push_back(entry);
    }

    fn pop(&mut self) -> Option<QueuedPacket> {
        let entry = self.packets.pop_front()?;
        self.bytes -= entry.packet.len();
        Some(entry)
    }

    /// Drops one packet from the bucket head, preferring a non-exempt data packet.
    fn drop_one(&mut self) -> bool {
        if let Some(index) = self.packets.iter().position(|entry| !entry.drop_exempt)
            && let Some(entry) = self.packets.remove(index)
        {
            self.bytes -= entry.packet.len();
            return true;
        }
        self.pop().is_some()
    }

    fn ok_to_drop(&mut self, entry: &QueuedPacket, now: Instant, mtu: usize) -> bool {
        let sojourn = now.saturating_duration_since(entry.enqueued_at);
        // Keeps at least one MTU in the bucket so sparse or draining flows are not dropped.
        if sojourn < CODEL_TARGET || self.bytes <= mtu {
            self.codel.first_above_time = None;
            return false;
        }
        match self.codel.first_above_time {
            None => {
                self.codel.first_above_time = Some(now + CODEL_INTERVAL);
                false
            }
            Some(first_above) => now >= first_above,
        }
    }

    /// Applies RFC 8289 CoDel on dequeue, dropping at most one non-exempt packet per call so
    /// TCP senders without SACK recover via fast retransmit instead of bursting into RTO.
    fn dequeue_codel(&mut self, now: Instant, mtu: usize) -> (Option<PacketBuffer>, bool) {
        let Some(entry) = self.pop() else {
            self.codel.first_above_time = None;
            return (None, false);
        };
        let ok = self.ok_to_drop(&entry, now, mtu);
        let should_drop = if self.codel.dropping {
            if !ok {
                self.codel.dropping = false;
                false
            } else if !entry.drop_exempt && self.codel.drop_next.is_some_and(|next| now >= next) {
                self.codel.count = self.codel.count.saturating_add(1);
                self.codel.drop_next = Some(CodelState::control_law(now, self.codel.count));
                true
            } else {
                false
            }
        } else if ok && !entry.drop_exempt {
            let delta = self.codel.count.saturating_sub(self.codel.last_count);
            let recent = self
                .codel
                .drop_next
                .is_some_and(|next| now.saturating_duration_since(next) < CODEL_INTERVAL * 16);
            self.codel.count = if delta > 1 && recent { delta } else { 1 };
            self.codel.dropping = true;
            self.codel.drop_next = Some(CodelState::control_law(now, self.codel.count));
            self.codel.last_count = self.codel.count;
            true
        } else {
            false
        };

        if !should_drop {
            return (Some(entry.packet), false);
        }
        let Some(next_entry) = self.pop() else {
            self.codel.dropping = false;
            self.codel.first_above_time = None;
            return (None, true);
        };
        if !self.ok_to_drop(&next_entry, now, mtu) {
            self.codel.dropping = false;
        }
        (Some(next_entry.packet), true)
    }
}

/// RFC 8290 FQ-CoDel scheduler with per-5-tuple isolation and fat-flow overflow eviction.
struct FqCodel {
    flows: Box<[FlowBucket]>,
    new_flows: VecDeque<usize>,
    old_flows: VecDeque<usize>,
    total_packets: usize,
    capacity: usize,
    mtu: usize,
    quantum: i32,
    seed: u64,
    closed: bool,
    drops: Arc<PacketDrops>,
}

impl FqCodel {
    fn new(capacity: usize, mtu: usize, seed: u64, drops: Arc<PacketDrops>) -> Self {
        let flows = (0..NUM_FLOWS)
            .map(|_| FlowBucket::default())
            .collect::<Vec<_>>()
            .into_boxed_slice();
        Self {
            flows,
            new_flows: VecDeque::with_capacity(NUM_FLOWS),
            old_flows: VecDeque::with_capacity(NUM_FLOWS),
            total_packets: 0,
            capacity: capacity.max(1),
            mtu,
            quantum: mtu.max(MIN_QUANTUM) as i32,
            seed,
            closed: false,
            drops,
        }
    }

    fn clear(&mut self) {
        for flow in &mut self.flows {
            *flow = FlowBucket::default();
        }
        self.new_flows.clear();
        self.old_flows.clear();
        self.total_packets = 0;
    }

    /// Enqueues a packet and reports whether the queue transitioned from empty to non-empty.
    fn enqueue(&mut self, packet: PacketBuffer, now: Instant) -> bool {
        if self.closed {
            record_drops(&self.drops, 1);
            return false;
        }
        let was_empty = self.total_packets == 0;
        let (bucket, drop_exempt) = classify_packet(&packet, self.seed);
        let flow = &mut self.flows[bucket];
        flow.push(QueuedPacket {
            packet,
            enqueued_at: now,
            drop_exempt,
        });
        if !flow.active {
            flow.active = true;
            flow.deficit = self.quantum;
            self.new_flows.push_back(bucket);
        }
        self.total_packets += 1;
        if self.total_packets > self.capacity && self.drop_from_fattest() {
            record_drops(&self.drops, 1);
        }
        was_empty
    }

    fn drop_from_fattest(&mut self) -> bool {
        let Some(flow) = self
            .flows
            .iter_mut()
            .filter(|flow| !flow.packets.is_empty())
            .max_by_key(|flow| (flow.bytes, flow.packets.len()))
        else {
            return false;
        };
        if flow.drop_one() {
            self.total_packets -= 1;
            return true;
        }
        false
    }

    fn dequeue_one(&mut self, now: Instant) -> Option<PacketBuffer> {
        let mut total_drops = 0;
        let packet = loop {
            let (from_new, flow_idx) = if let Some(&idx) = self.new_flows.front() {
                (true, idx)
            } else if let Some(&idx) = self.old_flows.front() {
                (false, idx)
            } else {
                break None;
            };

            let flow = &mut self.flows[flow_idx];
            if flow.deficit <= 0 {
                flow.deficit += self.quantum;
                if from_new {
                    self.new_flows.pop_front();
                } else {
                    self.old_flows.pop_front();
                }
                self.old_flows.push_back(flow_idx);
                continue;
            }

            let (packet, dropped) = flow.dequeue_codel(now, self.mtu);
            if dropped {
                total_drops += 1;
                self.total_packets -= 1;
            }

            if let Some(packet) = packet {
                self.total_packets -= 1;
                flow.deficit -= packet.len() as i32;
                break Some(packet);
            }

            // Moves an emptied new flow to old_flows for one round per RFC 8290 so rapid
            // single-packet flows cannot monopolize new_flows indefinitely.
            if from_new {
                self.new_flows.pop_front();
                self.old_flows.push_back(flow_idx);
            } else {
                self.old_flows.pop_front();
                flow.active = false;
            }
        };
        record_drops(&self.drops, total_drops);
        packet
    }

    fn dequeue_batch(
        &mut self,
        batch: &mut Vec<PacketBuffer>,
        limit: usize,
        now: Instant,
    ) -> usize {
        let mut count = 0;
        while count < limit {
            let Some(packet) = self.dequeue_one(now) else {
                break;
            };
            batch.push(packet);
            count += 1;
        }
        count
    }
}

/// Extracts a flow bucket index and CoDel drop-exemption flag from an IPv4 or IPv6 packet.
/// TCP SYN/FIN/RST segments and pure ACKs are exempt from CoDel drops.
fn classify_packet(packet: &[u8], seed: u64) -> (usize, bool) {
    let Some(&first) = packet.first() else {
        return (0, false);
    };
    let (version, proto, src, dst, transport) = match first >> 4 {
        4 => {
            if packet.len() < 20 {
                return (0, false);
            }
            let ihl = ((first & 0x0f) as usize) * 4;
            if ihl < 20 || packet.len() < ihl {
                return (0, false);
            }
            let total_len = u16::from_be_bytes([packet[2], packet[3]]) as usize;
            let end = total_len.clamp(ihl, packet.len());
            let frag = u16::from_be_bytes([packet[6], packet[7]]) & 0x3fff;
            let transport = if frag == 0 {
                &packet[ihl..end]
            } else {
                &[][..]
            };
            (4u8, packet[9], &packet[12..16], &packet[16..20], transport)
        }
        6 => {
            if packet.len() < 40 {
                return (0, false);
            }
            let payload_len = u16::from_be_bytes([packet[4], packet[5]]) as usize;
            let end = (40 + payload_len).min(packet.len());
            (
                6u8,
                packet[6],
                &packet[8..24],
                &packet[24..40],
                &packet[40..end],
            )
        }
        _ => return (0, false),
    };

    let (ports, drop_exempt) = match proto {
        6 if transport.len() >= 14 => {
            let ports =
                u32::from_be_bytes([transport[0], transport[1], transport[2], transport[3]]);
            let data_offset = ((transport[12] >> 4) as usize) * 4;
            let flags = transport[13];
            let payload_len = transport.len().saturating_sub(data_offset);
            let exempt = (flags & TCP_CONTROL_FLAGS) != 0 || payload_len == 0;
            (ports, exempt)
        }
        17 if transport.len() >= 4 => {
            let ports =
                u32::from_be_bytes([transport[0], transport[1], transport[2], transport[3]]);
            (ports, false)
        }
        _ => (0, false),
    };

    let mut hash = seed ^ ((version as u64) << 56) ^ ((proto as u64) << 48) ^ (ports as u64);
    for &chunk in src.as_chunks::<4>().0.iter().chain(dst.as_chunks::<4>().0) {
        let word = u32::from_ne_bytes(chunk) as u64;
        hash = splitmix64(hash ^ word);
    }
    hash = splitmix64(hash);
    ((hash as usize) & (NUM_FLOWS - 1), drop_exempt)
}

#[inline]
fn splitmix64(mut x: u64) -> u64 {
    x = x.wrapping_add(0x9e37_79b9_7f4a_7c15);
    x = (x ^ (x >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    x ^ (x >> 31)
}

#[cfg(test)]
mod tests {
    use super::*;
    use smoltcp::wire::{
        IpProtocol, Ipv4Packet, Ipv4Repr, TcpControl, TcpPacket, TcpRepr, TcpSeqNumber,
    };
    use std::net::SocketAddr;

    fn tcp_packet(
        src: SocketAddr,
        dst: SocketAddr,
        seq: u32,
        control: TcpControl,
        payload: &[u8],
    ) -> PacketBuffer {
        let (SocketAddr::V4(src), SocketAddr::V4(dst)) = (src, dst) else {
            panic!("IPv4 test helper");
        };
        let tcp = TcpRepr {
            src_port: src.port(),
            dst_port: dst.port(),
            control,
            seq_number: TcpSeqNumber(seq as i32),
            ack_number: (control != TcpControl::Syn).then_some(TcpSeqNumber(1)),
            window_len: 65535,
            window_scale: None,
            max_seg_size: None,
            sack_permitted: false,
            sack_ranges: [None, None, None],
            timestamp: None,
            payload,
        };
        let ip = Ipv4Repr {
            src_addr: *src.ip(),
            dst_addr: *dst.ip(),
            next_header: IpProtocol::Tcp,
            payload_len: tcp.buffer_len(),
            hop_limit: 64,
        };
        let mut bytes = PacketBuffer::with_capacity(ip.buffer_len() + tcp.buffer_len());
        bytes.resize(ip.buffer_len() + tcp.buffer_len());
        let mut ip_packet = Ipv4Packet::new_unchecked(&mut *bytes);
        ip.emit(&mut ip_packet, &Default::default());
        let mut tcp_packet = TcpPacket::new_unchecked(ip_packet.payload_mut());
        tcp.emit(
            &mut tcp_packet,
            &ip.src_addr.into(),
            &ip.dst_addr.into(),
            &Default::default(),
        );
        bytes
    }

    fn tcp_seq(packet: &[u8]) -> u32 {
        let ip = Ipv4Packet::new_checked(packet).unwrap();
        let tcp = TcpPacket::new_checked(ip.payload()).unwrap();
        tcp.seq_number().0 as u32
    }

    fn tcp_dst_port(packet: &[u8]) -> u16 {
        let ip = Ipv4Packet::new_checked(packet).unwrap();
        let tcp = TcpPacket::new_checked(ip.payload()).unwrap();
        tcp.dst_port()
    }

    fn distinct_bucket_dst(src: SocketAddr, avoid_bucket: usize, seed: u64) -> SocketAddr {
        (50001u16..51000)
            .map(|port| SocketAddr::new("10.77.0.2".parse().unwrap(), port))
            .find(|&dst| {
                classify_packet(&tcp_packet(src, dst, 0, TcpControl::Syn, &[]), seed).0
                    != avoid_bucket
            })
            .unwrap()
    }

    #[test]
    fn sparse_new_flow_jumps_ahead_of_backlogged_bulk_flow() {
        let drops = Arc::new(PacketDrops::default());
        let (tx, mut rx) = output_queue(1024, 1408, drops);
        let now = Instant::now();
        let bulk_src: SocketAddr = "10.77.0.1:443".parse().unwrap();
        let bulk_dst: SocketAddr = "10.77.0.2:50000".parse().unwrap();
        let payload = [0xaa; 1300];

        for seq in 0..50u32 {
            tx.enqueue_at(
                tcp_packet(bulk_src, bulk_dst, seq, TcpControl::None, &payload),
                now,
            );
        }
        // Two 1340-byte dequeues exhaust the 1408-byte quantum so the next dequeue demotes the
        // bulk flow to old_flows.
        let first = rx.try_recv_at(now).unwrap();
        assert_eq!(tcp_seq(&first), 0);
        let second = rx.try_recv_at(now).unwrap();
        assert_eq!(tcp_seq(&second), 1);

        let seed = rx.inner.state.lock().seed;
        let bulk_bucket = classify_packet(&first, seed).0;
        let probe_dst = distinct_bucket_dst(bulk_src, bulk_bucket, seed);
        tx.enqueue_at(
            tcp_packet(bulk_src, probe_dst, 999, TcpControl::Syn, &[]),
            now,
        );

        let next = rx.try_recv_at(now).unwrap();
        assert_eq!(tcp_dst_port(&next), probe_dst.port());
        assert_eq!(tcp_seq(&next), 999);

        for expected in 2..50u32 {
            let packet = rx.try_recv_at(now).unwrap();
            assert_eq!(tcp_dst_port(&packet), bulk_dst.port());
            assert_eq!(tcp_seq(&packet), expected);
        }
        assert!(rx.try_recv_at(now).is_none());
    }

    #[test]
    fn codel_drops_single_data_packet_after_sustained_sojourn_and_exempts_control() {
        let drops = Arc::new(PacketDrops::default());
        let (tx, mut rx) = output_queue(1024, 1408, Arc::clone(&drops));
        let start = Instant::now();
        let src: SocketAddr = "10.77.0.1:443".parse().unwrap();
        let dst: SocketAddr = "10.77.0.2:50000".parse().unwrap();
        let payload = [0xbb; 1300];

        for seq in 0..20u32 {
            tx.enqueue_at(tcp_packet(src, dst, seq, TcpControl::None, &payload), start);
        }

        // First dequeue above CODEL_TARGET arms first_above_time without dropping.
        let t1 = start + Duration::from_millis(20);
        let p0 = rx.try_recv_at(t1).unwrap();
        assert_eq!(tcp_seq(&p0), 0);
        assert_eq!(drops.output_full.load(Ordering::Relaxed), 0);

        // Still inside CODEL_INTERVAL: no drop yet.
        let t2 = t1 + Duration::from_millis(50);
        let p1 = rx.try_recv_at(t2).unwrap();
        assert_eq!(tcp_seq(&p1), 1);
        assert_eq!(drops.output_full.load(Ordering::Relaxed), 0);

        // Once CODEL_INTERVAL elapses, CoDel drops one data segment (seq 2) and delivers seq 3.
        let t3 = t1 + CODEL_INTERVAL + Duration::from_millis(1);
        let p3 = rx.try_recv_at(t3).unwrap();
        assert_eq!(tcp_seq(&p3), 3);
        assert_eq!(drops.output_full.load(Ordering::Relaxed), 1);

        // Subsequent packets before drop_next (t3 + CODEL_INTERVAL) pass without dropping.
        let p4 = rx.try_recv_at(t3 + Duration::from_millis(10)).unwrap();
        assert_eq!(tcp_seq(&p4), 4);
        assert_eq!(drops.output_full.load(Ordering::Relaxed), 1);

        // Once drop_next passes while sojourn stays high, CoDel drops one more data segment (seq 5)
        // and delivers seq 6.
        let t4 = t3 + CODEL_INTERVAL + Duration::from_millis(1);
        let p6 = rx.try_recv_at(t4).unwrap();
        assert_eq!(tcp_seq(&p6), 6);
        assert_eq!(drops.output_full.load(Ordering::Relaxed), 2);

        // An exempt pure ACK at the head while in dropping state is delivered without dropping,
        // and a fresh packet below CODEL_TARGET exits dropping state.
        let t5 = t4 + CODEL_INTERVAL + Duration::from_millis(1);
        let drops2 = Arc::new(PacketDrops::default());
        let (tx2, mut rx2) = output_queue(1024, 1408, Arc::clone(&drops2));
        for seq in 0..5u32 {
            tx2.enqueue_at(tcp_packet(src, dst, seq, TcpControl::None, &payload), start);
        }
        tx2.enqueue_at(tcp_packet(src, dst, 100, TcpControl::Syn, &[]), start);
        tx2.enqueue_at(tcp_packet(src, dst, 101, TcpControl::Fin, &[]), start);
        tx2.enqueue_at(tcp_packet(src, dst, 102, TcpControl::Rst, &[]), start);
        tx2.enqueue_at(tcp_packet(src, dst, 103, TcpControl::None, &[]), start);
        for seq in 104..108u32 {
            tx2.enqueue_at(tcp_packet(src, dst, seq, TcpControl::None, &payload), start);
        }
        // Enqueue an exempt pure ACK and fresh data segments behind the stale burst.
        tx2.enqueue_at(tcp_packet(src, dst, 108, TcpControl::None, &[]), start);
        tx2.enqueue_at(tcp_packet(src, dst, 109, TcpControl::None, &payload), t4);
        tx2.enqueue_at(tcp_packet(src, dst, 110, TcpControl::None, &payload), t4);

        assert_eq!(tcp_seq(&rx2.try_recv_at(t1).unwrap()), 0);
        for expected in 1..5u32 {
            assert_eq!(tcp_seq(&rx2.try_recv_at(t2).unwrap()), expected);
        }
        assert_eq!(drops2.output_full.load(Ordering::Relaxed), 0);
        // SYN, FIN, RST, and pure ACK are delivered without dropping even after CODEL_INTERVAL.
        for expected in 100..=103u32 {
            assert_eq!(tcp_seq(&rx2.try_recv_at(t3).unwrap()), expected);
            assert_eq!(drops2.output_full.load(Ordering::Relaxed), 0);
        }
        // The first non-exempt data segment (104) is dropped and 105 is delivered.
        assert_eq!(tcp_seq(&rx2.try_recv_at(t3).unwrap()), 105);
        assert_eq!(drops2.output_full.load(Ordering::Relaxed), 1);
        assert_eq!(tcp_seq(&rx2.try_recv_at(t3).unwrap()), 106);
        assert_eq!(tcp_seq(&rx2.try_recv_at(t3).unwrap()), 107);
        // Pure ACK (108) while dropping is still delivered without dropping.
        assert_eq!(tcp_seq(&rx2.try_recv_at(t4).unwrap()), 108);
        assert_eq!(drops2.output_full.load(Ordering::Relaxed), 1);
        // Fresh packet (109) has zero sojourn at t4 and exits dropping state.
        assert_eq!(tcp_seq(&rx2.try_recv_at(t4).unwrap()), 109);
        assert_eq!(drops2.output_full.load(Ordering::Relaxed), 1);
        // Remaining single packet (110) has bytes <= mtu and is delivered without dropping.
        assert_eq!(tcp_seq(&rx2.try_recv_at(t5).unwrap()), 110);
        assert_eq!(drops2.output_full.load(Ordering::Relaxed), 1);
    }

    #[test]
    fn codel_drop_leaving_last_packet_exits_dropping_state() {
        let start = Instant::now();
        let src: SocketAddr = "10.77.0.1:443".parse().unwrap();
        let dst: SocketAddr = "10.77.0.2:50000".parse().unwrap();
        let payload = [0xee; 1300];
        let mut bucket = FlowBucket::default();
        for seq in 1..=3u32 {
            bucket.push(QueuedPacket {
                packet: tcp_packet(src, dst, seq, TcpControl::None, &payload),
                enqueued_at: start,
                drop_exempt: false,
            });
        }

        // First dequeue leaves two packets (> 1408 bytes) and arms first_above_time.
        let t1 = start + Duration::from_millis(20);
        let (first, dropped) = bucket.dequeue_codel(t1, 1408);
        assert!(!dropped);
        assert_eq!(tcp_seq(&first.unwrap()), 1);

        // Second dequeue drops seq 2 (remaining 1340 bytes exceeds mtu 1000) and delivers seq 3,
        // exiting dropping state because the bucket is now empty.
        let t2 = t1 + CODEL_INTERVAL + Duration::from_millis(1);
        let (second, dropped) = bucket.dequeue_codel(t2, 1000);
        assert!(dropped);
        assert_eq!(tcp_seq(&second.unwrap()), 3);
        assert!(!bucket.codel.dropping);
        assert!(bucket.codel.first_above_time.is_none());
    }

    #[test]
    fn overflow_evicts_fattest_flow_preserving_sparse_packets() {
        let drops = Arc::new(PacketDrops::default());
        let (tx, mut rx) = output_queue(16, 1408, Arc::clone(&drops));
        let now = Instant::now();
        let src: SocketAddr = "10.77.0.1:443".parse().unwrap();
        let bulk_dst: SocketAddr = "10.77.0.2:50000".parse().unwrap();
        let payload = [0xcc; 1300];

        for seq in 0..16u32 {
            tx.enqueue_at(
                tcp_packet(src, bulk_dst, seq, TcpControl::None, &payload),
                now,
            );
        }
        assert_eq!(rx.len(), 16);
        assert_eq!(drops.output_full.load(Ordering::Relaxed), 0);

        let seed = rx.inner.state.lock().seed;
        let bulk_bucket = classify_packet(
            &tcp_packet(src, bulk_dst, 0, TcpControl::None, &payload),
            seed,
        )
        .0;
        let sparse_dst = distinct_bucket_dst(src, bulk_bucket, seed);

        tx.enqueue_at(tcp_packet(src, sparse_dst, 777, TcpControl::Syn, &[]), now);
        assert_eq!(rx.len(), 16);
        assert_eq!(drops.output_full.load(Ordering::Relaxed), 1);

        let mut seen_syn = false;
        let mut bulk_seqs = Vec::new();
        while let Some(packet) = rx.try_recv_at(now) {
            if tcp_dst_port(&packet) == sparse_dst.port() {
                seen_syn = true;
            } else {
                bulk_seqs.push(tcp_seq(&packet));
            }
        }
        assert!(seen_syn);
        assert_eq!(bulk_seqs, (1..16u32).collect::<Vec<_>>());
    }

    #[tokio::test]
    async fn recv_batch_and_closed_wake_after_pending() {
        let drops = Arc::new(PacketDrops::default());
        let (tx, mut rx) = output_queue(64, 1408, drops);
        let src: SocketAddr = "10.77.0.1:443".parse().unwrap();
        let dst: SocketAddr = "10.77.0.2:50000".parse().unwrap();

        let mut batch = Vec::new();
        {
            let recv = rx.recv_batch(&mut batch, 16);
            tokio::pin!(recv);
            assert!(futures::poll!(&mut recv).is_pending());
            tx.enqueue(tcp_packet(src, dst, 42, TcpControl::Syn, &[]));
            assert_eq!(recv.await, 1);
        }
        assert_eq!(batch.len(), 1);
        {
            let closed = rx.closed();
            tokio::pin!(closed);
            assert!(futures::poll!(&mut closed).is_pending());
            drop(tx);
            closed.await;
        }
        assert_eq!(rx.recv_batch(&mut batch, 16).await, 0);
    }
}
