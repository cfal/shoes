use std::{
    future::pending,
    io,
    net::{IpAddr, SocketAddr},
    pin::Pin,
    sync::{Arc, atomic::Ordering},
    task::{Context, Poll},
    time::Duration,
};
use tokio::task::JoinHandle;

#[cfg(test)]
use super::http2;
use super::{
    ResolvedMasqueConfig,
    capsules::{self, Address, Capsule},
    h3,
};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf, WriteHalf};

use crate::{
    async_stream::{
        AsyncFlushMessage, AsyncMessageStream, AsyncPing, AsyncReadMessage, AsyncShutdownMessage,
        AsyncStream, AsyncWriteMessage,
    },
    config::tun::TunResourceLimits,
    http2::stream::H2MultiStream,
    ip_stack::{
        driver::{FlowCounts, PacketDrops, PacketStack, StackHandle},
        packet::PacketBuffer,
    },
};

pub(super) enum Tunnel {
    #[cfg(test)]
    H3(quinn::Connection),
    Connect(Channel),
    Warp(Channel),
}

pub(super) struct Channel {
    pub conn: Option<quinn::Connection>,
    pub datagrams: bool,
    pub reader: Pin<Box<dyn AsyncRead + Send>>,
    pub writer: Writer,
    pub driver: Pin<Box<dyn Future<Output = ()> + Send>>,
    pub context: bool,
    pub idle: Option<Duration>,
}

pub(super) enum Writer {
    H2(WriteHalf<H2MultiStream>),
    H3(quinn::SendStream),
    #[cfg(test)]
    DatagramOnly,
}

impl Writer {
    async fn capsule(&mut self, data: &[u8]) -> io::Result<()> {
        match self {
            Self::H2(writer) => writer.write_all(data).await,
            Self::H3(writer) => h3::write_data(writer, data).await,
            #[cfg(test)]
            Self::DatagramOnly => Err(io::Error::other("missing CONNECT stream")),
        }
    }
}

impl Channel {
    pub(super) async fn negotiate(
        mut self,
        config: &ResolvedMasqueConfig,
    ) -> io::Result<(Tunnel, Vec<IpAddr>)> {
        let addresses = config.addresses();
        if config.is_warp() {
            return Ok((Tunnel::Warp(self), addresses.to_vec()));
        }

        let exchange = async {
            if !addresses.is_empty() {
                let requested = addresses
                    .iter()
                    .enumerate()
                    .map(|(index, &ip)| Address::host(index as u64 + 1, ip))
                    .collect();
                let request = Capsule::AddressRequest(requested).encode(self.context)?;
                self.writer.capsule(&request).await?;
            }
            loop {
                let Capsule::AddressAssign(assigned) =
                    Capsule::read(&mut self.reader, self.context).await?
                else {
                    continue;
                };
                if addresses.is_empty() {
                    // PacketStack uses one source address per family.
                    let mut selected = Vec::<IpAddr>::new();
                    for entry in assigned {
                        let ip = entry.ip;
                        if !ip.is_unspecified()
                            && !ip.is_multicast()
                            && !ip.is_loopback()
                            && !selected.iter().any(|a| a.is_ipv4() == ip.is_ipv4())
                        {
                            selected.push(ip);
                        }
                    }
                    if selected.is_empty() {
                        return Err(io::Error::new(
                            io::ErrorKind::AddrNotAvailable,
                            "CONNECT-IP assigned no usable address",
                        ));
                    }
                    return Ok(selected);
                }

                // A proxy can send its initial lease before processing our request.
                if assigned.iter().all(|entry| entry.request_id == 0) {
                    continue;
                }
                for (index, &ip) in addresses.iter().enumerate() {
                    let id = index as u64 + 1;
                    let mut replies = assigned.iter().filter(|entry| entry.request_id == id);
                    if replies.next() != Some(&Address::host(id, ip)) || replies.next().is_some() {
                        return Err(io::Error::new(
                            io::ErrorKind::AddrNotAvailable,
                            format!("CONNECT-IP did not grant requested address {ip}"),
                        ));
                    }
                }
                return Ok(addresses.to_vec());
            }
        };
        let addresses = tokio::select! {
            result = exchange => result?,
            _ = &mut self.driver => return Err(io::Error::other("CONNECT-IP closed during address assignment")),
        };
        Ok((Tunnel::Connect(self), addresses))
    }
}

pub(super) struct Stack {
    pub addresses: Vec<IpAddr>,
    handle: StackHandle,
    running: Arc<RunningTunnel>,
}

struct RunningTunnel {
    conn: Option<quinn::Connection>,
    task: JoinHandle<()>,
}

impl Stack {
    pub(super) fn is_closed(&self) -> bool {
        self.running
            .conn
            .as_ref()
            .is_some_and(|c| c.close_reason().is_some())
            || self.running.task.is_finished()
    }

    pub(super) async fn connect_tcp(
        &self,
        address: SocketAddr,
    ) -> io::Result<Box<dyn AsyncStream>> {
        Ok(Box::new(Flow {
            inner: self.handle.connect(address).await?,
            _tunnel: self.running.clone(),
        }))
    }

    pub(super) async fn connect_udp(
        &self,
        address: SocketAddr,
    ) -> io::Result<Box<dyn AsyncMessageStream>> {
        Ok(Box::new(Flow {
            inner: self.handle.open_udp(address).await?,
            _tunnel: self.running.clone(),
        }))
    }
}

// Each flow keeps its original forwarding task alive after the connector
// rotates to a new session. The last flow releases the retired tunnel.
struct Flow<T> {
    inner: T,
    _tunnel: Arc<RunningTunnel>,
}

impl<T> AsyncPing for Flow<T> {}
impl<T: AsyncStream> AsyncStream for Flow<T> {}

impl<T: AsyncRead + Unpin> AsyncRead for Flow<T> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}
impl<T: AsyncWrite + Unpin> AsyncWrite for Flow<T> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}
impl<T: AsyncMessageStream> AsyncMessageStream for Flow<T> {
    fn max_message_size(&self) -> Option<usize> {
        self.inner.max_message_size()
    }
}
impl<T: AsyncMessageStream> AsyncReadMessage for Flow<T> {
    fn read_message_eof_on_empty(&self) -> bool {
        self.inner.read_message_eof_on_empty()
    }
    fn poll_read_message(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_read_message(cx, buf)
    }
}
impl<T: AsyncMessageStream> AsyncWriteMessage for Flow<T> {
    fn poll_write_message(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_write_message(cx, buf)
    }
}
impl<T: AsyncMessageStream> AsyncFlushMessage for Flow<T> {
    fn poll_flush_message(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush_message(cx)
    }
}
impl<T: AsyncMessageStream> AsyncShutdownMessage for Flow<T> {
    fn poll_shutdown_message(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown_message(cx)
    }
}

impl Drop for RunningTunnel {
    fn drop(&mut self) {
        if let Some(conn) = &self.conn {
            conn.close(0u32.into(), b"MASQUE endpoint stopped");
        }
        self.task.abort();
    }
}

#[cfg(test)]
fn check_capacity(conn: &quinn::Connection, mtu: u16) -> io::Result<()> {
    let available = conn.max_datagram_size().unwrap_or_default();
    let required = usize::from(mtu) + 2;
    if available < required {
        return Err(io::Error::other(format!(
            "MASQUE MTU {mtu} requires {required}-byte QUIC datagrams, path supports {available}"
        )));
    }
    Ok(())
}

#[cfg(test)]
pub(super) fn start(tunnel: Tunnel, addresses: &[IpAddr], mtu: usize) -> io::Result<Stack> {
    start_with_limits(tunnel, addresses, mtu, Default::default())
}

pub(super) fn start_with_limits(
    tunnel: Tunnel,
    addresses: &[IpAddr],
    mtu: usize,
    limits: TunResourceLimits,
) -> io::Result<Stack> {
    let mtu = u16::try_from(mtu).map_err(|_| io::Error::other("invalid MASQUE MTU"))?;
    let assigned = matches!(tunnel, Tunnel::Connect(_)).then(|| addresses.to_vec());
    let channel = match tunnel {
        Tunnel::Connect(channel) | Tunnel::Warp(channel) => channel,
        #[cfg(test)]
        Tunnel::H3(conn) => {
            check_capacity(&conn, mtu)?;
            Channel {
                conn: Some(conn),
                datagrams: true,
                reader: Box::pin(tokio_util::io::StreamReader::new(
                    futures::stream::pending::<io::Result<bytes::Bytes>>(),
                )),
                writer: Writer::DatagramOnly,
                driver: Box::pin(pending()),
                context: true,
                idle: None,
            }
        }
    };
    let conn = channel.conn.clone();
    let stack = PacketStack::new(addresses.to_vec(), mtu, false, limits)?;
    let handle = stack.handle.clone();
    // Guard before spawning so cancellation before the first poll is safe too.
    let mut owner = StackOwner(Some(stack));
    let task = tokio::spawn(crate::network_tasks::inherit(async move {
        let stack = owner.stack();
        forward(stack, channel, mtu.into(), assigned.as_deref()).await;
    }));
    Ok(Stack {
        handle,
        running: Arc::new(RunningTunnel { conn, task }),
        addresses: addresses.to_vec(),
    })
}

struct StackOwner(Option<PacketStack>);

impl StackOwner {
    fn stack(&mut self) -> &mut PacketStack {
        self.0.as_mut().unwrap()
    }
}

impl Drop for StackOwner {
    fn drop(&mut self) {
        // PacketStack joins its driver thread, even when forwarding was aborted.
        let stack = self.0.take().unwrap();
        tokio::task::spawn_blocking(move || {
            report(&stack.counts, &stack.drops, "shutdown");
            drop(stack);
        });
    }
}

fn report(counts: &FlowCounts, drops: &PacketDrops, event: &str) {
    log::info!(
        "MASQUE {event} tcp_flows={} outbound_udp_flows={} {} tcp_expired={} tcp_limit_rejected={}",
        counts.tcp.load(Ordering::Relaxed),
        counts.outbound_udp.load(Ordering::Relaxed),
        drops,
        counts.tcp_expired.load(Ordering::Relaxed),
        counts.tcp_limit_rejected.load(Ordering::Relaxed),
    );
}

// Flow ID zero and context ID zero each take one byte. Below the IPv6
// minimum, keep the stack MTU and use capsules until the path recovers.
async fn update_datagram_mtu(
    conn: &quinn::Connection,
    handle: &StackHandle,
    mtu: &mut usize,
) -> io::Result<bool> {
    let capacity = conn
        .max_datagram_size()
        .unwrap_or_default()
        .saturating_sub(2);
    if capacity < 1280 {
        return Ok(false);
    }
    if capacity < *mtu {
        handle.set_mtu(capacity as u16).await?;
        *mtu = capacity;
    }
    Ok(true)
}

async fn forward(
    stack: &mut PacketStack,
    channel: Channel,
    mtu: usize,
    assigned: Option<&[IpAddr]>,
) {
    let Channel {
        conn,
        datagrams,
        mut reader,
        mut writer,
        driver,
        context,
        idle,
    } = channel;
    let mut output = stack.output.take().unwrap();
    let activity = tokio::sync::Notify::new();
    let idle_close = async {
        let Some(duration) = idle else {
            return pending::<()>().await;
        };
        while tokio::time::timeout(duration, activity.notified())
            .await
            .is_ok()
        {}
    };
    let outbound = async {
        // Already queued packets and inbound packets can still use the original MTU.
        let mut send_mtu = mtu;
        let mut batch = Vec::with_capacity(32);
        while output.recv_batch(&mut batch, 32).await != 0 {
            if idle.is_some() {
                activity.notify_one();
            }
            for packet in batch.drain(..) {
                if let Some(conn) = &conn
                    && datagrams
                    && update_datagram_mtu(conn, &stack.handle, &mut send_mtu).await?
                    && packet.len() <= send_mtu
                {
                    match conn.send_datagram_wait(h3::encode(&packet)).await {
                        Ok(()) => continue,
                        // PMTUD can shrink the path between the size check and the send.
                        Err(quinn::SendDatagramError::TooLarge) => {
                            update_datagram_mtu(conn, &stack.handle, &mut send_mtu).await?;
                        }
                        Err(err) => return Err(io::Error::other(err)),
                    }
                }
                writer
                    .capsule(&capsules::datagram(&packet, context)?)
                    .await?;
            }
        }
        Ok(())
    };
    let deliver = async |data: &[u8]| -> io::Result<()> {
        if data.len() > mtu {
            // Peers can have different MTUs. A single large reply must not end the shared tunnel.
            stack.drops.mtu_exceeded.fetch_add(1, Ordering::Relaxed);
            return Ok(());
        }
        if idle.is_some() {
            activity.notify_one();
        }
        stack
            .input
            .send(PacketBuffer::copy_from_slice(data))
            .await
            .map_err(|_| io::ErrorKind::BrokenPipe)?;
        stack.handle.wake.notify();
        Ok(())
    };
    // Never cancel a partially read capsule when a QUIC datagram arrives.
    let stream_input = async {
        loop {
            match Capsule::read(&mut reader, context).await? {
                Capsule::Datagram(packet) => deliver(&packet).await?,
                // Each assignment replaces the full list. Live flows cannot change sources.
                Capsule::AddressAssign(entries) => {
                    if let Some(active) = assigned
                        && let Some(ip) = active
                            .iter()
                            .find(|&&ip| !entries.iter().any(|a| a.contains(ip)))
                    {
                        return Err(io::Error::new(
                            io::ErrorKind::AddrNotAvailable,
                            format!("CONNECT-IP revoked address {ip}"),
                        ));
                    }
                }
                _ => {}
            }
        }
    };
    let datagram_input = async {
        let Some(conn) = conn.as_ref().filter(|_| datagrams) else {
            return pending().await;
        };
        loop {
            let data = conn.read_datagram().await.map_err(io::Error::other)?;
            if let Some(packet) = h3::decode(&data) {
                deliver(packet).await?;
            }
        }
    };
    let stats = async {
        let mut interval = tokio::time::interval(Duration::from_secs(60));
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        interval.tick().await;
        loop {
            interval.tick().await;
            report(&stack.counts, &stack.drops, "periodic");
        }
    };
    let result: io::Result<()> = tokio::select! {
        _ = stats => Ok(()),
        result = outbound => result,
        result = stream_input => result,
        result = datagram_input => result,
        _ = driver => Ok(()),
        _ = idle_close => Ok(()),
        _ = &mut stack.done => Ok(()),
    };
    if let Some(conn) = &conn {
        conn.close(0u32.into(), b"MASQUE packet forwarding ended");
    }
    if let Err(error) = result {
        log::debug!("MASQUE packet forwarding ended: {error}");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::masque::http2_tests::setup;

    #[tokio::test]
    async fn h2_stack_enforces_udp_limit() {
        tokio::time::timeout(Duration::from_secs(5), async {
            let (client, peer) = setup(true).await;
            let endpoint = peer.listener.local_addr().unwrap();
            tokio::join!(
                async {
                    let (tunnel, _) = http2::connect(endpoint, &client.config, None, None)
                        .await
                        .unwrap();
                    let stack = start_with_limits(
                        tunnel,
                        client.config.addresses(),
                        1280,
                        TunResourceLimits {
                            max_udp_sessions: Some(1),
                            ..Default::default()
                        },
                    )
                    .unwrap();
                    let _first = stack
                        .connect_udp("192.0.2.2:53".parse().unwrap())
                        .await
                        .unwrap();
                    assert!(
                        stack
                            .connect_udp("192.0.2.3:53".parse().unwrap())
                            .await
                            .is_err()
                    );
                },
                peer.serve(200, async |_| std::future::pending().await)
            );
        })
        .await
        .unwrap();
    }

    #[test]
    fn cancellation_before_first_poll_defers_driver_join() {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .max_blocking_threads(1)
            .build()
            .unwrap()
            .block_on(async {
                // Occupy the blocking pool. Cancellation must complete while the driver is still alive.
                let (release, wait) = tokio::sync::oneshot::channel::<()>();
                let (ready, started) = tokio::sync::oneshot::channel();
                tokio::task::spawn_blocking(move || {
                    ready.send(()).unwrap();
                    let _ = wait.blocking_recv();
                });
                started.await.unwrap();
                let stack = PacketStack::new(
                    vec!["192.0.2.1".parse().unwrap()],
                    1280,
                    false,
                    Default::default(),
                )
                .unwrap();
                let input = stack.input.clone();
                let owner = StackOwner(Some(stack));
                let task = tokio::spawn(async move {
                    std::future::pending::<()>().await;
                    drop(owner);
                });
                task.abort();
                assert!(task.await.unwrap_err().is_cancelled());
                assert!(!input.is_closed());
                release.send(()).unwrap();
                tokio::time::timeout(Duration::from_secs(5), input.closed())
                    .await
                    .unwrap();
            });
    }
}
