use std::{
    io,
    net::{IpAddr, SocketAddr},
    sync::atomic::Ordering,
    time::Duration,
};
use tokio::task::JoinHandle;

use super::{h3, http2};

use crate::{
    async_stream::{AsyncMessageStream, AsyncStream},
    config::tun::TunResourceLimits,
    http2::stream::H2MultiStream,
    ip_stack::{
        driver::{FlowCounts, PacketDrops, PacketStack, StackHandle},
        packet::PacketBuffer,
    },
};

pub(super) enum Tunnel {
    H3(quinn::Connection),
    H2(
        H2MultiStream,
        std::pin::Pin<Box<dyn Future<Output = ()> + Send>>,
    ),
}

pub(super) struct Stack {
    handle: StackHandle,
    conn: Option<quinn::Connection>,
    task: JoinHandle<()>,
}

impl Stack {
    pub(super) fn is_closed(&self) -> bool {
        self.conn
            .as_ref()
            .is_some_and(|c| c.close_reason().is_some())
            || self.task.is_finished()
    }

    pub(super) async fn connect_tcp(
        &self,
        address: SocketAddr,
    ) -> io::Result<Box<dyn AsyncStream>> {
        Ok(Box::new(self.handle.connect(address).await?))
    }

    pub(super) async fn connect_udp(
        &self,
        address: SocketAddr,
    ) -> io::Result<Box<dyn AsyncMessageStream>> {
        Ok(Box::new(self.handle.open_udp(address).await?))
    }
}

impl Drop for Stack {
    fn drop(&mut self) {
        if let Some(conn) = &self.conn {
            conn.close(0u32.into(), b"MASQUE endpoint stopped");
        }
        self.task.abort();
    }
}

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
    // Stream zero and context zero each add one byte to every IP packet.
    match &tunnel {
        Tunnel::H3(conn) => check_capacity(conn, mtu)?,
        Tunnel::H2(..) if usize::from(mtu) > http2::MAX_CAPSULE => {
            return Err(io::Error::other(
                "MASQUE MTU exceeds the HTTP/2 capsule limit",
            ));
        }
        _ => {}
    }
    let stack = PacketStack::new(addresses.to_vec(), mtu, false, limits)?;
    let handle = stack.handle.clone();
    let conn = match &tunnel {
        Tunnel::H3(conn) => Some(conn.clone()),
        Tunnel::H2(..) => None,
    };
    // Guard before spawning so cancellation before the first poll is safe too.
    let mut owner = StackOwner(Some(stack));
    let task = tokio::spawn(crate::network_tasks::inherit(async move {
        let stack = owner.stack();
        match tunnel {
            Tunnel::H3(conn) => {
                forward(stack, Half::H3(&conn), Half::H3(&conn), mtu).await;
                conn.close(0u32.into(), b"MASQUE packet forwarding ended");
            }
            Tunnel::H2(stream, driver) => {
                let (reader, writer) = tokio::io::split(stream);
                tokio::select! {
                    _ = driver => (),
                    _ = forward(stack, Half::H2(reader), Half::H2(writer), mtu) => (),
                }
            }
        }
    }));
    Ok(Stack { handle, conn, task })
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

enum Half<'a, T> {
    H3(&'a quinn::Connection),
    H2(T),
}

async fn forward(
    stack: &mut PacketStack,
    mut reader: Half<'_, tokio::io::ReadHalf<H2MultiStream>>,
    mut writer: Half<'_, tokio::io::WriteHalf<H2MultiStream>>,
    mtu: u16,
) {
    let mut output = stack.output.take().unwrap();
    let outbound = async {
        let mut batch = Vec::with_capacity(32);
        while output.recv_batch(&mut batch, 32).await != 0 {
            for packet in batch.drain(..) {
                match &mut writer {
                    Half::H3(conn) => {
                        if let Err(err) = conn.send_datagram_wait(h3::encode(&packet)).await {
                            // Path MTU discovery may have reduced capacity since setup.
                            check_capacity(conn, mtu)?;
                            return Err(io::Error::other(err));
                        }
                    }
                    Half::H2(stream) => http2::send(stream, &packet).await?,
                }
            }
        }
        Ok(())
    };
    let inbound = async {
        loop {
            let packet = match &mut reader {
                Half::H3(conn) => {
                    let data = conn.read_datagram().await.map_err(io::Error::other)?;
                    let Some(packet) = h3::decode(&data) else {
                        continue;
                    };
                    PacketBuffer::copy_from_slice(packet)
                }
                Half::H2(stream) => http2::receive(stream, mtu.into()).await?,
            };
            if stack.input.send(packet).await.is_err() {
                return Ok(());
            }
            stack.handle.wake.notify();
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
        result = inbound => result,
        _ = &mut stack.done => Ok(()),
    };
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
                    let tunnel = http2::connect(endpoint, &client.config, None, None)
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
