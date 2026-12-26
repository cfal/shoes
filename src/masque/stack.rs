use std::{
    io,
    net::{IpAddr, SocketAddr},
};
use tokio::task::JoinHandle;

use super::h3;
use crate::{
    async_stream::{AsyncMessageStream, AsyncStream},
    ip_stack::{
        driver::{PacketStack, StackHandle},
        packet::PacketBuffer,
    },
};

pub(super) struct Stack {
    handle: StackHandle,
    conn: quinn::Connection,
    task: JoinHandle<()>,
}

impl Stack {
    pub(super) fn is_closed(&self) -> bool {
        self.conn.close_reason().is_some() || self.task.is_finished()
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
        self.conn.close(0u32.into(), b"MASQUE endpoint stopped");
        self.task.abort();
    }
}

pub(super) fn start(
    conn: quinn::Connection,
    addresses: &[IpAddr],
    mtu: usize,
) -> io::Result<Stack> {
    let mtu = u16::try_from(mtu).map_err(|_| io::Error::other("invalid MASQUE MTU"))?;
    // Stream zero and context zero each add one byte to every IP packet.
    if conn.max_datagram_size().unwrap_or_default() < usize::from(mtu) + 2 {
        return Err(io::Error::other(
            "QUIC datagram capacity is below the configured MASQUE MTU",
        ));
    }
    let mut stack = PacketStack::new(addresses.to_vec(), mtu, false, Default::default())?;
    let handle = stack.handle.clone();
    let mut output = stack.output.take().unwrap();
    let tunnel = conn.clone();
    let task = tokio::spawn(crate::network_tasks::inherit(async move {
        let outbound = async {
            let mut batch = Vec::with_capacity(32);
            while output.recv_batch(&mut batch, 32).await != 0 {
                for packet in batch.drain(..) {
                    if let Err(error) = tunnel.send_datagram_wait(h3::encode(&packet)).await {
                        log::debug!("MASQUE datagram send failed: {error}");
                        return;
                    }
                }
            }
        };
        let inbound = async {
            while let Ok(data) = tunnel.read_datagram().await {
                let Some(packet) = h3::decode(&data) else {
                    continue;
                };
                if stack
                    .input
                    .send(PacketBuffer::copy_from_slice(packet))
                    .await
                    .is_err()
                {
                    return;
                }
                stack.handle.wake.notify();
            }
        };
        tokio::select! {
            _ = outbound => (),
            _ = inbound => (),
            _ = &mut stack.done => (),
        }
        tunnel.close(0u32.into(), b"MASQUE packet forwarding ended");
    }));
    Ok(Stack { handle, conn, task })
}
