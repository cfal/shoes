use super::{driver::PacketDrops, packet::PacketBuffer, wake::Wake};
use crate::{
    async_stream::*,
    resources::{Budget, BudgetPermit},
};
use parking_lot::Mutex;
use std::{
    collections::VecDeque,
    io,
    net::SocketAddr,
    pin::Pin,
    sync::{Arc, atomic::Ordering},
    task::{Context, Poll, Waker},
};
use tokio::io::ReadBuf;

// Absorb two full WireGuard receive batches without enlarging the writer's burst.
pub(super) const RX_QUEUE_CAPACITY: usize = 128;
const TX_QUEUE_CAPACITY: usize = 8;

pub(crate) struct Datagram {
    pub packet: PacketBuffer,
    _permit: BudgetPermit,
}

pub(crate) struct UdpControl {
    pub local: SocketAddr,
    pub remote: SocketAddr,
    pub incoming: VecDeque<Datagram>,
    pub outgoing: VecDeque<Datagram>,
    pub reader: Option<Waker>,
    pub writer: Option<Waker>,
    pub closed: bool,
    pub budget: Arc<Budget>,
}

impl UdpControl {
    pub fn receive(&mut self, packet: PacketBuffer, drops: &PacketDrops) {
        if self.closed {
            drops.udp_rx_closed.fetch_add(1, Ordering::Relaxed);
            return;
        }
        if self.incoming.len() == RX_QUEUE_CAPACITY {
            drops.udp_rx_full.fetch_add(1, Ordering::Relaxed);
            return;
        }
        let Some(permit) = self.budget.acquire(packet.len()) else {
            drops.udp_rx_budget.fetch_add(1, Ordering::Relaxed);
            return;
        };
        self.incoming.push_back(Datagram {
            packet: packet.into_payload(true),
            _permit: permit,
        });
        if let Some(waker) = self.reader.take() {
            waker.wake();
        }
    }
    pub fn close(&mut self) {
        self.closed = true;
        self.incoming.clear();
        self.outgoing.clear();
        if let Some(waker) = self.reader.take() {
            waker.wake();
        }
        if let Some(waker) = self.writer.take() {
            waker.wake();
        }
    }
}

pub(crate) struct UdpConnection {
    pub control: Arc<Mutex<UdpControl>>,
    pub wake: Wake,
    pub mtu: usize,
    pub drops: Arc<PacketDrops>,
}

impl Drop for UdpConnection {
    fn drop(&mut self) {
        self.control.lock().close();
        self.wake.notify();
    }
}

impl AsyncReadMessage for UdpConnection {
    fn read_message_eof_on_empty(&self) -> bool {
        false
    }
    fn poll_read_message(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let mut control = self.control.lock();
        if let Some(datagram) = control.incoming.pop_front() {
            if buf.remaining() < datagram.packet.len() {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "UDP receive buffer too small",
                )));
            }
            buf.put_slice(&datagram.packet);
            return Poll::Ready(Ok(()));
        }
        if control.closed {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        control.reader = Some(cx.waker().clone());
        Poll::Pending
    }
}
impl AsyncWriteMessage for UdpConnection {
    fn poll_write_message(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<()>> {
        let mut control = self.control.lock();
        if control.closed {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        let overhead = if control.local.is_ipv4() { 28 } else { 48 };
        if data.len() > self.mtu - overhead {
            self.drops.mtu_exceeded.fetch_add(1, Ordering::Relaxed);
            return Poll::Ready(Ok(()));
        }
        if control.outgoing.len() == TX_QUEUE_CAPACITY {
            control.writer = Some(cx.waker().clone());
            return Poll::Pending;
        }
        let Some(permit) = control.budget.acquire(data.len() + overhead) else {
            self.drops.udp_tx_budget.fetch_add(1, Ordering::Relaxed);
            return Poll::Ready(Ok(()));
        };
        let packet =
            crate::tun::udp_handler::build_udp_packet(data, control.local, control.remote)?;
        control.outgoing.push_back(Datagram {
            packet: packet.into_payload(true),
            _permit: permit,
        });
        drop(control);
        self.wake.notify();
        Poll::Ready(Ok(()))
    }
}
impl AsyncFlushMessage for UdpConnection {
    fn poll_flush_message(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let mut control = self.control.lock();
        if control.closed {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        if control.outgoing.is_empty() {
            return Poll::Ready(Ok(()));
        }
        control.writer = Some(cx.waker().clone());
        Poll::Pending
    }
}
impl AsyncShutdownMessage for UdpConnection {
    fn poll_shutdown_message(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<()>> {
        std::task::ready!(self.as_mut().poll_flush_message(cx))?;
        self.control.lock().close();
        self.wake.notify();
        Poll::Ready(Ok(()))
    }
}
impl AsyncPing for UdpConnection {}
impl AsyncMessageStream for UdpConnection {
    fn max_message_size(&self) -> Option<usize> {
        let overhead = if self.control.lock().local.is_ipv4() {
            28
        } else {
            48
        };
        Some(self.mtu.saturating_sub(overhead))
    }
}

#[cfg(test)]
include!("udp_contract.rs");
