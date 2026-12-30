//! Quinn uses a dedicated endpoint per WARP connection. Only its receive
//! driver polls the proxy stream, so reads, buffered writes and flushes share
//! one waker even when a proxy needs to read before it can finish a write.
use std::{
    collections::VecDeque,
    fmt,
    io::{self, IoSliceMut},
    net::SocketAddr,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll, Waker, ready},
};

use bytes::Bytes;
use parking_lot::Mutex;
use quinn::{
    AsyncUdpSocket, UdpPoller,
    udp::{RecvMeta, Transmit},
};
use tokio::io::ReadBuf;

use crate::async_stream::AsyncMessageStream;

const QUEUE: usize = 64;

pub(super) struct Socket {
    remote: SocketAddr,
    limit: usize,
    state: Mutex<State>,
}

struct State {
    stream: Box<dyn AsyncMessageStream>,
    scratch: Box<[u8]>,
    pending: VecDeque<Bytes>,
    flush: bool,
    reader: Option<Waker>,
    writer: Option<Waker>,
}

impl Socket {
    pub(super) fn new(
        remote: SocketAddr,
        stream: Box<dyn AsyncMessageStream>,
        outer: u16,
    ) -> io::Result<Self> {
        let limit = usize::from(outer);
        if let Some(max) = stream.max_message_size()
            && max < limit
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("MASQUE needs {limit}-byte UDP packets, carrier supports {max}"),
            ));
        }
        Ok(Self {
            limit,
            remote,
            state: Mutex::new(State {
                stream,
                scratch: vec![0; 65535].into(),
                pending: VecDeque::new(),
                flush: true,
                reader: None,
                writer: None,
            }),
        })
    }
}

impl fmt::Debug for Socket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("MasqueCarrier").field(&self.remote).finish()
    }
}

impl State {
    fn poll_send(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        loop {
            if self.flush {
                ready!(Pin::new(&mut *self.stream).poll_flush_message(cx))?;
                self.flush = false;
            }
            let Some(packet) = self.pending.front() else {
                self.reader = Some(cx.waker().clone());
                return Poll::Ready(Ok(()));
            };
            ready!(Pin::new(&mut *self.stream).poll_write_message(cx, packet))?;
            self.pending.pop_front();
            self.flush = true;
            if let Some(writer) = self.writer.take() {
                writer.wake();
            }
        }
    }
}

// Quinn ignores UDP connection resets and immediately polls again. A reset on
// a proxy stream is terminal, so forwarding it unchanged could spin forever.
fn carrier_error(err: io::Error) -> io::Error {
    if err.kind() == io::ErrorKind::ConnectionReset {
        io::Error::other(err)
    } else {
        err
    }
}

impl AsyncUdpSocket for Socket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        Box::pin(Writer(self))
    }

    fn try_send(&self, packet: &Transmit<'_>) -> io::Result<()> {
        if packet.destination != self.remote || packet.segment_size.is_some() {
            return Err(io::Error::other(
                "unexpected MASQUE carrier destination or segmentation",
            ));
        }
        let mut state = self.state.lock();
        if packet.contents.len() > self.limit {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "oversized MASQUE carrier packet",
            ));
        }
        if state.pending.len() >= QUEUE {
            return Err(io::ErrorKind::WouldBlock.into());
        }
        state
            .pending
            .push_back(Bytes::copy_from_slice(packet.contents));
        if let Some(reader) = state.reader.take() {
            reader.wake();
        }
        Ok(())
    }

    fn poll_recv(
        &self,
        cx: &mut Context<'_>,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        let mut state = self.state.lock();
        if let Poll::Ready(result) = state.poll_send(cx) {
            result.map_err(carrier_error)?;
        }
        // Peers may probe above our advertised limit. A UDP socket would truncate
        // that packet, but an error here would end the whole QUIC connection.
        let State {
            stream, scratch, ..
        } = &mut *state;
        let mut dropped = 0;
        let len = loop {
            let mut buf = ReadBuf::new(scratch);
            ready!(Pin::new(&mut **stream).poll_read_message(cx, &mut buf))
                .map_err(carrier_error)?;
            let packet = buf.filled();
            if packet.is_empty() && stream.read_message_eof_on_empty() {
                return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
            }
            if packet.len() <= bufs[0].len() {
                bufs[0][..packet.len()].copy_from_slice(packet);
                break packet.len();
            }
            // Release the shared send lock even if the carrier is continuously readable.
            dropped += 1;
            if dropped == 32 {
                cx.waker().wake_by_ref();
                return Poll::Pending;
            }
        };
        meta[0] = RecvMeta {
            addr: self.remote,
            len,
            stride: len.max(1),
            ecn: None,
            dst_ip: None,
        };
        Poll::Ready(Ok(1))
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        Ok(if self.remote.is_ipv4() {
            ([0; 4], 0).into()
        } else {
            ([0; 16], 0).into()
        })
    }
}

#[derive(Debug)]
struct Writer(Arc<Socket>);

impl UdpPoller for Writer {
    fn poll_writable(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let mut state = self.0.state.lock();
        if state.pending.len() < QUEUE {
            Poll::Ready(Ok(()))
        } else {
            // This endpoint has a single connection and never rebinds.
            state.writer = Some(cx.waker().clone());
            Poll::Pending
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{stream_contract::cancel, vless::VlessMessageStream};
    use std::{future::poll_fn, time::Duration};
    use tokio::io::AsyncReadExt;

    #[tokio::test]
    async fn queue_backpressure_cancellation_and_eof() {
        tokio::time::timeout(Duration::from_secs(3), async {
            let (io, mut peer) = tokio::io::duplex(1);
            let remote = "127.0.0.1:443".parse().unwrap();
            let socket =
                Arc::new(Socket::new(remote, Box::new(VlessMessageStream::new(io)), 1350).unwrap());
            let mut writer = socket.clone().create_io_poller();
            let read = || {
                poll_fn(|cx| {
                    socket.poll_recv(
                        cx,
                        &mut [IoSliceMut::new(&mut [0; 1350])],
                        &mut [RecvMeta::default()],
                    )
                })
            };
            let reader = cancel(read());
            let packet = Transmit {
                destination: remote,
                contents: b"x",
                segment_size: None,
                ecn: None,
                src_ip: None,
            };
            assert_eq!(
                socket
                    .try_send(&Transmit {
                        contents: &[0; 1351],
                        ..packet
                    })
                    .unwrap_err()
                    .kind(),
                io::ErrorKind::InvalidInput
            );
            for _ in 0..QUEUE {
                socket.try_send(&packet).unwrap();
            }
            reader.wait().await;
            assert_eq!(
                socket.try_send(&packet).unwrap_err().kind(),
                io::ErrorKind::WouldBlock
            );
            let _old_waiter = cancel(poll_fn(|cx| writer.as_mut().poll_writable(cx)));
            let waiter = cancel(poll_fn(|cx| writer.as_mut().poll_writable(cx)));
            let blocked = cancel(read());
            waiter.wait().await;
            assert_eq!(peer.read_u8().await.unwrap(), 0);
            blocked.wait().await;
            let (result, ()) = tokio::join!(read(), async move {
                assert_eq!(peer.read_u16().await.unwrap(), 0x0178);
                for _ in 1..QUEUE {
                    assert_eq!(peer.read_u16().await.unwrap(), 1);
                    assert_eq!(peer.read_u8().await.unwrap(), b'x');
                }
            });
            assert_eq!(result.unwrap_err().kind(), io::ErrorKind::UnexpectedEof);
            assert_ne!(
                carrier_error(io::ErrorKind::ConnectionReset.into()).kind(),
                io::ErrorKind::ConnectionReset
            );
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn oversized_burst_yields_before_delivering_next_packet() {
        use tokio::io::AsyncWriteExt;
        let (io, mut peer) = tokio::io::duplex(65536);
        let remote = "127.0.0.1:443".parse().unwrap();
        let socket = Socket::new(remote, Box::new(VlessMessageStream::new(io)), 1200).unwrap();
        for len in std::iter::repeat_n(1400u16, 33).chain([3]) {
            peer.write_u16(len).await.unwrap();
            peer.write_all(&vec![7; len.into()]).await.unwrap();
        }
        let mut data = [0; 1200];
        let mut meta = [RecvMeta::default()];
        let mut cx = Context::from_waker(std::task::Waker::noop());
        assert!(
            socket
                .poll_recv(&mut cx, &mut [IoSliceMut::new(&mut data)], &mut meta)
                .is_pending()
        );
        let count =
            poll_fn(|cx| socket.poll_recv(cx, &mut [IoSliceMut::new(&mut data)], &mut meta))
                .await
                .unwrap();
        assert_eq!((count, meta[0].len, &data[..3]), (1, 3, &[7; 3][..]));
    }

    #[tokio::test]
    async fn reject_carrier_with_insufficient_payload_capacity() {
        let stack = crate::ip_stack::driver::PacketStack::new(
            vec!["192.0.2.1".parse().unwrap()],
            1280,
            false,
            Default::default(),
        )
        .unwrap();
        let remote = "192.0.2.2:443".parse().unwrap();
        let stream = stack.handle.open_udp(remote).await.unwrap();
        assert_eq!(stream.max_message_size(), Some(1252));
        assert!(Socket::new(remote, Box::new(stream), 1350).is_err());
    }
}
