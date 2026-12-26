use std::future::poll_fn;
use std::io::{self, ErrorKind};
use std::pin::Pin;
use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};
use std::task::{Context, Poll};
use std::time::Duration;

use shoes_test_support::HANG_LIMIT;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};

use crate::async_stream::test_streams::FlushGatedStream;
use crate::async_stream::{AsyncMessageStream, AsyncPing, AsyncShutdownMessageExt, AsyncStream};

pub(crate) struct Script {
    io: FlushGatedStream,
    pending: bool,
    zero: u8,
    closed: bool,
    read_limit: Arc<AtomicUsize>,
    short_writes: usize,
}

pub(crate) fn pair() -> (Script, Script) {
    let (a, b) = tokio::io::duplex(256 * 1024);
    let wrap = |io| Script {
        io: FlushGatedStream::new(io),
        pending: false,
        zero: 0,
        closed: false,
        read_limit: Arc::new(AtomicUsize::new(usize::MAX)),
        short_writes: 4096,
    };
    (wrap(a), wrap(b))
}

impl Script {
    pub(crate) fn cut_after_next_byte(&self) -> impl FnOnce() + use<> {
        let limit = self.read_limit.clone();
        move || limit.store(1, Ordering::Relaxed)
    }
    pub(crate) fn write_zero(mut self) -> Self {
        self.zero = 1;
        self
    }
}

impl AsyncPing for Script {}
impl AsyncStream for Script {}

impl AsyncRead for Script {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.read_limit.load(Ordering::Relaxed) == 0 {
            return Poll::Ready(Ok(()));
        }
        let mut byte = [0];
        let mut one = ReadBuf::new(&mut byte[..buf.remaining().min(1)]);
        std::task::ready!(Pin::new(&mut self.io).poll_read(cx, &mut one))?;
        self.read_limit
            .fetch_sub(one.filled().len(), Ordering::Relaxed);
        buf.put_slice(one.filled());
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for Script {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.closed {
            return Poll::Ready(Err(ErrorKind::BrokenPipe.into()));
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if self.zero > 0 {
            // Bounds synchronous retry loops that cannot yield to the timeout.
            assert!(self.zero < 4, "spinning on zero writes");
            self.zero += 1;
            return Poll::Ready(Ok(0));
        }
        if std::mem::take(&mut self.pending) {
            cx.waker().wake_by_ref();
            return Poll::Pending;
        }
        // Keeps maximum-size packet checks independent of scheduler throughput.
        let len = if self.short_writes > 0 {
            self.short_writes -= 1;
            1
        } else if buf.len() < 1024 {
            1
        } else {
            1024
        };
        let n = std::task::ready!(Pin::new(&mut self.io).poll_write(cx, &buf[..len]))?;
        self.pending = true;
        Poll::Ready(Ok(n))
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.closed = true;
        Pin::new(&mut self.io).poll_shutdown(cx)
    }
}

pub(crate) async fn bounded(f: impl Future<Output = io::Result<()>>) {
    tokio::time::timeout(HANG_LIMIT, f)
        .await
        .expect("stream stalled")
        .unwrap()
}

#[derive(Default)]
pub(crate) struct Wake(tokio::sync::Notify);

impl Wake {
    pub(crate) async fn wait(&self) {
        self.0.notified().await;
    }
}

// Keeps an independent waker alive after the pending operation is dropped.
pub(crate) fn cancel(operation: impl Future) -> Arc<Wake> {
    let signal = Arc::new(Wake::default());
    let waker = signal.clone().into();
    let mut operation = std::pin::pin!(operation);
    assert!(
        operation
            .as_mut()
            .poll(&mut Context::from_waker(&waker))
            .is_pending()
    );
    signal
}

impl std::task::Wake for Wake {
    fn wake(self: Arc<Self>) {
        self.0.notify_one();
    }
}

pub(crate) async fn delivered(
    mut tx: impl AsyncStream,
    mut rx: impl AsyncStream,
    close: Close,
) -> io::Result<()> {
    assert_eq!(tx.write(&[]).await?, 0);
    let reader = cancel(rx.read(&mut [0]));
    let mut expected = Vec::new();
    // Fills even buffered writers until a write can be cancelled.
    let mut blocked = false;
    for block in 0..128 {
        let data: [u8; 1024] = std::array::from_fn(|i| (block + i) as u8);
        let signal = Arc::new(Wake::default());
        let waker = signal.clone().into();
        let result = Pin::new(&mut tx).poll_write(&mut Context::from_waker(&waker), &data);
        match result {
            Poll::Pending => {
                signal.wait().await;
                blocked = true;
                break;
            }
            Poll::Ready(n) => {
                let n = n?;
                assert!(n > 0);
                expected.extend_from_slice(&data[..n]);
            }
        }
    }
    assert!(blocked, "writer never blocked");
    tx.write_all(b"retry").await?;
    expected.extend_from_slice(b"retry");
    tx.flush().await?;
    reader.wait().await;
    let mut actual = vec![0; expected.len()];
    rx.read_exact(&mut actual).await?;
    assert_eq!(actual, expected);
    tx.write_all(b"tail").await?;
    tx.shutdown().await?;
    actual.clear();
    rx.read_to_end(&mut actual).await?;
    assert_eq!(actual, b"tail");
    assert_eq!(rx.read(&mut [0]).await?, 0);
    if !matches!(close, Close::Deferred | Close::DeferredTruncatedHeader) {
        assert!(tx.write(b"x").await.is_err());
    } else {
        assert_eq!(tx.write(b"x").await?, 1);
        assert!(tx.flush().await.is_err());
    }
    Ok(())
}

pub(crate) async fn bytes<A: AsyncStream, B: AsyncStream>(make: impl Fn(Script, Script) -> (A, B)) {
    byte_cases(make, Close::Raw).await
}

#[derive(Clone, Copy)]
pub(crate) enum Close {
    // Passthrough adapters have no frame boundary.
    Raw,
    // The VLESS header is only present in the response direction.
    Response,
    TruncatedHeader,
    // Records the loss of incomplete headers at EOF as a known failure.
    DiscardedHeader,
    // ShadowTLS reports late writes at flush and discards incomplete headers.
    Deferred,
    // VMess reports late writes at flush and rejects incomplete headers.
    DeferredTruncatedHeader,
}
pub(crate) async fn byte_cases<A: AsyncStream, B: AsyncStream>(
    make: impl Fn(Script, Script) -> (A, B),
    close: Close,
) {
    bounded(async {
        let (a, b) = pair();
        let (tx, rx) = make(a, b);
        delivered(tx, rx, close).await?;
        if !matches!(close, Close::Response) {
            let (a, b) = pair();
            let (rx, tx) = make(a, b);
            delivered(tx, rx, close).await?;
        }
        if !matches!(close, Close::Raw | Close::Response) {
            let (a, b) = pair();
            b.read_limit.store(1, Ordering::Relaxed);
            let (mut writer, mut reader) = make(a, b);
            writer.write_all(b"truncated").await?;
            writer.flush().await?;
            let result = reader.read(&mut [0]).await;
            match close {
                Close::TruncatedHeader | Close::DeferredTruncatedHeader => {
                    assert_eq!(result.unwrap_err().kind(), ErrorKind::UnexpectedEof)
                }
                Close::DiscardedHeader | Close::Deferred => {
                    assert_eq!(result?, 0);
                    assert_eq!(reader.read(&mut [0]).await?, 0);
                }
                Close::Raw | Close::Response => unreachable!(),
            }
        }
        let (mut a, b) = pair();
        a.zero = 1;
        let (mut tx, _peer) = make(a, b);
        let err = async {
            tx.write_all(b"zero").await?;
            tx.flush().await
        }
        .await
        .unwrap_err();
        assert!(
            matches!(err.kind(), ErrorKind::WriteZero | ErrorKind::UnexpectedEof),
            "{err}"
        );
        Ok(())
    })
    .await
}

pub(crate) async fn send(s: &mut impl AsyncMessageStream, data: &[u8]) -> io::Result<()> {
    poll_fn(|cx| Pin::new(&mut *s).poll_write_message(cx, data)).await
}

pub(crate) async fn flush(s: &mut impl AsyncMessageStream) -> io::Result<()> {
    poll_fn(|cx| Pin::new(&mut *s).poll_flush_message(cx)).await
}

pub(crate) async fn receive(s: &mut impl AsyncMessageStream) -> io::Result<Vec<u8>> {
    let mut data = vec![0; 65536];
    let mut buf = ReadBuf::new(&mut data);
    poll_fn(|cx| Pin::new(&mut *s).poll_read_message(cx, &mut buf)).await?;
    Ok(buf.filled().to_vec())
}

pub(crate) async fn message_pressure(
    mut tx: impl AsyncMessageStream,
    mut rx: impl AsyncMessageStream,
) -> io::Result<()> {
    let reader = cancel(receive(&mut rx));
    send(&mut tx, b"first").await?;
    cancel(send(&mut tx, b"cancelled")).wait().await;
    send(&mut tx, b"x").await?;
    flush(&mut tx).await?;
    reader.wait().await;
    assert_eq!(receive(&mut rx).await?, b"first");
    assert_eq!(receive(&mut rx).await?, b"x");
    Ok(())
}

pub(crate) async fn message_faults<M: AsyncMessageStream>(
    make: impl Fn(Script) -> M,
    zero: ErrorKind,
    truncated: Option<ErrorKind>,
) -> io::Result<()> {
    let (mut a, _peer) = pair();
    a.zero = 1;
    let mut tx = make(a);
    send(&mut tx, b"zero").await?;
    assert_eq!(flush(&mut tx).await.unwrap_err().kind(), zero);
    let (a, b) = pair();
    b.read_limit.store(1, Ordering::Relaxed);
    let (mut tx, mut rx) = (make(a), make(b));
    send(&mut tx, b"truncated").await?;
    flush(&mut tx).await?;
    let result = receive(&mut rx).await;
    if let Some(kind) = truncated {
        assert_eq!(result.unwrap_err().kind(), kind);
    } else {
        // Known failure: a partial encrypted header is treated as clean EOF.
        assert!(result?.is_empty());
        assert!(receive(&mut rx).await?.is_empty());
    }
    Ok(())
}

pub(crate) async fn messages<M: AsyncMessageStream>(make: impl Fn(Script) -> M, max: usize) {
    bounded(async {
        let (a, b) = pair();
        let (mut tx, mut rx) = (make(a), make(b));
        message_pressure(&mut tx, &mut rx).await?;
        send(&mut tx, &[]).await?;
        let large = vec![5; max];
        send(&mut tx, &large).await?;
        flush(&mut tx).await?;
        assert!(receive(&mut rx).await?.is_empty());
        assert_eq!(receive(&mut rx).await?, large);
        assert_eq!(
            send(&mut tx, &vec![0; max + 1]).await.unwrap_err().kind(),
            ErrorKind::InvalidInput
        );
        send(&mut tx, b"tail").await?;
        tx.shutdown_message().await?;
        assert_eq!(receive(&mut rx).await?, b"tail");
        for _ in 0..2 {
            assert!(receive(&mut rx).await?.is_empty())
        }
        // Known failure: length-prefixed writers only reject late messages on flush.
        send(&mut tx, b"late").await?;
        assert_eq!(
            flush(&mut tx).await.unwrap_err().kind(),
            ErrorKind::BrokenPipe
        );
        message_faults(make, ErrorKind::WriteZero, Some(ErrorKind::UnexpectedEof)).await?;
        Ok(())
    })
    .await
}

macro_rules! contract {
    ($name:ident,$test:expr $(,)?) => {
        #[cfg(test)]
        #[tokio::test]
        async fn $name() {
            $test.await
        }
    };
}
pub(crate) use contract;

async fn session_inner(
    mut tx: impl AsyncStream,
    mut rx: impl AsyncStream,
    require_read_wake: bool,
) -> io::Result<()> {
    assert_eq!(tx.write(&[]).await?, 0);
    let reader = cancel(rx.read(&mut [0]));
    tx.write_all(b"first").await?;
    tx.flush().await?;
    if require_read_wake {
        reader.wait().await;
    }
    let mut first = [0; 5];
    rx.read_exact(&mut first).await?;
    assert_eq!(&first, b"first");
    tx.write_all(b"last").await?;
    tx.shutdown().await?;
    let mut rest = Vec::new();
    rx.read_to_end(&mut rest).await?;
    assert_eq!(rest, b"last");
    assert_eq!(rx.read(&mut [0]).await?, 0);
    assert!(tx.write(b"x").await.is_err());
    Ok(())
}

// Native transports retain their own read readiness and wake ordering.
pub(crate) async fn session(tx: impl AsyncStream, rx: impl AsyncStream) -> io::Result<()> {
    session_inner(tx, rx, false).await
}

pub(crate) async fn controlled_session(
    tx: impl AsyncStream,
    rx: impl AsyncStream,
) -> io::Result<()> {
    session_inner(tx, rx, true).await
}

// The reader must return the single byte of stream credit before a retry can wake.
pub(crate) async fn credit_limited(
    mut tx: impl AsyncStream,
    mut rx: impl AsyncStream,
) -> io::Result<()> {
    assert_eq!(tx.write(&[]).await?, 0);
    let reader = cancel(rx.read(&mut [0]));
    assert_eq!(tx.write(b"abc").await?, 1);
    let blocked = cancel(tx.write(b"cancelled"));
    reader.wait().await;
    assert_eq!(rx.read_u8().await?, b'a');
    blocked.wait().await;
    assert_eq!(tx.write(b"x").await?, 1);
    tx.flush().await?;
    assert_eq!(rx.read_u8().await?, b'x');
    channel(tx, rx).await;
    Ok(())
}

pub(crate) async fn exchange(
    mut left: impl AsyncStream,
    mut right: impl AsyncStream,
) -> io::Result<()> {
    session(&mut left, &mut right).await?;
    session(right, left).await
}

pub(crate) async fn h2_pair<S: AsyncStream>(
    make: fn(h2::SendStream<bytes::Bytes>, h2::RecvStream) -> S,
) {
    bounded(async {
        let (a, b) = pair();
        let (client, driver) = h2::client::handshake(a).await.unwrap();
        let client_task = tokio::spawn(driver);
        let mut server = h2::server::Builder::new()
            .initial_window_size(1)
            .handshake::<_, bytes::Bytes>(b)
            .await
            .unwrap();
        let mut client = client.ready().await.unwrap();
        let (response, send) = client.send_request(http::Request::new(()), false).unwrap();
        let (req, mut respond) = server.accept().await.unwrap().unwrap();
        let reply = respond
            .send_response(http::Response::new(()), false)
            .unwrap();
        let server_task = tokio::spawn(async move { while server.accept().await.is_some() {} });
        let recv = response.await.unwrap().into_body();
        credit_limited(make(send, recv), make(reply, req.into_body())).await?;
        server_task.abort();
        client_task.abort();
        Ok(())
    })
    .await
}

// UDP has atomic datagrams, no peer EOF and a no-op shutdown.
pub(crate) async fn udp<M: AsyncMessageStream>(
    make: impl AsyncFn(tokio::net::UdpSocket, std::net::SocketAddr) -> M,
) {
    bounded(async {
        let a = tokio::net::UdpSocket::bind("127.0.0.1:0").await?;
        let b = tokio::net::UdpSocket::bind("127.0.0.1:0").await?;
        let local = a.local_addr()?;
        let mut tx = make(a, b.local_addr()?).await;
        let mut rx = make(b, local).await;
        assert!(!tx.read_message_eof_on_empty());
        cancel(receive(&mut tx));
        assert!(send(&mut tx, &vec![1; 65508]).await.is_err());
        for data in [vec![], vec![42; 65507], b"next".to_vec()] {
            send(&mut tx, &data).await?;
            flush(&mut tx).await?;
            assert_eq!(receive(&mut rx).await?, data);
            send(&mut rx, &data).await?;
            flush(&mut rx).await?;
            assert_eq!(receive(&mut tx).await?, data);
        }
        tx.shutdown_message().await?;
        send(&mut tx, b"late").await?;
        assert_eq!(receive(&mut rx).await?, b"late");
        Ok(())
    })
    .await
}

pub(crate) async fn quic<S: AsyncStream>(
    prefix: &[u8],
    wrap: impl Fn(crate::quic_stream::QuicStream) -> S,
) {
    bounded(async {
        let (server, client) = crate::quic_endpoint::test_endpoints();
        let (a, b) = tokio::join!(
            client.connect(server.local_addr()?, "localhost").unwrap(),
            async { server.accept().await.unwrap().await }
        );
        let (a, b) = (a.unwrap(), b.unwrap());
        let (mut send, recv) = a.open_bi().await.unwrap();
        // QUIC publishes a bidirectional stream on its first nonempty write.
        send.write_all(b"!").await.unwrap();
        let (reply, mut peer) = b.accept_bi().await.unwrap();
        peer.read_exact(&mut [0]).await.unwrap();
        let mut a = wrap(crate::quic_stream::QuicStream::from(send, recv));
        let mut b = wrap(crate::quic_stream::QuicStream::from(reply, peer));
        for &byte in prefix {
            assert_eq!(a.read_u8().await?, byte);
            assert_eq!(b.read_u8().await?, byte);
        }
        exchange(a, b).await
    })
    .await
}

pub(crate) async fn channel(mut tx: impl AsyncStream, mut rx: impl AsyncStream) {
    bounded(async {
        // Flush barriers in channel transports need a concurrent consumer.
        let (consumed, first) = tokio::sync::oneshot::channel();
        let writer = async {
            assert_eq!(tx.write(&[]).await?, 0);
            tx.write_all(b"first").await?;
            tx.flush().await?;
            first.await.unwrap();
            tx.write_all(b"last").await?;
            tx.shutdown().await?;
            assert!(tx.write(b"x").await.is_err());
            Ok::<_, io::Error>(())
        };
        let reader = async {
            let mut prefix = [0; 5];
            rx.read_exact(&mut prefix).await?;
            assert_eq!(&prefix, b"first");
            consumed.send(()).unwrap();
            let mut data = Vec::new();
            rx.read_to_end(&mut data).await?;
            assert_eq!(data, b"last");
            assert_eq!(rx.read(&mut [0]).await?, 0);
            Ok::<_, io::Error>(())
        };
        tokio::try_join!(writer, reader)?;
        Ok(())
    })
    .await
}

pub(crate) async fn packets(
    mut tx: impl AsyncMessageStream,
    mut rx: impl AsyncMessageStream,
    max: usize,
    drop_oversize: bool,
) -> io::Result<()> {
    cancel(receive(&mut rx));
    let invalid = send(&mut tx, &vec![0; max + 1]).await;
    if drop_oversize {
        invalid?
    } else {
        assert_eq!(invalid.unwrap_err().kind(), ErrorKind::InvalidInput)
    }
    for packet in [vec![17; max], b"after".to_vec()] {
        send(&mut tx, &packet).await?;
        flush(&mut tx).await?;
        assert_eq!(receive(&mut rx).await?, packet);
    }
    Ok(())
}

pub(crate) async fn dns(
    mut tcp: impl AsyncStream,
    mut udp: impl AsyncMessageStream,
) -> io::Result<()> {
    // A zero-question request generates a local FORMERR and closes the UDP exchange.
    let query = [0u8; 12];
    cancel(receive(&mut udp));
    assert_eq!(
        send(&mut udp, &vec![0; 65536]).await.unwrap_err().kind(),
        ErrorKind::InvalidInput
    );
    send(&mut udp, &vec![0; 65535]).await?;
    let blocked = cancel(send(&mut udp, b"cancel"));
    cancel(receive(&mut udp));
    blocked.wait().await;
    send(&mut udp, &query).await?;
    flush(&mut udp).await?;
    let reply = receive(&mut udp).await?;
    assert_eq!(reply[3] & 15, 1);
    udp.shutdown_message().await?;
    assert!(send(&mut udp, &query).await.is_err());
    assert_eq!(tcp.write(&[]).await?, 0);
    tcp.write_u16(12).await?;
    for byte in query {
        tcp.write_u8(byte).await?
    }
    tcp.flush().await?;
    let mut response = vec![0; tcp.read_u16().await? as usize];
    tcp.read_exact(&mut response).await?;
    assert_eq!(response, reply);
    tcp.write_u16(12).await?;
    tcp.write_u8(0).await?;
    tcp.shutdown().await?;
    for _ in 0..2 {
        assert_eq!(tcp.read(&mut [0]).await?, 0)
    }
    assert!(tcp.write(b"x").await.is_err());
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    struct MissingReadWake {
        inner: Script,
        pending: bool,
    }

    impl AsyncPing for MissingReadWake {}

    impl AsyncStream for MissingReadWake {}

    impl AsyncRead for MissingReadWake {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            if std::mem::take(&mut self.pending) {
                return Poll::Pending;
            }
            Pin::new(&mut self.inner).poll_read(cx, buf)
        }
    }

    impl AsyncWrite for MissingReadWake {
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

    #[tokio::test(start_paused = true)]
    async fn pending_reader_without_wake_is_detected() {
        for controlled in [false, true] {
            let (tx, inner) = pair();
            let rx = MissingReadWake {
                inner,
                pending: true,
            };
            let result = if controlled {
                tokio::time::timeout(Duration::from_secs(1), controlled_session(tx, rx)).await
            } else {
                tokio::time::timeout(Duration::from_secs(1), delivered(tx, rx, Close::Raw)).await
            };
            assert!(result.is_err(), "pending reader was not required to wake");
        }
    }
}
