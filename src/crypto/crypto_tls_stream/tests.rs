use super::*;
use futures::task::noop_waker_ref;
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicUsize, Ordering},
};
use std::task::{Wake, Waker};

const BACKPRESSURE_PAYLOAD: [u8; 16 * 1024] = [7; 16 * 1024];

#[derive(Default)]
struct WriteReadiness {
    allowance: usize,
    waker: Option<Waker>,
    input: Vec<u8>,
    output: Vec<u8>,
    write_polls: usize,
    flush_polls: usize,
    flush_blocked: bool,
    shutdown_blocked: bool,
}

struct SingleWriteWaiter(Arc<Mutex<WriteReadiness>>);

impl AsyncRead for SingleWriteWaiter {
    fn poll_read(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let mut state = self.0.lock().unwrap();
        if state.input.is_empty() {
            return Poll::Pending;
        }
        let n = buf.remaining().min(state.input.len());
        buf.put_slice(&state.input[..n]);
        state.input.drain(..n);
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for SingleWriteWaiter {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let mut state = self.0.lock().unwrap();
        state.write_polls += 1;
        if state.allowance == 0 {
            state.waker = Some(cx.waker().clone());
            return Poll::Pending;
        }
        let n = state.allowance.min(buf.len());
        state.allowance -= n;
        state.output.extend_from_slice(&buf[..n]);
        Poll::Ready(Ok(n))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let mut state = self.0.lock().unwrap();
        state.flush_polls += 1;
        if state.flush_blocked {
            state.waker = Some(cx.waker().clone());
            return Poll::Pending;
        }
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let mut state = self.0.lock().unwrap();
        if state.shutdown_blocked {
            state.waker = Some(cx.waker().clone());
            return Poll::Pending;
        }
        Poll::Ready(Ok(()))
    }
}

impl AsyncPing for SingleWriteWaiter {
    fn supports_ping(&self) -> bool {
        true
    }

    fn poll_write_ping(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<bool>> {
        self.poll_write(cx, b"ping")
            .map(|result| result.map(|_| true))
    }
}

impl AsyncStream for SingleWriteWaiter {}

#[derive(Default)]
struct WakeCount(AtomicUsize);

impl Wake for WakeCount {
    fn wake(self: Arc<Self>) {
        self.0.fetch_add(1, Ordering::Relaxed);
    }
}

#[derive(Clone, Copy, Debug)]
enum WriteOperation {
    Write,
    WriteVectored,
    Flush,
    Shutdown,
    DrainTls,
    Ping,
}

impl WriteOperation {
    fn poll<IO: AsyncStream>(
        self,
        stream: &mut CryptoTlsStream<IO>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<()>> {
        match self {
            Self::Write => Pin::new(stream).poll_write(cx, data).map(|r| r.map(|_| ())),
            Self::WriteVectored => Pin::new(stream)
                .poll_write_vectored(cx, &[io::IoSlice::new(data)])
                .map(|r| r.map(|_| ())),
            Self::Flush => Pin::new(stream).poll_flush(cx),
            Self::Shutdown => Pin::new(stream).poll_shutdown(cx),
            Self::DrainTls => stream.poll_drain_tls(cx),
            Self::Ping => Pin::new(stream).poll_write_ping(cx).map(|r| r.map(|_| ())),
        }
    }
}

fn saturate_tls_output<IO: AsyncStream>(stream: &mut CryptoTlsStream<IO>, cx: &mut Context<'_>) {
    for _ in 0..32 {
        if Pin::new(&mut *stream)
            .poll_write(cx, &BACKPRESSURE_PAYLOAD)
            .is_pending()
        {
            return;
        }
    }
    panic!("TLS output did not reach backpressure");
}

#[test]
fn tls_reads_leave_output_and_writer_readiness_untouched() {
    for reality in [false, true] {
        for output_ready in [false, true] {
            for operation in [
                WriteOperation::Write,
                WriteOperation::WriteVectored,
                WriteOperation::Flush,
                WriteOperation::Shutdown,
                WriteOperation::DrainTls,
            ] {
                let state = Arc::new(Mutex::new(WriteReadiness::default()));
                let io = SingleWriteWaiter(state.clone());
                let (session, mut peer) = if reality {
                    let (client, server) = crate::reality::established_pair();
                    (server, client)
                } else {
                    completed_ordinary_connections()
                };
                let mut stream = CryptoTlsStream::new(io, session, None);
                let writer = Arc::new(WakeCount::default());
                let reader = Arc::new(WakeCount::default());
                let (write_waker, read_waker) = (writer.clone().into(), reader.clone().into());
                let mut write_cx = Context::from_waker(&write_waker);
                let mut read_cx = Context::from_waker(&read_waker);
                saturate_tls_output(&mut stream, &mut write_cx);
                assert!(
                    operation
                        .poll(&mut stream, &mut write_cx, &BACKPRESSURE_PAYLOAD)
                        .is_pending(),
                    "expected {operation:?} to block"
                );
                assert_eq!(writer.0.load(Ordering::Relaxed), 0);
                peer.writer().write_all(b"incoming").unwrap();
                let polls = {
                    let mut state = state.lock().unwrap();
                    peer.write_tls(&mut state.input).unwrap();
                    if output_ready {
                        state.allowance = usize::MAX;
                    }
                    (state.write_polls, state.flush_polls)
                };
                let mut bytes = [0; 8];
                let mut buf = ReadBuf::new(&mut bytes);
                assert!(matches!(
                    Pin::new(&mut stream).poll_read(&mut read_cx, &mut buf),
                    Poll::Ready(Ok(()))
                ));
                assert_eq!(buf.filled(), b"incoming");
                assert!(
                    Pin::new(&mut stream)
                        .poll_read(&mut read_cx, &mut ReadBuf::new(&mut [0]))
                        .is_pending()
                );
                let readiness = {
                    let mut state = state.lock().unwrap();
                    assert_eq!((state.write_polls, state.flush_polls), polls);
                    state.waker.take().unwrap()
                };
                assert_eq!(writer.0.load(Ordering::Relaxed), 0);
                assert!(readiness.will_wake(&write_waker));
                // Cancel the reader; transport readiness must still reach only the writer.
                readiness.wake();
                assert_eq!(writer.0.load(Ordering::Relaxed), 1);
                assert_eq!(reader.0.load(Ordering::Relaxed), 0);
                state.lock().unwrap().allowance = usize::MAX;
                assert!(matches!(
                    Pin::new(&mut stream).poll_flush(&mut write_cx),
                    Poll::Ready(Ok(()))
                ));
            }
        }
    }
}

#[test]
fn masked_tls_reads_leave_output_and_writer_readiness_untouched() {
    use crate::sudoku_mask::{Role, SudokuMaskConfig, SudokuStream};

    for reality in [false, true] {
        for (role, peer_role) in [(Role::Client, Role::Server), (Role::Server, Role::Client)] {
            for output_ready in [false, true] {
                for operation in [
                    WriteOperation::Write,
                    WriteOperation::WriteVectored,
                    WriteOperation::Flush,
                    WriteOperation::Shutdown,
                    WriteOperation::DrainTls,
                    WriteOperation::Ping,
                ] {
                    let state = Arc::new(Mutex::new(WriteReadiness::default()));
                    let config: SudokuMaskConfig<()> =
                        serde_json::from_value(serde_json::json!({"protocol":null})).unwrap();
                    let config = config.prepare().unwrap();
                    let io = SudokuStream::new(
                        Box::new(SingleWriteWaiter(state.clone())),
                        config.clone(),
                        role,
                    );
                    let (session, mut peer) = if reality {
                        let (client, server) = crate::reality::established_pair();
                        (server, client)
                    } else {
                        completed_ordinary_connections()
                    };
                    let mut stream = CryptoTlsStream::new(io, session, None);
                    let writer = Arc::new(WakeCount::default());
                    let reader = Arc::new(WakeCount::default());
                    let (write_waker, read_waker) = (writer.clone().into(), reader.clone().into());
                    let mut write_cx = Context::from_waker(&write_waker);
                    let mut read_cx = Context::from_waker(&read_waker);
                    saturate_tls_output(&mut stream, &mut write_cx);
                    assert!(
                        operation
                            .poll(&mut stream, &mut write_cx, &BACKPRESSURE_PAYLOAD)
                            .is_pending(),
                        "expected {operation:?} to block"
                    );
                    assert_eq!(writer.0.load(Ordering::Relaxed), 0);
                    peer.writer().write_all(b"incoming").unwrap();
                    let mut tls_wire = Vec::new();
                    peer.write_tls(&mut tls_wire).unwrap();
                    let polls = {
                        let mut state = state.lock().unwrap();
                        state.input = mask_wire(config, peer_role, &tls_wire);
                        if output_ready {
                            state.allowance = usize::MAX;
                        }
                        (state.write_polls, state.flush_polls, state.output.len())
                    };
                    let mut bytes = [0; 8];
                    let mut buf = ReadBuf::new(&mut bytes);
                    assert!(matches!(
                        Pin::new(&mut stream).poll_read(&mut read_cx, &mut buf),
                        Poll::Ready(Ok(()))
                    ));
                    assert_eq!(buf.filled(), b"incoming");
                    assert!(
                        Pin::new(&mut stream)
                            .poll_read(&mut read_cx, &mut ReadBuf::new(&mut [0]))
                            .is_pending()
                    );
                    let readiness = {
                        let mut state = state.lock().unwrap();
                        assert_eq!(
                            (state.write_polls, state.flush_polls, state.output.len()),
                            polls
                        );
                        state.waker.take().unwrap()
                    };
                    assert_eq!(writer.0.load(Ordering::Relaxed), 0);
                    assert!(readiness.will_wake(&write_waker));
                    // Reader cancellation cannot consume or replace transport write readiness.
                    readiness.wake();
                    assert_eq!(writer.0.load(Ordering::Relaxed), 1);
                    assert_eq!(reader.0.load(Ordering::Relaxed), 0);
                    state.lock().unwrap().allowance = usize::MAX;
                    assert!(matches!(
                        Pin::new(&mut stream).poll_flush(&mut write_cx),
                        Poll::Ready(Ok(()))
                    ));
                }
            }
        }
    }
}

fn mask_wire(
    config: Arc<crate::sudoku_mask::Prepared>,
    role: crate::sudoku_mask::Role,
    input: &[u8],
) -> Vec<u8> {
    let state = Arc::new(Mutex::new(WriteReadiness {
        allowance: usize::MAX,
        ..Default::default()
    }));
    let mut stream = crate::sudoku_mask::SudokuStream::new(
        Box::new(SingleWriteWaiter(state.clone())),
        config,
        role,
    );
    let mut cx = Context::from_waker(noop_waker_ref());
    assert!(
        matches!(Pin::new(&mut stream).poll_write(&mut cx, input), Poll::Ready(Ok(n)) if n == input.len())
    );
    assert!(matches!(
        Pin::new(&mut stream).poll_flush(&mut cx),
        Poll::Ready(Ok(()))
    ));
    std::mem::take(&mut state.lock().unwrap().output)
}

#[test]
fn split_tls_tasks_keep_raw_and_ping_write_readiness() {
    for raw_read in [false, true] {
        for operation in [
            WriteOperation::Write,
            WriteOperation::WriteVectored,
            WriteOperation::Flush,
            WriteOperation::Shutdown,
            WriteOperation::Ping,
        ] {
            let state = Arc::new(Mutex::new(WriteReadiness::default()));
            let mut stream = CryptoTlsStream::new(
                SingleWriteWaiter(state.clone()),
                completed_reality_connection(),
                Some(TlsDeframer::new()),
            );
            stream.start_raw_write(b"last TLS bytes").unwrap();
            if raw_read {
                stream.start_raw_read().unwrap();
            }
            let writer = Arc::new(WakeCount::default());
            let write_waker = writer.clone().into();
            let mut write_cx = Context::from_waker(&write_waker);
            let mut read_cx = Context::from_waker(noop_waker_ref());
            assert!(
                operation
                    .poll(&mut stream, &mut write_cx, b"raw")
                    .is_pending(),
                "expected {operation:?} to block"
            );
            let polls = {
                let state = state.lock().unwrap();
                (state.write_polls, state.flush_polls)
            };
            assert!(
                Pin::new(&mut stream)
                    .poll_read(&mut read_cx, &mut ReadBuf::new(&mut [0]))
                    .is_pending()
            );
            let readiness = {
                let mut state = state.lock().unwrap();
                assert_eq!((state.write_polls, state.flush_polls), polls);
                state.waker.take().unwrap()
            };
            assert!(readiness.will_wake(&write_waker));
            readiness.wake();
            assert!(writer.0.load(Ordering::Relaxed) > 0);
        }
    }
}

#[test]
fn tls_receive_errors_wake_writers_without_outbound_progress() {
    for masked in [false, true] {
        for session in [
            completed_ordinary_connections().0,
            completed_reality_connection(),
        ] {
            let state = Arc::new(Mutex::new(WriteReadiness::default()));
            let config: crate::sudoku_mask::SudokuMaskConfig<()> =
                serde_json::from_value(serde_json::json!({"protocol":null})).unwrap();
            let config = config.prepare().unwrap();
            let mut io: Box<dyn AsyncStream> = Box::new(SingleWriteWaiter(state.clone()));
            if masked {
                io = Box::new(crate::sudoku_mask::SudokuStream::new(
                    io,
                    config.clone(),
                    crate::sudoku_mask::Role::Client,
                ));
            }
            let mut stream = CryptoTlsStream::new(io, session, None);
            let writer = Arc::new(WakeCount::default());
            let waker = writer.clone().into();
            let mut write_cx = Context::from_waker(&waker);
            let mut read_cx = Context::from_waker(noop_waker_ref());
            saturate_tls_output(&mut stream, &mut write_cx);
            assert_eq!(writer.0.load(Ordering::Relaxed), 0);
            let invalid_record = vec![23, 3, 3, 0, 1, 0];
            state.lock().unwrap().input = if masked {
                mask_wire(config, crate::sudoku_mask::Role::Server, &invalid_record)
            } else {
                invalid_record
            };
            assert!(
                matches!(Pin::new(&mut stream).poll_read(&mut read_cx, &mut ReadBuf::new(&mut [0])),
            Poll::Ready(Err(error)) if error.kind() == io::ErrorKind::InvalidData)
            );
            assert!(writer.0.load(Ordering::Relaxed) > 0);
            assert!(matches!(
                Pin::new(&mut stream).poll_write(&mut write_cx, b"next"),
                Poll::Ready(Err(_))
            ));
            assert_eq!(state.lock().unwrap().allowance, 0);
        }
    }
}

#[test]
fn tls_writer_progress_does_not_wake_itself() {
    for raw in [false, true] {
        let state = Arc::new(Mutex::new(WriteReadiness {
            allowance: usize::MAX,
            ..Default::default()
        }));
        let mut stream = CryptoTlsStream::new(
            SingleWriteWaiter(state),
            completed_ordinary_connections().0,
            None,
        );
        if raw {
            stream.start_raw_write(b"last TLS bytes").unwrap();
        }
        let writer = Arc::new(WakeCount::default());
        let waker = writer.clone().into();
        let mut cx = Context::from_waker(&waker);
        assert!(matches!(
            Pin::new(&mut stream).poll_write(&mut cx, b"data"),
            Poll::Ready(Ok(4))
        ));
        assert!(matches!(
            Pin::new(&mut stream).poll_write_vectored(&mut cx, &[io::IoSlice::new(b"more")]),
            Poll::Ready(Ok(4))
        ));
        assert!(matches!(
            Pin::new(&mut stream).poll_flush(&mut cx),
            Poll::Ready(Ok(()))
        ));
        assert!(matches!(
            Pin::new(&mut stream).poll_shutdown(&mut cx),
            Poll::Ready(Ok(()))
        ));
        assert_eq!(writer.0.load(Ordering::Relaxed), 0);
    }
}

#[test]
fn tls_control_readiness_survives_reader_cancellation() {
    for operation in [WriteOperation::Flush, WriteOperation::Shutdown] {
        let state = Arc::new(Mutex::new(WriteReadiness {
            allowance: usize::MAX,
            flush_blocked: matches!(operation, WriteOperation::Flush),
            shutdown_blocked: matches!(operation, WriteOperation::Shutdown),
            ..Default::default()
        }));
        let mut stream = CryptoTlsStream::new(
            SingleWriteWaiter(state.clone()),
            completed_ordinary_connections().0,
            None,
        );
        let writer = Arc::new(WakeCount::default());
        let waker = writer.clone().into();
        let mut write_cx = Context::from_waker(&waker);
        let mut read_cx = Context::from_waker(noop_waker_ref());
        assert!(matches!(
            Pin::new(&mut stream).poll_write(&mut write_cx, b"data"),
            Poll::Ready(Ok(4))
        ));
        assert!(operation.poll(&mut stream, &mut write_cx, &[]).is_pending());
        let flush_polls = state.lock().unwrap().flush_polls;
        assert!(
            Pin::new(&mut stream)
                .poll_read(&mut read_cx, &mut ReadBuf::new(&mut [0]))
                .is_pending()
        );
        assert_eq!(writer.0.load(Ordering::Relaxed), 0);
        let readiness = {
            let mut state = state.lock().unwrap();
            assert_eq!(state.flush_polls, flush_polls);
            state.flush_blocked = false;
            state.shutdown_blocked = false;
            state.waker.take().unwrap()
        };
        readiness.wake();
        assert!(writer.0.load(Ordering::Relaxed) > 0);
        assert!(matches!(
            operation.poll(&mut stream, &mut write_cx, &[]),
            Poll::Ready(Ok(()))
        ));
    }
}

#[test]
fn raw_flush_retains_prefix_until_transport_flush_completes() {
    let state = Arc::new(Mutex::new(WriteReadiness {
        flush_blocked: true,
        ..Default::default()
    }));
    let mut stream = CryptoTlsStream::new(
        SingleWriteWaiter(state.clone()),
        completed_reality_connection(),
        None,
    );
    let mut cx = Context::from_waker(noop_waker_ref());
    assert!(matches!(
        Pin::new(&mut stream).poll_flush(&mut cx),
        Poll::Ready(Ok(()))
    ));
    assert_eq!(state.lock().unwrap().flush_polls, 0);

    stream.start_raw_write(b"").unwrap();
    assert!(!stream.need_flush);
    assert!(Pin::new(&mut stream).poll_flush(&mut cx).is_pending());
    assert!(stream.raw_write_prefix.as_ref().unwrap().is_empty());
    state.lock().unwrap().flush_blocked = false;
    for expected_polls in [2, 3] {
        assert!(matches!(
            Pin::new(&mut stream).poll_flush(&mut cx),
            Poll::Ready(Ok(()))
        ));
        assert!(stream.raw_write_prefix.is_none());
        assert!(!stream.need_flush);
        assert_eq!(state.lock().unwrap().flush_polls, expected_polls);
    }
}

#[test]
fn key_update_response_precedes_the_next_application_write() {
    use std::io::Read;

    for (drain_first, (session, mut peer)) in [
        (false, completed_ordinary_connections()),
        (false, crate::reality::established_pair()),
        (true, completed_ordinary_connections()),
        (true, crate::reality::established_pair()),
    ] {
        let state = Arc::new(Mutex::new(WriteReadiness {
            allowance: usize::MAX,
            ..Default::default()
        }));
        let mut stream = CryptoTlsStream::new(SingleWriteWaiter(state.clone()), session, None);
        let mut cx = Context::from_waker(noop_waker_ref());
        peer.refresh_traffic_keys().unwrap();
        peer.write_tls(&mut state.lock().unwrap().input).unwrap();
        assert!(
            Pin::new(&mut stream)
                .poll_read(&mut cx, &mut ReadBuf::new(&mut [0]))
                .is_pending()
        );
        peer.writer().write_all(b"new keys").unwrap();
        peer.write_tls(&mut state.lock().unwrap().input).unwrap();
        let mut bytes = [0; 8];
        let mut buf = ReadBuf::new(&mut bytes);
        assert!(matches!(
            Pin::new(&mut stream).poll_read(&mut cx, &mut buf),
            Poll::Ready(Ok(()))
        ));
        assert_eq!(buf.filled(), b"new keys");
        {
            let state = state.lock().unwrap();
            assert_eq!((state.write_polls, state.flush_polls), (0, 0));
        }

        if drain_first {
            state.lock().unwrap().allowance = 0;
            assert!(stream.poll_drain_tls(&mut cx).is_pending());
            assert!(stream.session.wants_write());
            state.lock().unwrap().allowance = usize::MAX;
            assert!(matches!(
                stream.poll_drain_tls(&mut cx),
                Poll::Ready(Ok(()))
            ));
        }

        assert!(matches!(
            Pin::new(&mut stream).poll_write(&mut cx, b"reply"),
            Poll::Ready(Ok(5))
        ));
        assert!(matches!(
            Pin::new(&mut stream).poll_flush(&mut cx),
            Poll::Ready(Ok(()))
        ));
        let mut deframer = TlsDeframer::new();
        deframer.feed(&state.lock().unwrap().output);
        let records = deframer.next_records().unwrap();
        assert_eq!(records.len(), 2);
        peer.feed(&records[0]).unwrap();
        assert_eq!(
            peer.reader().read(&mut [0]).unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
        peer.feed(&records[1]).unwrap();
        let mut reply = [0; 5];
        peer.reader().read_exact(&mut reply).unwrap();
        assert_eq!(&reply, b"reply");
    }
}

#[tokio::test]
async fn vision_prefix_stays_in_one_record_after_peer_key_update() {
    use crate::address::NetLocation;
    use crate::tcp_factory::tcp_client_handler_factory::create_tcp_client_handler;
    use futures::future::poll_fn;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    const UUID: [u8; 16] = [0, 0, 0, 0, 0, 0, 0x40, 0, 0x80, 0, 0, 0, 0, 0, 0, 0];

    tokio::time::timeout(std::time::Duration::from_secs(10), async {
        for size in [32, 8, 21, 27, 28, 47, 48, 64] {
            let hop = NetLocation::from_str("localhost:443", None).unwrap();
            let handler = create_tcp_client_handler(
                crate::config::test_support::from_json(serde_json::json!({
                    "type": "tls", "verify": false, "vision": true,
                    "tls_buffer_size": size,
                    "protocol": {
                        "type": "vless", "udp_enabled": true,
                        "user_id": "00000000-0000-4000-8000-000000000000"
                    }
                }))
                .unwrap(),
                &hop,
                Arc::new(crate::resolver::NativeResolver::new()),
            )
            .unwrap();
            let (_, server) = ordinary_connections();
            let (left, right) = tokio::io::duplex(65536);
            let target = NetLocation::from_str("192.0.2.1:53", None).unwrap();
            let (client, server) = tokio::join!(
                handler.setup_client_udp_bidirectional(Box::new(left), target.into()),
                CryptoTlsStream::handshake(right, server, TlsReadMode::PreserveRecords, &[]),
            );
            let mut client = client.unwrap();
            let mut server = server.unwrap();
            let mut request = [0; 37];
            server.read_exact(&mut request).await.unwrap();
            assert_eq!(request[0], 0);
            assert_eq!(&request[1..17], &UUID);
            assert_eq!(&request[17..], b"\x12\x0a\x10xtls-rprx-vision\x03");

            server.session.refresh_traffic_keys().unwrap();
            server.flush().await.unwrap();
            let mut cx = Context::from_waker(noop_waker_ref());
            assert!(
                Pin::new(&mut *client)
                    .poll_read_message(&mut cx, &mut ReadBuf::new(&mut [0; 1024]))
                    .is_pending()
            );

            poll_fn(|cx| Pin::new(&mut *client).poll_write_message(cx, b"key-update-datagram"))
                .await
                .unwrap();
            poll_fn(|cx| Pin::new(&mut *client).poll_flush_message(cx))
                .await
                .unwrap();
            let mut record = [0; 8192];
            let n = server.read(&mut record).await.unwrap();
            assert!(n >= 21, "buffer {size}: first Vision record has {n} bytes");
            assert!(n <= size.max(21));
            assert_eq!(&record[..16], &UUID);
            assert_eq!(record[16], 0);
        }
    })
    .await
    .unwrap();
}

struct PendingWriteIo;

impl AsyncRead for PendingWriteIo {
    fn poll_read(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        _buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Poll::Pending
    }
}

impl AsyncWrite for PendingWriteIo {
    fn poll_write(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        _buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Poll::Pending
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

impl AsyncPing for PendingWriteIo {
    fn supports_ping(&self) -> bool {
        false
    }

    fn poll_write_ping(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<bool>> {
        Poll::Ready(Ok(false))
    }
}

impl AsyncStream for PendingWriteIo {}

struct ZeroWriteIo;

impl AsyncRead for ZeroWriteIo {
    fn poll_read(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        _buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Poll::Pending
    }
}

impl AsyncWrite for ZeroWriteIo {
    fn poll_write(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        _buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Poll::Ready(Ok(0))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

impl AsyncPing for ZeroWriteIo {
    fn supports_ping(&self) -> bool {
        false
    }

    fn poll_write_ping(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<bool>> {
        Poll::Ready(Ok(false))
    }
}

impl AsyncStream for ZeroWriteIo {}

fn completed_reality_connection() -> TlsConnection {
    crate::reality::established_pair().1
}

#[tokio::test]
async fn reality_certificate_errors_match_across_read_modes() {
    use aws_lc_rs::agreement;
    use std::sync::Arc;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let public_key = agreement::PrivateKey::from_private_key(&agreement::X25519, &[1; 32])
        .unwrap()
        .compute_public_key()
        .unwrap();
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let server_config = Arc::new(
        shoes_test_support::tls::server_builder(&[&rustls::version::TLS13])
            .with_no_client_auth()
            .with_single_cert(
                vec![cert.cert.der().clone()],
                rustls::pki_types::PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der())
                    .into(),
            )
            .unwrap(),
    );
    for (mode, preread) in [
        (TlsReadMode::Stream, false),
        (TlsReadMode::PreserveRecords, false),
        (TlsReadMode::Stream, true),
    ] {
        let mut client = crate::reality::RealityClientConfig {
            mldsa65_verify: None,
            public_key: public_key.as_ref().try_into().unwrap(),
            short_id: [0; 8],
            server_name: "localhost".try_into().unwrap(),
            cipher_suites: Vec::new(),
        }
        .create_connection()
        .unwrap();
        let mut server =
            TlsConnection::new(rustls::ServerConnection::new(server_config.clone()).unwrap());
        let mut hello = Vec::new();
        client.write_tls(&mut hello).unwrap();
        server.feed(&hello).unwrap();
        let mut flight = Vec::new();
        server.write_tls(&mut flight).unwrap();
        let (io, mut peer) = tokio::io::duplex(65536);
        if !preread {
            peer.write_all(&flight).await.unwrap();
        }
        let error =
            CryptoTlsStream::handshake(io, client, mode, if preread { &flight } else { &[] })
                .await
                .err()
                .expect("a real target certificate must not authenticate REALITY");
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        assert!(
            error
                .to_string()
                .starts_with("reality client error processing new packets:")
        );
        let mut output = Vec::new();
        peer.read_to_end(&mut output).await.unwrap();
        // Record-preserving reads may send a compatibility CCS before the certificate arrives.
        assert!(
            output.is_empty() || output == [20, 3, 3, 0, 1, 1],
            "failed REALITY authentication must not send alerts: {output:?}"
        );
    }
}

#[tokio::test]
async fn reality_shutdown_preserves_buffered_data_before_close_notify() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let (client, server) = crate::reality::established_pair();
    let (io, peer) = tokio::io::duplex(16);
    let mut sender = CryptoTlsStream::new(io, client, None);
    let mut receiver = CryptoTlsStream::new(peer, server, None);
    let payload = vec![42; 40_000];
    sender.write_all(&payload).await.unwrap();
    assert!(sender.session.wants_write());
    let mut cx = Context::from_waker(noop_waker_ref());
    assert!(Pin::new(&mut sender).poll_shutdown(&mut cx).is_pending());

    let mut received = Vec::new();
    let (shutdown, read) = tokio::time::timeout(std::time::Duration::from_secs(5), async {
        tokio::join!(sender.shutdown(), receiver.read_to_end(&mut received))
    })
    .await
    .unwrap();
    shutdown.unwrap();
    read.unwrap();
    assert_eq!(received, payload);
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn raw_tcp_capability_requires_drained_io_and_open_directions() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let (socket, peer) = tokio::join!(
        TcpStream::connect(listener.local_addr().unwrap()),
        listener.accept()
    );
    let _peer = peer.unwrap();
    let session = completed_reality_connection();
    let mut stream = CryptoTlsStream::new(socket.unwrap(), session, Some(TlsDeframer::new()));
    assert!(stream.plain_tcp().is_none());
    stream.start_raw_read().unwrap();
    assert!(stream.plain_tcp().is_none());
    stream.start_raw_write(b"").unwrap();
    assert!(stream.plain_tcp().is_none());
    stream.flush().await.unwrap();
    assert!(stream.plain_tcp().is_some());

    stream.input = TlsInput::Raw(Bytes::from_static(b"transport tail"));
    assert!(stream.plain_tcp().is_none());
    let mut tail = [0; 14];
    stream.read_exact(&mut tail[..1]).await.unwrap();
    assert!(stream.plain_tcp().is_none());
    stream.read_exact(&mut tail[1..]).await.unwrap();
    assert_eq!(&tail, b"transport tail");
    assert!(stream.plain_tcp().is_some());

    stream.need_flush = true;
    assert!(stream.plain_tcp().is_none());
    stream.flush().await.unwrap();
    // TLS responses queued after DIRECT must not be sent on the raw wire.
    stream.session.send_close_notify();
    assert!(stream.plain_tcp().is_some());

    for state in [
        TlsState::ReadShutdown,
        TlsState::WriteShutdown,
        TlsState::FullyShutdown,
    ] {
        stream.state = state;
        assert!(stream.plain_tcp().is_none());
    }
}

fn ordinary_connections() -> (TlsConnection, TlsConnection) {
    use std::sync::Arc;

    let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let mut roots = rustls::RootCertStore::empty();
    roots.add(cert.cert.der().clone()).unwrap();
    let server_config = shoes_test_support::tls::server_builder(rustls::DEFAULT_VERSIONS)
        .with_no_client_auth()
        .with_single_cert(
            vec![cert.cert.der().clone()],
            rustls::pki_types::PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der()).into(),
        )
        .unwrap();
    let client_config = shoes_test_support::tls::client_builder(rustls::DEFAULT_VERSIONS)
        .with_root_certificates(roots)
        .with_no_client_auth();
    let server =
        TlsConnection::new(rustls::ServerConnection::new(Arc::new(server_config)).unwrap());
    let client = TlsConnection::new(
        rustls::ClientConnection::new(Arc::new(client_config), "localhost".try_into().unwrap())
            .unwrap(),
    );
    (client, server)
}

fn completed_ordinary_connections() -> (TlsConnection, TlsConnection) {
    let (mut client, mut server) = ordinary_connections();
    for _ in 0..8 {
        let mut wire = Vec::new();
        client.write_tls(&mut wire).unwrap();
        server.feed(&wire).unwrap();
        wire.clear();
        server.write_tls(&mut wire).unwrap();
        client.feed(&wire).unwrap();
        if !client.is_handshaking() && !server.is_handshaking() && !client.wants_write() {
            break;
        }
    }
    assert!(!client.is_handshaking() && !server.is_handshaking());
    assert!(!client.wants_write() && !server.wants_write());
    (client, server)
}

#[tokio::test]
async fn ordinary_tls_drain_and_shutdown_preserve_data_and_fatal_alert_after_backpressure() {
    use futures::future::poll_fn;
    use std::io::Read;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    for (fail_server, drain_first) in [(false, false), (true, false), (false, true), (true, true)] {
        let (mut client, mut server) = ordinary_connections();
        for _ in 0..8 {
            let mut wire = Vec::new();
            client.write_tls(&mut wire).unwrap();
            server.feed(&wire).unwrap();
            wire.clear();
            server.write_tls(&mut wire).unwrap();
            client.feed(&wire).unwrap();
            if !client.is_handshaking() && !server.is_handshaking() && !client.wants_write() {
                break;
            }
        }
        assert!(!client.is_handshaking() && !server.is_handshaking());
        assert!(!client.wants_write() && !server.wants_write());
        let (sender, mut receiver) = if fail_server {
            (server, client)
        } else {
            (client, server)
        };
        let (io, mut peer) = tokio::io::duplex(16);
        let mut stream = CryptoTlsStream::new(io, sender, None);
        let payload = [42; 1000];
        stream.write_all(&payload).await.unwrap();
        assert!(stream.session.wants_write());
        peer.write_all(&[23, 3, 3, 0, 1, 0]).await.unwrap();
        assert_eq!(
            stream.read(&mut [0]).await.unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
        assert!(stream.session.wants_write());

        let mut wire = Vec::new();
        let (shutdown, read) = tokio::time::timeout(std::time::Duration::from_secs(5), async {
            tokio::join!(
                async move {
                    if drain_first {
                        poll_fn(|cx| stream.poll_drain_tls(cx)).await.unwrap();
                    }
                    let result = stream.shutdown().await;
                    drop(stream);
                    result
                },
                peer.read_to_end(&mut wire)
            )
        })
        .await
        .unwrap();
        assert_eq!(shutdown.unwrap_err().kind(), io::ErrorKind::InvalidData);
        read.unwrap();
        let error = receiver.feed(&wire).unwrap_err();
        assert!(error.to_string().contains("BadRecordMac"), "{error}");
        let mut received = [0; 1000];
        receiver.reader().read_exact(&mut received).unwrap();
        assert_eq!(received, payload);
    }
}

#[tokio::test]
async fn vectored_tls_roundtrip_with_partial_transport_writes() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let (client, server) = ordinary_connections();
    let (client_io, server_io) = tokio::io::duplex(256);
    let peer = tokio::spawn(async move {
        let mut stream = CryptoTlsStream::handshake(server_io, server, TlsReadMode::Stream, &[])
            .await
            .unwrap();
        let mut received = Vec::new();
        stream.read_to_end(&mut received).await.unwrap();
        received
    });
    let mut stream = CryptoTlsStream::handshake(client_io, client, TlsReadMode::Stream, &[])
        .await
        .unwrap();
    assert!(stream.is_write_vectored());
    assert_eq!(
        stream
            .write_vectored(&[io::IoSlice::new(b"")])
            .await
            .unwrap(),
        0
    );
    let payload: Vec<u8> = (0..70000).map(|i| (i ^ (i >> 8)) as u8).collect();
    let mut slices = [
        io::IoSlice::new(b""),
        io::IoSlice::new(&payload[..9]),
        io::IoSlice::new(&payload[9..40000]),
        io::IoSlice::new(&payload[40000..]),
    ];
    let mut remaining = &mut slices[..];
    while !remaining.is_empty() {
        let written = stream.write_vectored(remaining).await.unwrap();
        assert!(written > 0);
        io::IoSlice::advance_slices(&mut remaining, written);
    }
    stream.shutdown().await.unwrap();
    assert_eq!(peer.await.unwrap(), payload);
    assert_eq!(
        stream.write_vectored(&slices).await.unwrap_err().kind(),
        io::ErrorKind::BrokenPipe
    );
}

#[test]
fn vectored_reality_fallback_accounts_for_accepted_plaintext_under_backpressure() {
    let mut stream = CryptoTlsStream::new(PendingWriteIo, completed_reality_connection(), None);
    assert!(!stream.is_write_vectored());
    let mut cx = Context::from_waker(noop_waker_ref());
    let data = [7; 16384];
    let slices = [
        io::IoSlice::new(b""),
        io::IoSlice::new(&data),
        io::IoSlice::new(&data),
    ];
    let mut accepted = 0;
    let mut blocked = false;
    for _ in 0..16 {
        match Pin::new(&mut stream).poll_write_vectored(&mut cx, &slices) {
            Poll::Ready(Ok(n)) => {
                assert!(n > 0);
                accepted += n;
            }
            Poll::Pending => {
                blocked = true;
                break;
            }
            Poll::Ready(Err(error)) => panic!("unexpected error: {error}"),
        }
    }
    assert!(blocked);
    assert!(accepted > 0 && accepted <= 65536);
}

#[tokio::test]
async fn raw_vectors_follow_the_entire_encrypted_prefix() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let (io, mut peer) = tokio::io::duplex(8);
    let mut stream = CryptoTlsStream::new(io, completed_reality_connection(), None);
    stream.start_raw_write(b"last encrypted bytes").unwrap();
    let mut expected = stream.raw_write_prefix.as_ref().unwrap().to_vec();
    expected.extend_from_slice(b"raw bytes");
    let mut received = vec![0; expected.len()];
    let slices = [io::IoSlice::new(b"raw "), io::IoSlice::new(b"bytes")];
    let mut cx = Context::from_waker(noop_waker_ref());
    assert!(
        Pin::new(&mut stream)
            .poll_write_vectored(&mut cx, &slices)
            .is_pending()
    );
    assert!(stream.is_write_vectored());
    let send = async {
        let mut slices = slices;
        let mut remaining = &mut slices[..];
        while !remaining.is_empty() {
            let n = stream.write_vectored(remaining).await.unwrap();
            assert!(n > 0);
            io::IoSlice::advance_slices(&mut remaining, n);
        }
        stream.flush().await.unwrap();
    };
    let ((), read) = tokio::join!(send, peer.read_exact(&mut received));
    read.unwrap();
    assert_eq!(received, expected);
}

#[tokio::test]
async fn ordinary_preread_returns_to_backend_reads_at_a_record_boundary() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let payload = vec![42; 40_000];
    for split in [0, 1, 4, 5, 10, 20_000, usize::MAX] {
        let (mut sender, receiver) = crate::reality::established_pair();
        sender.writer().write_all(&payload).unwrap();
        let mut ciphertext = Vec::new();
        sender.write_tls(&mut ciphertext).unwrap();
        let split = split.min(ciphertext.len());
        let (io, mut peer) = tokio::io::duplex(65536);
        peer.write_all(&ciphertext[split..]).await.unwrap();
        let mut stream =
            CryptoTlsStream::handshake(io, receiver, TlsReadMode::Stream, &ciphertext[..split])
                .await
                .unwrap();
        let mut received = vec![0; payload.len()];
        stream.read_exact(&mut received).await.unwrap();
        assert_eq!(received, payload);
        assert!(matches!(stream.input, TlsInput::Stream));
    }
}

#[test]
fn reality_stream_stops_accepting_plaintext_when_tls_output_is_blocked() {
    let mut stream = CryptoTlsStream::new(PendingWriteIo, completed_reality_connection(), None);
    let mut cx = Context::from_waker(noop_waker_ref());
    let data = [0u8; 16 * 1024];
    let mut accepted = 0;

    for _ in 0..16 {
        match Pin::new(&mut stream).poll_write(&mut cx, &data) {
            Poll::Ready(Ok(written)) => accepted += written,
            Poll::Pending => break,
            Poll::Ready(Err(error)) => panic!("unexpected write error: {error}"),
        }
    }

    assert!(
        accepted <= 64 * 1024,
        "blocked REALITY stream accepted {accepted} plaintext bytes"
    );
}

#[test]
fn reality_stream_rejects_write_zero_without_waiting_for_a_wake() {
    let mut stream = CryptoTlsStream::new(ZeroWriteIo, completed_reality_connection(), None);
    let mut cx = Context::from_waker(noop_waker_ref());

    let result = Pin::new(&mut stream).poll_write(&mut cx, &[0; 1024]);
    assert!(matches!(
        result,
        Poll::Ready(Err(error)) if error.kind() == io::ErrorKind::WriteZero
    ));
}

#[cfg(test)]
crate::stream_contract::contract!(
    stream_contract,
    crate::stream_contract::byte_cases(
        |a, b| {
            let (c, s) = completed_ordinary_connections();
            (
                CryptoTlsStream::new(a, c, None),
                CryptoTlsStream::new(b, s, None),
            )
        },
        crate::stream_contract::Close::TruncatedHeader
    )
);
