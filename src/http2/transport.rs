use std::{
    error::Error,
    fmt, io,
    pin::Pin,
    sync::{
        Arc, OnceLock,
        atomic::{AtomicBool, Ordering},
    },
    task::{Context, Poll},
    time::Duration,
};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

#[cfg(test)]
#[path = "transport_tests.rs"]
pub(crate) mod tests;

pub(crate) const DIAL_TIMEOUT: Duration = Duration::from_secs(15);

/// h2 copies transport errors as kind and text, discarding errno and typed causes.
#[derive(Clone, Debug, Default)]
pub(crate) struct TransportErrors(Arc<State>);

#[derive(Debug, Default)]
struct State {
    running: AtomicBool,
    forced: AtomicBool,
    terminal: OnceLock<Option<Arc<io::Error>>>,
}

#[derive(Debug)]
struct TerminalError(Arc<io::Error>);

impl fmt::Display for TerminalError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

impl Error for TerminalError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        // Arc<io::Error>::source skips the io::Error and can lose its errno.
        Some(self.0.as_ref())
    }
}

impl TransportErrors {
    pub(crate) fn identity(&self) -> usize {
        Arc::as_ptr(&self.0) as usize
    }

    pub(crate) fn wrap<T>(&self, inner: T) -> ObservedIo<T> {
        ObservedIo {
            inner,
            errors: self.clone(),
            received: None,
        }
    }

    pub(crate) fn fail(&self, error: io::Error) {
        if self.0.terminal.set(Some(Arc::new(error))).is_ok() {
            self.0.forced.store(true, Ordering::Release);
        }
    }

    pub(crate) fn start_driver(&self) {
        // The preface write retries Interrupted; only driver errors are terminal.
        self.0.running.store(true, Ordering::Relaxed);
    }

    /// Bounds a dial that several requests wait for, and lets them all have its error.
    pub(crate) async fn share<T>(dial: impl Future<Output = io::Result<T>>) -> Result<T, Self> {
        tokio::time::timeout(DIAL_TIMEOUT, dial)
            .await
            .unwrap_or_else(|_| {
                Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "HTTP/2 connection setup timed out",
                ))
            })
            .map_err(|error| {
                let shared = Self::default();
                shared.fail(error);
                shared
            })
    }

    pub(crate) fn terminal_error(&self) -> io::Error {
        match self.0.terminal.get() {
            Some(Some(error)) => io::Error::new(error.kind(), TerminalError(error.clone())),
            _ => io::ErrorKind::ConnectionAborted.into(),
        }
    }

    fn record(&self, error: io::Error) -> io::Error {
        if !self.0.running.load(Ordering::Relaxed) || self.0.terminal.get().is_some() {
            return error;
        }
        let copy = match (error.raw_os_error(), error.get_ref()) {
            (Some(code), _) => io::Error::from_raw_os_error(code),
            (None, Some(inner)) => io::Error::new(error.kind(), inner.to_string()),
            (None, None) => error.kind().into(),
        };
        let _ = self.0.terminal.set(Some(Arc::new(error)));
        copy
    }

    fn closed(&self) {
        if self.0.running.load(Ordering::Relaxed) {
            let _ = self.0.terminal.set(None);
        }
    }

    pub(crate) fn cause(&self, error: &h2::Error) -> Option<Arc<io::Error>> {
        let reported = error.get_io()?;
        let original = self.0.terminal.get()?.as_ref()?;
        let text = match original.get_ref() {
            Some(inner) => inner.to_string(),
            None => io::Error::from(original.kind()).to_string(),
        };
        let matches = reported.kind() == original.kind() && reported.to_string() == text;
        // h2's PING handle reports a bare BrokenPipe when the failed driver exits.
        let closed = reported.kind() == io::ErrorKind::BrokenPipe && reported.get_ref().is_none();
        if matches || closed {
            Some(original.clone())
        } else {
            None
        }
    }

    pub(crate) fn map(&self, error: h2::Error) -> io::Error {
        if self.0.forced.load(Ordering::Acquire) && !error.is_reset() {
            return self.terminal_error();
        }
        let cause = self.cause(&error);
        Self::map_captured(error, cause)
    }

    pub(crate) fn map_captured(error: h2::Error, cause: Option<Arc<io::Error>>) -> io::Error {
        match cause {
            Some(cause) => io::Error::other(RecoveredError {
                error,
                cause: Some(cause),
                label: None,
            }),
            None => io::Error::other(error),
        }
    }

    pub(crate) fn map_with(&self, label: &'static str, error: h2::Error) -> io::Error {
        if !error.is_io() {
            return io::Error::other(format!("{label}: {error}"));
        }
        io::Error::other(RecoveredError {
            cause: self.cause(&error),
            error,
            label: Some(label),
        })
    }
}

#[derive(Debug)]
pub(crate) struct RecoveredError {
    pub(crate) error: h2::Error,
    cause: Option<Arc<io::Error>>,
    label: Option<&'static str>,
}

impl fmt::Display for RecoveredError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if let Some(label) = self.label {
            write!(f, "{label}: ")?;
        }
        self.error.fmt(f)
    }
}

impl Error for RecoveredError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match &self.cause {
            Some(cause) => Some(cause.as_ref()),
            None => self.error.get_io().map(|error| error as &dyn Error),
        }
    }
}

pub(crate) type LastReceived = Arc<parking_lot::Mutex<tokio::time::Instant>>;

/// Returns true once a silent connection leaves a PING unanswered, or false if the connection ended.
pub(crate) async fn pong_overdue(
    mut ping: h2::PingPong,
    received: LastReceived,
    receive_idle: Duration,
    pong_timeout: Duration,
) -> bool {
    loop {
        let deadline = *received.lock() + receive_idle;
        tokio::time::sleep_until(deadline).await;
        if tokio::time::Instant::now() < *received.lock() + receive_idle {
            continue;
        }
        match tokio::time::timeout(pong_timeout, ping.ping(h2::Ping::opaque())).await {
            Ok(Ok(_)) => {}
            Ok(Err(_)) => return false,
            Err(_) => return true,
        }
    }
}

pub(crate) struct ObservedIo<T> {
    inner: T,
    errors: TransportErrors,
    received: Option<LastReceived>,
}

impl<T> ObservedIo<T> {
    pub(crate) fn observe_receive(mut self, received: LastReceived) -> Self {
        self.received = Some(received);
        self
    }
}

impl<T: AsyncRead + Unpin> AsyncRead for ObservedIo<T> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let filled = buf.filled().len();
        let remaining = buf.remaining();
        let result = Pin::new(&mut this.inner).poll_read(cx, buf);
        if buf.filled().len() > filled
            && let Some(received) = &this.received
        {
            *received.lock() = tokio::time::Instant::now();
        }
        if matches!(result, Poll::Ready(Ok(()))) && remaining > 0 && buf.filled().len() == filled {
            this.errors.closed();
        }
        result.map_err(|error| this.errors.record(error))
    }
}

impl<T: AsyncWrite + Unpin> AsyncWrite for ObservedIo<T> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        let result = Pin::new(&mut this.inner).poll_write(cx, buf);
        if matches!(result, Poll::Ready(Ok(0))) && !buf.is_empty() {
            this.errors.closed();
        }
        result.map_err(|error| this.errors.record(error))
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        let result = Pin::new(&mut this.inner).poll_write_vectored(cx, bufs);
        if matches!(result, Poll::Ready(Ok(0))) && bufs.iter().any(|buf| !buf.is_empty()) {
            this.errors.closed();
        }
        result.map_err(|error| this.errors.record(error))
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        Pin::new(&mut this.inner)
            .poll_flush(cx)
            .map_err(|error| this.errors.record(error))
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        Pin::new(&mut this.inner)
            .poll_shutdown(cx)
            .map_err(|error| this.errors.record(error))
    }
}
