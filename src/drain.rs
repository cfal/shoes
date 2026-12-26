#[cfg(test)]
use crate::async_stream::{AsyncPing, AsyncStream};
use bytes::{Buf, BytesMut};
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll, ready};
use tokio::io::AsyncWrite;
#[cfg(test)]
use tokio::io::{AsyncRead, ReadBuf};

pub(crate) fn poll_progress<W: AsyncWrite + Unpin + ?Sized>(
    writer: &mut W,
    cx: &mut Context<'_>,
    buf: &[u8],
) -> Poll<io::Result<usize>> {
    match Pin::new(writer).poll_write(cx, buf) {
        // A nonempty drain cannot make progress after a zero write.
        Poll::Ready(Ok(0)) if !buf.is_empty() => Poll::Ready(Err(io::ErrorKind::WriteZero.into())),
        result => result,
    }
}

pub(crate) fn poll_drain<W: AsyncWrite + Unpin + ?Sized>(
    writer: &mut W,
    cx: &mut Context<'_>,
    buf: &[u8],
    pos: &mut usize,
) -> Poll<io::Result<()>> {
    while *pos < buf.len() {
        *pos += ready!(poll_progress(writer, cx, &buf[*pos..]))?;
    }
    Poll::Ready(Ok(()))
}

/// Writes all of `buf` and removes what was written, also when the write stays pending or fails.
pub(crate) fn poll_drain_bytes<W: AsyncWrite + Unpin + ?Sized>(
    writer: &mut W,
    cx: &mut Context<'_>,
    buf: &mut BytesMut,
) -> Poll<io::Result<()>> {
    while !buf.is_empty() {
        let written = ready!(poll_progress(writer, cx, buf))?;
        buf.advance(written);
    }
    Poll::Ready(Ok(()))
}

#[cfg(test)]
#[derive(Default)]
pub(crate) struct ShortWriter {
    pub bytes: std::sync::Arc<std::sync::Mutex<Vec<u8>>>,
    pub zero: bool,
    pub pending_at: Option<usize>,
    pub returned_zero: bool,
}

#[cfg(test)]
impl AsyncWrite for ShortWriter {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        assert!(!self.returned_zero, "polled twice after zero");
        if self.zero {
            self.returned_zero = true;
            return Poll::Ready(Ok(0));
        }
        if self.pending_at == Some(self.bytes.lock().unwrap().len()) {
            self.pending_at = None;
            cx.waker().wake_by_ref();
            return Poll::Pending;
        }
        self.bytes.lock().unwrap().push(buf[0]);
        Poll::Ready(Ok(1))
    }
    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Poll::Ready(Ok(()))
    }
    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

#[cfg(test)]
impl AsyncRead for ShortWriter {
    fn poll_read(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
        _: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        Poll::Pending
    }
}

#[cfg(test)]
impl AsyncPing for ShortWriter {}

#[cfg(test)]
impl AsyncStream for ShortWriter {}
