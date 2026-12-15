use std::{fmt, io, net::SocketAddr, sync::atomic::Ordering::Relaxed};

use crate::atomic::AtomicU64;
use crate::tcp::socket_connector_impl::connect_tcp_candidates_observed;

#[derive(Default)]
pub(super) struct TcpOutcomes {
    logical: AtomicU64,
    logical_ok: AtomicU64,
    logical_error: AtomicU64,
    logical_cancel: AtomicU64,
    race_timeout: AtomicU64,
    race_lost: AtomicU64,
}

struct Outcome<'a>(&'a AtomicU64);

impl Drop for Outcome<'_> {
    fn drop(&mut self) {
        self.0.fetch_add(1, Relaxed);
    }
}

impl TcpOutcomes {
    pub(super) async fn measure<T>(
        &self,
        dial: impl Future<Output = io::Result<T>>,
    ) -> io::Result<T> {
        self.logical.fetch_add(1, Relaxed);
        let mut outcome = Outcome(&self.logical_cancel);
        let result = dial.await;
        outcome.0 = if result.is_ok() {
            &self.logical_ok
        } else {
            &self.logical_error
        };
        result
    }

    pub(super) async fn connect<T, F: Future<Output = io::Result<T>>>(
        &self,
        addresses: Vec<SocketAddr>,
        connect: impl Fn(SocketAddr) -> F,
    ) -> io::Result<T> {
        if let [address] = addresses.as_slice() {
            return connect(*address).await;
        }

        // FuturesUnordered can drop a queued attempt before its first poll.
        let pending = &AtomicU64::new(0);
        let winner = connect_tcp_candidates_observed(
            addresses,
            None,
            |address| {
                let attempt = connect(address);
                Ok(async move {
                    pending.fetch_add(1, Relaxed);
                    let result = attempt.await;
                    pending.fetch_sub(1, Relaxed);
                    result
                })
            },
            || {
                pending.fetch_sub(1, Relaxed);
                self.race_timeout.fetch_add(1, Relaxed);
            },
        )
        .await?;
        let lost = pending.load(Relaxed);
        if lost != 0 {
            self.race_lost.fetch_add(lost, Relaxed);
        }
        Ok(winner)
    }
}

impl fmt::Display for TcpOutcomes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "logical={} logical_ok={} logical_error={} logical_cancel={} race_timeout={} race_lost={}",
            self.logical.load(Relaxed),
            self.logical_ok.load(Relaxed),
            self.logical_error.load(Relaxed),
            self.logical_cancel.load(Relaxed),
            self.race_timeout.load(Relaxed),
            self.race_lost.load(Relaxed),
        )
    }
}
