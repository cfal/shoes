use std::{
    fmt, io,
    net::SocketAddr,
    sync::atomic::{AtomicUsize, Ordering::Relaxed},
};

use crate::atomic::AtomicU64;
use crate::tcp_factory::socket_connector_impl::{TcpAttemptEvent, connect_tcp_candidates_observed};

#[derive(Default)]
pub(super) struct TcpOutcomes {
    logical: AtomicU64,
    logical_ok: AtomicU64,
    logical_error: AtomicU64,
    logical_cancel: AtomicU64,
    race_timeout: AtomicU64,
    race_lost: AtomicU64,
}

struct LogicalOutcomeGuard<'a>(&'a AtomicU64);

impl Drop for LogicalOutcomeGuard<'_> {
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
        let mut outcome = LogicalOutcomeGuard(&self.logical_cancel);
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
        let pending = AtomicUsize::new(0);
        let winner = connect_tcp_candidates_observed(
            addresses,
            None,
            |address| Ok(connect(address)),
            |event| match event {
                TcpAttemptEvent::Started => {
                    pending.fetch_add(1, Relaxed);
                }
                TcpAttemptEvent::Finished { timed_out } => {
                    pending.fetch_sub(1, Relaxed);
                    if timed_out {
                        self.race_timeout.fetch_add(1, Relaxed);
                    }
                }
            },
        )
        .await?;
        let lost = pending.load(Relaxed);
        if lost != 0 {
            self.race_lost.fetch_add(lost as u64, Relaxed);
        }
        Ok(winner)
    }

    pub(super) fn snapshot(&self) -> [u64; 6] {
        [
            &self.logical,
            &self.logical_ok,
            &self.logical_error,
            &self.logical_cancel,
            &self.race_timeout,
            &self.race_lost,
        ]
        .map(|counter| counter.load(Relaxed))
    }
}

impl fmt::Display for TcpOutcomes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let [logical, ok, error, cancel, timeout, lost] = self.snapshot();
        write!(
            f,
            "logical={logical} logical_ok={ok} logical_error={error} logical_cancel={cancel} \
             race_timeout={timeout} race_lost={lost}"
        )
    }
}

#[test]
fn tcp_outcome_log_preserves_field_names_and_order() {
    let counts = TcpOutcomes {
        logical: AtomicU64::new(9),
        logical_ok: AtomicU64::new(2),
        logical_error: AtomicU64::new(3),
        logical_cancel: AtomicU64::new(4),
        race_timeout: AtomicU64::new(5),
        race_lost: AtomicU64::new(6),
    };
    assert_eq!(
        counts.to_string(),
        "logical=9 logical_ok=2 logical_error=3 logical_cancel=4 race_timeout=5 race_lost=6"
    );
}
