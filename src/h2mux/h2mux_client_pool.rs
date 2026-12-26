//! Connection reuse for the H2MUX client.
//!
//! Selects connections like sing-mux's client, except that requests wait for a dial without
//! holding the pool lock.

use std::future::Future;
use std::sync::{Arc, Weak};
use std::time::Duration;
use std::{fmt, io};

use parking_lot::Mutex;
use tokio::sync::OnceCell;
use tokio::time::Instant;

use crate::http2::transport::TransportErrors;
use crate::tcp::carrier_dialer::CarrierDialer;
use crate::tcp::tcp_handler::TcpTransport;

use super::ReuseLimits;
use super::h2mux_client_session::{H2MuxClientSession, INITIAL_MAX_STREAMS};

/// sing-box closes a connection after 30 idle seconds, and expiring first keeps new streams from
/// racing with that. A Shoes server never closes one, because it counts PINGs as activity.
const IDLE_TIMEOUT: Duration = Duration::from_secs(25);

/// Bounds how long a stalled dial can hold the requests that wait for it.
const DIAL_TIMEOUT: Duration = Duration::from_secs(15);

struct Usage {
    streams: usize,
    idle_since: Instant,
}

struct Slot {
    /// Empty while dialing. If that request is cancelled, a waiting one dials instead.
    session: OnceCell<Result<H2MuxClientSession, TransportErrors>>,
    usage: Mutex<Usage>,
    // Retains connector identities so that the pointer-based route key cannot be recycled.
    route: Arc<dyn CarrierDialer>,
}

impl Slot {
    /// Returns how many streams the connection can carry, or `None` if it takes no new ones.
    fn capacity(&self) -> Option<usize> {
        match self.session.get() {
            None => Some(INITIAL_MAX_STREAMS),
            Some(Ok(session)) if session.is_ready() => Some(session.max_streams()),
            Some(_) => None,
        }
    }

    fn idle_deadline(&self) -> Instant {
        let usage = self.usage.lock();
        let idle_since = if usage.streams == 0 {
            usage.idle_since
        } else {
            Instant::now()
        };
        idle_since + IDLE_TIMEOUT
    }
}

/// One stream's place on a connection, from selection until the stream is dropped.
pub(super) struct Lease(Arc<Slot>);

impl Lease {
    fn new(slot: Arc<Slot>) -> Self {
        slot.usage.lock().streams += 1;
        Self(slot)
    }

    pub(super) fn is_over_limit(&self, max_streams: usize) -> bool {
        self.0.usage.lock().streams > max_streams
    }
}

impl Drop for Lease {
    fn drop(&mut self) {
        let mut usage = self.0.usage.lock();
        usage.streams -= 1;
        usage.idle_since = Instant::now();
    }
}

pub(super) struct SessionPool {
    limits: ReuseLimits,
    slots: Arc<Mutex<Vec<Arc<Slot>>>>,
}

impl fmt::Debug for SessionPool {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SessionPool")
            .field("limits", &self.limits)
            .finish_non_exhaustive()
    }
}

impl SessionPool {
    pub(super) fn new(limits: ReuseLimits) -> Self {
        Self {
            limits,
            slots: Arc::default(),
        }
    }

    /// Picks a connection of the transport's route or reserves a new one, which then counts
    /// towards the limits while it is being dialed.
    pub(super) fn checkout<'a>(&self, transport: TcpTransport<'a>) -> (Lease, TcpTransport<'a>) {
        let mut slots = self.slots.lock();
        let now = Instant::now();
        let mut connections = 0;
        let mut least_loaded: Option<(usize, Arc<Slot>)> = None;
        slots.retain(|slot| {
            let Some(capacity) = slot.capacity() else {
                return false;
            };
            let usage = slot.usage.lock();
            // An empty slot without streams is left over from a cancelled dial, not an idle connection.
            if usage.streams == 0
                && (slot.session.get().is_none() || usage.idle_since + IDLE_TIMEOUT <= now)
            {
                return false;
            }
            if transport.matches(&slot.route.route_key().0) {
                connections += 1;
                if usage.streams < capacity
                    && least_loaded
                        .as_ref()
                        .is_none_or(|(least, _)| usage.streams < *least)
                {
                    least_loaded = Some((usage.streams, slot.clone()));
                }
            }
            true
        });
        if let Some((streams, slot)) = least_loaded {
            let reuse = match self.limits {
                _ if streams == 0 => true,
                ReuseLimits::Connections { max, min_streams } => {
                    connections >= max || streams < min_streams
                }
                ReuseLimits::Streams { max } => streams < max,
            };
            if reuse {
                return (Lease::new(slot), transport);
            }
        }

        let transport = transport.build();
        let slot = Arc::new(Slot {
            session: OnceCell::new(),
            usage: Mutex::new(Usage {
                streams: 0,
                idle_since: now,
            }),
            route: transport.route.clone(),
        });
        slots.push(slot.clone());
        (Lease::new(slot), transport.into())
    }

    /// Returns the leased connection and dials it unless another request already does.
    pub(super) async fn session(
        &self,
        lease: &Lease,
        dial: impl Future<Output = io::Result<H2MuxClientSession>> + Send,
    ) -> io::Result<H2MuxClientSession> {
        lease
            .0
            .session
            .get_or_init(|| async move {
                let result = tokio::time::timeout(DIAL_TIMEOUT, dial)
                    .await
                    .unwrap_or_else(|_| {
                        Err(io::Error::new(
                            io::ErrorKind::TimedOut,
                            "H2MUX connection setup timed out",
                        ))
                    })
                    .map_err(|error| {
                        let shared = TransportErrors::default();
                        shared.fail(error);
                        shared
                    });
                if result.is_ok() {
                    crate::network_tasks::spawn(expire(
                        Arc::downgrade(&self.slots),
                        Arc::downgrade(&lease.0),
                    ));
                }
                result
            })
            .await
            .clone()
            .map_err(|error| error.terminal_error())
    }
}

/// Removes a connection from the pool once it has been idle for `IDLE_TIMEOUT`.
async fn expire(slots: Weak<Mutex<Vec<Arc<Slot>>>>, slot: Weak<Slot>) {
    let mut deadline = Instant::now() + IDLE_TIMEOUT;
    loop {
        tokio::time::sleep_until(deadline).await;
        let (Some(slots), Some(slot)) = (slots.upgrade(), slot.upgrade()) else {
            return;
        };
        // New streams take this lock as well, so none can start on an expired connection.
        let mut slots = slots.lock();
        deadline = slot.idle_deadline();
        if slot.capacity().is_none() || deadline <= Instant::now() {
            slots.retain(|other| !Arc::ptr_eq(other, &slot));
            return;
        }
    }
}

#[cfg(test)]
#[path = "h2mux_client_pool_tests.rs"]
mod tests;
