//! Connection reuse for the H2MUX client.
//!
//! Selects connections like sing-mux's client, except that requests wait for a dial without
//! holding the pool lock.

use std::sync::{Arc, Weak};
use std::time::Duration;
use std::{fmt, io};

use futures::future::BoxFuture;
use parking_lot::Mutex;
use tokio::sync::watch;
use tokio::time::Instant;

use crate::async_stream::AsyncStream;
use crate::http2::transport::TransportErrors;
use crate::tcp::carrier_dialer::CarrierDialer;
use crate::tcp::tcp_handler::{ClientTransport, TcpTransport};

use super::ReuseLimits;
use super::h2mux_client_session::{H2MuxClientSession, INITIAL_MAX_STREAMS};

/// sing-box closes a connection after 30 idle seconds, and expiring first keeps new streams from
/// racing with that. A Shoes server never closes one, because it counts PINGs as activity.
const IDLE_TIMEOUT: Duration = Duration::from_secs(25);

/// Bounds how long a stalled dial can hold the requests that wait for it.
pub(super) const DIAL_TIMEOUT: Duration = Duration::from_secs(15);

/// `None` while dialing. A cancelled dial drops the sender without storing a result.
type Dialed = Option<Result<H2MuxClientSession, TransportErrors>>;

struct Usage {
    streams: usize,
    idle_since: Instant,
}

struct Slot {
    dialed: watch::Receiver<Dialed>,
    usage: Mutex<Usage>,
    // Retains connector identities so that the pointer-based route key cannot be recycled.
    route: Arc<dyn CarrierDialer>,
}

impl Slot {
    /// Returns how many streams the connection can carry, or `None` if it takes no new ones.
    fn capacity(&self) -> Option<usize> {
        // Read before the result, which is always stored before the sender is dropped.
        let dialing = self.dialed.has_changed().is_ok();
        match &*self.dialed.borrow() {
            Some(Ok(session)) if session.is_ready() => Some(session.max_streams()),
            None if dialing => Some(INITIAL_MAX_STREAMS),
            _ => None,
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

    /// Waits for the dial. Returns `None` if the request that was dialing has been cancelled.
    pub(super) async fn session(&self) -> io::Result<Option<H2MuxClientSession>> {
        let mut dialed = self.0.dialed.clone();
        let result = dialed.wait_for(Option::is_some).await;
        result
            .ok()
            .and_then(|result| result.clone())
            .transpose()
            .map_err(|error| error.terminal_error())
    }
}

impl Drop for Lease {
    fn drop(&mut self) {
        let mut usage = self.0.usage.lock();
        usage.streams -= 1;
        usage.idle_since = Instant::now();
    }
}

pub(super) enum Checkout<'a> {
    /// Returns the unused transport, in case the connection ends before it takes the stream.
    Reuse(Lease, TcpTransport<'a>),
    Dial(
        Lease,
        watch::Sender<Dialed>,
        BoxFuture<'a, io::Result<Box<dyn AsyncStream>>>,
    ),
}

/// Hands the result of a dial to the requests that wait for it, then returns it.
pub(super) fn publish(
    dialed: watch::Sender<Dialed>,
    result: io::Result<H2MuxClientSession>,
) -> io::Result<H2MuxClientSession> {
    let result = result.map_err(|error| {
        let shared = TransportErrors::default();
        shared.fail(error);
        shared
    });
    dialed.send_replace(Some(result.clone()));
    result.map_err(|error| error.terminal_error())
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
    pub(super) fn checkout<'a>(&self, transport: TcpTransport<'a>) -> Checkout<'a> {
        let mut slots = self.slots.lock();
        let now = Instant::now();
        slots.retain(|slot| slot.capacity().is_some() && slot.idle_deadline() > now);
        let same_route = slots
            .iter()
            .filter(|slot| transport.matches(&slot.route.route_key().0));
        if let Some(slot) = self.select(same_route) {
            return Checkout::Reuse(Lease::new(slot.clone()), transport);
        }
        let ClientTransport { route, open } = transport.build();
        let (sender, dialed) = watch::channel(None);
        let slot = Arc::new(Slot {
            dialed,
            usage: Mutex::new(Usage {
                streams: 0,
                idle_since: now,
            }),
            route,
        });
        slots.push(slot.clone());
        crate::network_tasks::spawn(expire(Arc::downgrade(&self.slots), Arc::downgrade(&slot)));
        Checkout::Dial(Lease::new(slot), sender, open)
    }

    fn select<'s>(&self, slots: impl Iterator<Item = &'s Arc<Slot>>) -> Option<&'s Arc<Slot>> {
        let mut connections = 0;
        let mut least_loaded: Option<(usize, &Arc<Slot>)> = None;
        for slot in slots {
            connections += 1;
            let streams = slot.usage.lock().streams;
            if slot.capacity().is_some_and(|capacity| streams < capacity)
                && least_loaded.is_none_or(|(least, _)| streams < least)
            {
                least_loaded = Some((streams, slot));
            }
        }
        let (streams, slot) = least_loaded?;
        let reuse = match self.limits {
            _ if streams == 0 => true,
            ReuseLimits::Connections { max, min_streams } => {
                connections >= max || streams < min_streams
            }
            ReuseLimits::Streams { max } => streams < max,
        };
        reuse.then_some(slot)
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
        if deadline <= Instant::now() {
            slots.retain(|other| !Arc::ptr_eq(other, &slot));
            return;
        }
    }
}

#[cfg(test)]
#[path = "h2mux_client_pool_tests.rs"]
mod tests;
