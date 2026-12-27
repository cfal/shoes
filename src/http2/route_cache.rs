use std::io;
use std::sync::Arc;
use std::time::Duration;

use http::Request;
use parking_lot::Mutex;
use tokio::sync::OnceCell;

use crate::tcp::carrier_dialer::CarrierDialer;
use crate::tcp::tcp_handler::ClientTransport;

use super::client::{H2ClientSession, StreamReservation};
use super::stream::H2MultiStream;
use super::transport::TransportErrors;

const MAX_ROUTES: usize = 16;
const DIAL_TIMEOUT: Duration = Duration::from_secs(15);

struct Slot {
    session: OnceCell<Result<H2ClientSession, TransportErrors>>,
    // Retains connector identities so pointer-based route keys cannot be recycled.
    route: Arc<dyn CarrierDialer>,
}

enum Acquisition<'a> {
    /// The dialing request gets its place before anybody else can use the session.
    Dialed(StreamReservation),
    Joined(H2ClientSession, ClientTransport<'a>),
}

/// Shares one dial per route and retains the sixteen most recently used routes.
pub(crate) struct RouteCache {
    slots: Mutex<Vec<Arc<Slot>>>,
    header_limit: Option<u32>,
    wait_for_stream: bool,
}

impl RouteCache {
    pub(crate) fn new(header_limit: Option<u32>, wait_for_stream: bool) -> Self {
        Self {
            slots: Mutex::default(),
            header_limit,
            wait_for_stream,
        }
    }

    /// Returns the route's slot, or a new one if the session is unusable or `full`. A full session
    /// stays cached until its replacement is connected.
    fn checkout(
        &self,
        route: &Arc<dyn CarrierDialer>,
        full: Option<&H2ClientSession>,
    ) -> Arc<Slot> {
        let mut removed = Vec::new();
        let slot = {
            let mut slots = self.slots.lock();
            if let Some(index) = slots.iter().rposition(|slot| {
                slot.route.route_key() == route.route_key() && !same_generation(slot, full)
            }) {
                let usable = match slots[index].session.get() {
                    None => Arc::strong_count(&slots[index]) > 1,
                    Some(Ok(session)) => session.is_ready(),
                    Some(Err(_)) => false,
                };
                if usable {
                    let slot = slots[index].clone();
                    if index + 1 != slots.len() {
                        let slot = slots.remove(index);
                        slots.push(slot);
                    }
                    return slot;
                }
            }
            removed.extend(slots.extract_if(.., |slot| {
                if same_generation(slot, full) {
                    return false;
                }
                match slot.session.get() {
                    None => Arc::strong_count(slot) == 1,
                    Some(Ok(session)) => !session.is_ready(),
                    Some(Err(_)) => true,
                }
            }));
            if slots.len() == MAX_ROUTES {
                removed.push(slots.remove(0));
            }
            let slot = Arc::new(Slot {
                session: OnceCell::new(),
                route: route.clone(),
            });
            slots.push(slot.clone());
            slot
        };
        drop(removed);
        slot
    }

    async fn session<'a>(
        &self,
        transport: ClientTransport<'a>,
        full: Option<&H2ClientSession>,
    ) -> io::Result<Acquisition<'a>> {
        let slot = self.checkout(&transport.route, full);
        let mut unused = Some(transport);
        let mut reservation = None;
        let header_limit = self.header_limit;
        let initial_max = full.map_or(100, |session| session.max_streams().min(100));
        let dial = async {
            let stream = unused.take().unwrap().open.await?;
            let session = H2ClientSession::new(stream, header_limit, initial_max).await?;
            reservation = Some(session.reserve());
            let removed: Vec<_> = self
                .slots
                .lock()
                .extract_if(.., |other| {
                    other.route.route_key() == slot.route.route_key() && !Arc::ptr_eq(other, &slot)
                })
                .collect();
            drop(removed);
            Ok::<_, io::Error>(session)
        };
        let result = slot
            .session
            .get_or_init(|| async move {
                tokio::time::timeout(DIAL_TIMEOUT, dial)
                    .await
                    .unwrap_or_else(|_| {
                        Err(io::Error::new(
                            io::ErrorKind::TimedOut,
                            "HTTP/2 connection setup timed out",
                        ))
                    })
                    .map_err(|error| {
                        let shared = TransportErrors::default();
                        shared.fail(error);
                        shared
                    })
            })
            .await
            .clone();
        match result {
            Ok(session) => match reservation {
                Some(reservation) => Ok(Acquisition::Dialed(reservation)),
                None => Ok(Acquisition::Joined(session, unused.take().unwrap())),
            },
            Err(error) => {
                let removed: Vec<_> = self
                    .slots
                    .lock()
                    .extract_if(.., |other| Arc::ptr_eq(other, &slot))
                    .collect();
                drop(removed);
                Err(error.terminal_error())
            }
        }
    }

    /// Opens a tunnel on the route's session. A request that was not sent moves to another
    /// connection; a sent one is never repeated.
    pub(crate) async fn connect(
        &self,
        transport: ClientTransport<'_>,
        request: Request<()>,
    ) -> io::Result<(http::response::Parts, H2MultiStream)> {
        let mut transport = transport;
        let mut full = None;
        loop {
            let (reservation, unused) = match self.session(transport, full.as_ref()).await? {
                Acquisition::Dialed(reservation) => (reservation, None),
                Acquisition::Joined(session, unused) => {
                    let reservation = if self.wait_for_stream {
                        session.reserve_when_free().await
                    } else {
                        session.try_reserve()
                    };
                    let Some(reservation) = reservation else {
                        full = Some(session);
                        transport = unused;
                        continue;
                    };
                    (reservation, Some(unused))
                }
            };
            match (reservation.open(request.clone()).await, unused) {
                (Err(error), Some(unused)) if !error.sent => transport = unused,
                (result, _) => return result.map_err(Into::into),
            }
        }
    }

    #[cfg(test)]
    pub(crate) fn get(&self, index: usize) -> H2ClientSession {
        self.slots.lock()[index]
            .session
            .get()
            .unwrap()
            .as_ref()
            .unwrap()
            .clone()
    }

    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.slots.lock().len()
    }

    #[cfg(test)]
    pub(crate) fn is_empty(&self) -> bool {
        self.slots.lock().is_empty()
    }

    #[cfg(test)]
    pub(crate) fn is_unlocked(&self) -> bool {
        self.slots.try_lock().is_some()
    }
}

fn same_generation(slot: &Arc<Slot>, other: Option<&H2ClientSession>) -> bool {
    match (slot.session.get(), other) {
        (Some(Ok(current)), Some(other)) => current.same_generation(other),
        _ => false,
    }
}

#[cfg(test)]
#[path = "route_cache_tests.rs"]
mod tests;
