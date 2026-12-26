use std::io;
use std::sync::Arc;
use std::time::Duration;

use http::Request;
use parking_lot::Mutex;
use tokio::sync::OnceCell;

use crate::tcp::carrier_dialer::CarrierDialer;
use crate::tcp::tcp_handler::ClientTransport;

use super::client::H2ClientSession;
use super::stream::H2MultiStream;
use super::transport::TransportErrors;

const MAX_ROUTES: usize = 16;
const DIAL_TIMEOUT: Duration = Duration::from_secs(15);

struct Slot {
    session: OnceCell<Result<H2ClientSession, TransportErrors>>,
    // Retains connector identities so pointer-based route keys cannot be recycled.
    route: Arc<dyn CarrierDialer>,
}

/// Shares one dial per route and retains the sixteen most recently used routes.
#[derive(Clone)]
pub(crate) struct RouteCache {
    slots: Arc<Mutex<Vec<Arc<Slot>>>>,
    header_limit: Option<u32>,
    wait_for_stream: bool,
}

impl RouteCache {
    pub(crate) fn new(header_limit: Option<u32>, wait_for_stream: bool) -> Self {
        Self {
            slots: Arc::default(),
            header_limit,
            wait_for_stream,
        }
    }

    fn checkout(&self, route: &Arc<dyn CarrierDialer>) -> Arc<Slot> {
        let mut slots = self.slots.lock();
        slots.retain(|slot| match slot.session.get() {
            None => true,
            Some(Ok(session)) => session.is_ready(),
            Some(Err(_)) => false,
        });
        if let Some(index) = slots
            .iter()
            .position(|slot| slot.route.route_key() == route.route_key())
        {
            let slot = slots[index].clone();
            if index + 1 != slots.len() {
                let slot = slots.remove(index);
                slots.push(slot);
            }
            return slot;
        }
        if slots.len() == MAX_ROUTES {
            slots.remove(0);
        }
        let slot = Arc::new(Slot {
            session: OnceCell::new(),
            route: route.clone(),
        });
        slots.push(slot.clone());
        slot
    }

    async fn session<'a>(
        &self,
        transport: ClientTransport<'a>,
    ) -> io::Result<(H2ClientSession, Option<ClientTransport<'a>>)> {
        let slot = self.checkout(&transport.route);
        let mut unused = Some(transport);
        let header_limit = self.header_limit;
        let dial = async {
            let stream = unused.take().unwrap().open.await?;
            H2ClientSession::new(stream, header_limit).await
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
            Ok(session) => Ok((session, unused)),
            Err(error) => {
                self.slots.lock().retain(|other| !Arc::ptr_eq(other, &slot));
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
        let mut transport = Some(transport);
        loop {
            let (session, unused) = self.session(transport.take().unwrap()).await?;
            let reservation = match session.try_reserve() {
                Some(reservation) => reservation,
                None if self.wait_for_stream || unused.is_none() => session.reserve(),
                None => {
                    self.retire(&session);
                    transport = unused;
                    continue;
                }
            };
            match reservation.open(request.clone()).await {
                Ok(result) => return Ok(result),
                Err(error) => {
                    if !error.error.is_reset() {
                        self.retire(&session);
                    }
                    if unused.is_some() && !error.sent {
                        transport = unused;
                        continue;
                    }
                    return Err(error.into());
                }
            }
        }
    }

    fn retire(&self, session: &H2ClientSession) {
        self.slots.lock().retain(|slot| match slot.session.get() {
            Some(Ok(current)) => !current.same_generation(session),
            _ => true,
        });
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

#[cfg(test)]
#[path = "route_cache_tests.rs"]
mod tests;
