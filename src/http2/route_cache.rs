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
/// Same as Go's HTTP/2 client.
const INITIAL_MAX_STREAMS: usize = 100;
const DIAL_TIMEOUT: Duration = Duration::from_secs(15);

/// Connection attempt that requests of a route share.
struct Dial {
    session: OnceCell<Result<H2ClientSession, TransportErrors>>,
    /// Stream limit until the server announces its own.
    initial_max_streams: usize,
}

struct Route {
    // Retained so that the pointer-based route key cannot be recycled.
    dialer: Arc<dyn CarrierDialer>,
    /// Stays usable while a replacement is dialed.
    session: Option<H2ClientSession>,
    dial: Option<Arc<Dial>>,
}

impl Route {
    fn usable_session(&self) -> Option<&H2ClientSession> {
        self.session.as_ref().filter(|session| session.is_ready())
    }

    /// Returns the attempt that a request still works on. Only exact under the cache lock, which
    /// everybody needs to join an attempt.
    fn live_dial(&self) -> Option<&Arc<Dial>> {
        self.dial
            .as_ref()
            .filter(|dial| Arc::strong_count(dial) > 1)
    }
}

enum Checkout {
    Session(H2ClientSession),
    Dial(Arc<Dial>),
}

enum Acquisition<'a> {
    /// The dialing request gets its place before anybody else can use the session.
    Dialed(StreamReservation),
    Joined(H2ClientSession, ClientTransport<'a>),
}

/// Shares one dial per route and retains the sixteen most recently used routes.
pub(crate) struct RouteCache {
    routes: Mutex<Vec<Route>>,
    header_limit: Option<u32>,
    wait_for_stream: bool,
}

impl RouteCache {
    pub(crate) fn new(header_limit: Option<u32>, wait_for_stream: bool) -> Self {
        Self {
            routes: Mutex::default(),
            header_limit,
            wait_for_stream,
        }
    }

    /// Returns the route's session unless it is `full`, or else the attempt to connect one.
    fn checkout(
        &self,
        dialer: &Arc<dyn CarrierDialer>,
        full: Option<&H2ClientSession>,
    ) -> Checkout {
        let mut routes = self.routes.lock();
        // Dropped after the lock.
        let mut removed = Vec::new();
        let index = routes
            .iter()
            .position(|route| route.dialer.route_key() == dialer.route_key());
        let mut route = match index {
            Some(index) => routes.remove(index),
            None => {
                removed.extend(routes.extract_if(.., |route| {
                    route.usable_session().is_none() && route.live_dial().is_none()
                }));
                if routes.len() == MAX_ROUTES {
                    removed.push(routes.remove(0));
                }
                Route {
                    dialer: dialer.clone(),
                    session: None,
                    dial: None,
                }
            }
        };
        let session = route
            .usable_session()
            .filter(|session| !full.is_some_and(|full| full.same_generation(session)));
        let checkout = if let Some(session) = session {
            Checkout::Session(session.clone())
        } else if let Some(dial) = route.live_dial() {
            Checkout::Dial(dial.clone())
        } else {
            let dial = Arc::new(Dial {
                session: OnceCell::new(),
                initial_max_streams: full.map_or(INITIAL_MAX_STREAMS, |full| {
                    full.max_streams().clamp(1, INITIAL_MAX_STREAMS)
                }),
            });
            route.dial = Some(dial.clone());
            Checkout::Dial(dial)
        };
        routes.push(route);
        drop(routes);
        drop(removed);
        checkout
    }

    /// Ends an attempt. A route that was evicted meanwhile keeps nothing of it.
    fn finish(&self, dial: &Arc<Dial>, session: Option<&H2ClientSession>) {
        let mut routes = self.routes.lock();
        let Some(index) = routes.iter().position(|route| {
            route
                .dial
                .as_ref()
                .is_some_and(|current| Arc::ptr_eq(current, dial))
        }) else {
            return;
        };
        let route = &mut routes[index];
        route.dial = None;
        let replaced = session.and_then(|session| route.session.replace(session.clone()));
        let removed = route.session.is_none().then(|| routes.remove(index));
        // Dropped after the lock.
        drop(routes);
        drop((replaced, removed));
    }

    async fn session<'a>(
        &self,
        transport: ClientTransport<'a>,
        full: Option<&H2ClientSession>,
    ) -> io::Result<Acquisition<'a>> {
        let dial = match self.checkout(&transport.route, full) {
            Checkout::Session(session) => {
                return Ok(Acquisition::Joined(session, transport));
            }
            Checkout::Dial(dial) => dial,
        };
        let mut unused = Some(transport);
        let mut reservation = None;
        let connect = async {
            let stream = unused.take().unwrap().open.await?;
            let session =
                H2ClientSession::new(stream, self.header_limit, dial.initial_max_streams).await?;
            reservation = Some(session.reserve());
            Ok::<_, io::Error>(session)
        };
        let result = dial
            .session
            .get_or_init(|| async {
                let result = tokio::time::timeout(DIAL_TIMEOUT, connect)
                    .await
                    .unwrap_or_else(|_| {
                        Err(io::Error::new(
                            io::ErrorKind::TimedOut,
                            "HTTP/2 connection setup timed out",
                        ))
                    });
                self.finish(&dial, result.as_ref().ok());
                result.map_err(|error| {
                    let shared = TransportErrors::default();
                    shared.fail(error);
                    shared
                })
            })
            .await
            .clone();
        let session = result.map_err(|error| error.terminal_error())?;
        Ok(match reservation {
            Some(reservation) => Acquisition::Dialed(reservation),
            None => Acquisition::Joined(session, unused.unwrap()),
        })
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
                    (reservation, Some((session, unused)))
                }
            };
            match (reservation.open(request.clone()).await, unused) {
                // The session ended before it took the request. Other errors are the request's.
                (Err(error), Some((session, unused))) if !error.sent && !session.is_ready() => {
                    transport = unused;
                }
                (result, _) => return result.map_err(Into::into),
            }
        }
    }

    #[cfg(test)]
    pub(crate) fn get(&self, index: usize) -> H2ClientSession {
        self.routes.lock()[index].session.clone().unwrap()
    }

    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.routes.lock().len()
    }

    #[cfg(test)]
    pub(crate) fn is_empty(&self) -> bool {
        self.routes.lock().is_empty()
    }

    #[cfg(test)]
    pub(crate) fn is_unlocked(&self) -> bool {
        self.routes.try_lock().is_some()
    }
}

#[cfg(test)]
#[path = "route_cache_tests.rs"]
mod tests;
