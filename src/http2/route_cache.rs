use std::io;
use std::sync::Arc;
use std::time::Duration;

use http::Request;
use parking_lot::Mutex;
use tokio::sync::OnceCell;

use crate::async_stream::AsyncStream;
use crate::tcp::carrier_dialer::CarrierDialer;
use crate::tcp::tcp_handler::ClientTransport;

use super::client::{H2ClientSession, StreamReservation};
use super::stream::H2MultiStream;
use super::transport::TransportErrors;

const MAX_ROUTES: usize = 16;
/// How long a request waits for a place on a full session. Places can be stuck for much longer, for
/// example with tunnels that nobody reads.
const STREAM_PATIENCE: Duration = Duration::from_secs(5);
/// Same as Go's HTTP/2 client.
const INITIAL_MAX_STREAMS: usize = 100;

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

    /// Returns the route's session, or else the attempt to connect one. A full session counts
    /// only for a request that waits for a place while no replacement is on its way.
    fn checkout(&self, dialer: &Arc<dyn CarrierDialer>, waits: bool) -> Checkout {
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
            .filter(|session| session.has_room() || waits && route.live_dial().is_none());
        let checkout = if let Some(session) = session {
            Checkout::Session(session.clone())
        } else if let Some(dial) = route.live_dial() {
            Checkout::Dial(dial.clone())
        } else {
            let dial = Arc::new(Dial {
                session: OnceCell::new(),
                initial_max_streams: route.session.as_ref().map_or(INITIAL_MAX_STREAMS, |last| {
                    last.max_streams().clamp(1, INITIAL_MAX_STREAMS)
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
        let removed = route
            .usable_session()
            .is_none()
            .then(|| routes.remove(index));
        // Dropped after the lock.
        drop(routes);
        drop((replaced, removed));
    }

    /// Returns the session of an attempt, which the first request to get here makes with `open`.
    /// That request also gets its place, before anybody else can use the session.
    async fn dial(
        &self,
        dial: &Arc<Dial>,
        open: impl Future<Output = io::Result<Box<dyn AsyncStream>>> + Send,
    ) -> io::Result<(H2ClientSession, Option<StreamReservation>)> {
        let mut reservation = None;
        let connect = async {
            let stream = open.await?;
            let session =
                H2ClientSession::new(stream, self.header_limit, dial.initial_max_streams).await?;
            reservation = Some(session.reserve());
            Ok::<_, io::Error>(session)
        };
        let result = dial
            .session
            .get_or_init(|| async {
                let result = TransportErrors::share(connect).await;
                self.finish(dial, result.as_ref().ok());
                result
            })
            .await
            .clone();
        let session = result.map_err(|error| error.terminal_error())?;
        Ok((session, reservation))
    }

    /// Opens a tunnel on the route's session. A request that was not sent moves to another
    /// connection; a sent one is never repeated.
    pub(crate) async fn connect(
        &self,
        transport: ClientTransport<'_>,
        request: Request<()>,
    ) -> io::Result<(http::response::Parts, H2MultiStream)> {
        let ClientTransport { route, mut open } = transport;
        let mut waits = self.wait_for_stream;
        loop {
            let session = match self.checkout(&route, waits) {
                Checkout::Session(session) => session,
                Checkout::Dial(dial) => match self.dial(&dial, &mut open).await? {
                    (_, Some(reservation)) => return Ok(reservation.open(request).await?),
                    (session, None) => session,
                },
            };
            let reservation = if waits {
                let place = tokio::time::timeout(STREAM_PATIENCE, session.reserve_when_free());
                let Ok(reservation) = place.await else {
                    waits = false;
                    continue;
                };
                reservation
            } else {
                session.try_reserve()
            };
            if let Some(reservation) = reservation {
                match reservation.open(request.clone()).await {
                    // The session ended before it took the request. Other errors are the request's.
                    Err(error) if !error.sent && !session.is_ready() => {}
                    result => return Ok(result?),
                }
            }
        }
    }

    /// Opens a tunnel on a supplied stream, which has no route and never enters the cache.
    pub(crate) async fn connect_uncached(
        &self,
        stream: Box<dyn AsyncStream>,
        request: Request<()>,
    ) -> io::Result<(http::response::Parts, H2MultiStream)> {
        let session = H2ClientSession::new(stream, self.header_limit, INITIAL_MAX_STREAMS).await?;
        Ok(session.reserve().open(request).await?)
    }
}

#[cfg(test)]
#[path = "route_cache_tests.rs"]
mod tests;
