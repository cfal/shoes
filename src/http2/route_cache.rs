use std::io;
use std::sync::{Arc, Weak};
use std::time::Duration;

use http::Request;
use parking_lot::Mutex;
use tokio::sync::OnceCell;

use crate::async_stream::AsyncStream;
use crate::tcp::carrier_dialer::CarrierDialer;
use crate::tcp::tcp_handler::ClientTransport;

use super::INITIAL_MAX_STREAMS;
use super::client::{H2ClientSession, StreamReservation};
use super::stream::H2MultiStream;
use super::transport::shared_dial;

const MAX_ROUTES: usize = 16;
/// How long a request waits for a place on a full session. Places can be stuck for much longer, for
/// example with tunnels that nobody reads.
const STREAM_PATIENCE: Duration = Duration::from_secs(5);

/// Connection attempt that requests of a route share.
struct Dial {
    session: OnceCell<Result<H2ClientSession, Arc<io::Error>>>,
    /// Stream limit until the server announces its own.
    initial_max_streams: usize,
}

struct Route {
    // Retained so that the pointer-based route key cannot be recycled.
    dialer: Arc<dyn CarrierDialer>,
    /// Stays usable while a replacement is dialed.
    session: Option<H2ClientSession>,
    /// Held by the requests that work on it, so it ends when they are all given up.
    dial: Weak<Dial>,
}

impl Route {
    fn usable_session(&self) -> Option<&H2ClientSession> {
        self.session.as_ref().filter(|session| session.is_ready())
    }

    fn is_dialing(&self) -> bool {
        self.dial.strong_count() != 0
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
        let index = routes
            .iter()
            .position(|route| route.dialer.route_key() == dialer.route_key());
        let mut route = match index {
            Some(index) => routes.remove(index),
            None => {
                routes.retain(|route| route.usable_session().is_some() || route.is_dialing());
                if routes.len() == MAX_ROUTES {
                    routes.remove(0);
                }
                Route {
                    dialer: dialer.clone(),
                    session: None,
                    dial: Weak::new(),
                }
            }
        };
        let session = route
            .usable_session()
            .filter(|session| session.has_room() || waits && !route.is_dialing());
        let checkout = if let Some(session) = session {
            Checkout::Session(session.clone())
        } else if let Some(dial) = route.dial.upgrade() {
            Checkout::Dial(dial)
        } else {
            let dial = Arc::new(Dial {
                session: OnceCell::new(),
                initial_max_streams: route.session.as_ref().map_or(INITIAL_MAX_STREAMS, |last| {
                    last.max_streams().clamp(1, INITIAL_MAX_STREAMS)
                }),
            });
            route.dial = Arc::downgrade(&dial);
            Checkout::Dial(dial)
        };
        routes.push(route);
        checkout
    }

    /// Ends an attempt. A route that was evicted meanwhile keeps nothing of it.
    fn finish(&self, dial: &Arc<Dial>, session: Option<&H2ClientSession>) {
        let mut routes = self.routes.lock();
        let route = routes
            .iter_mut()
            .find(|route| route.dial.as_ptr() == Arc::as_ptr(dial));
        if let Some(route) = route {
            route.dial = Weak::new();
            // A failed attempt keeps the last session only if it still works.
            let last = route.session.take().filter(H2ClientSession::is_ready);
            route.session = session.cloned().or(last);
        }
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
                let result = shared_dial(connect).await;
                self.finish(dial, result.as_ref().ok());
                result
            })
            .await
            .clone();
        let session = result.map_err(crate::util::shared_error)?;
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
                place.await.unwrap_or_else(|_| {
                    waits = false;
                    None
                })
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
