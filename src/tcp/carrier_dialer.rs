use std::{fmt::Debug, io, sync::Arc};

use async_trait::async_trait;

use crate::{async_stream::AsyncStream, quic_endpoint::QuicEndpoint};

/// Identity of the selected route, not merely its destination. Connector instances
/// are retained by the dialer, so their addresses cannot be recycled while pooled.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub struct RouteKey(pub Vec<usize>);

pub struct QuicCarrier {
    pub connection: quinn::Connection,
    pub(crate) _endpoint: Arc<QuicEndpoint>,
}

#[async_trait]
pub trait CarrierDialer: Debug + Send + Sync {
    fn route_key(&self) -> &RouteKey;
    async fn open_stream(&self) -> io::Result<Box<dyn AsyncStream>>;
    async fn open_quic(&self) -> io::Result<QuicCarrier> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "native QUIC requires a first-hop QUIC carrier",
        ))
    }
}

/// Returns a route that is never dialed, for tests that supply the stream or expect a pool hit.
#[cfg(test)]
pub(crate) fn test_route(key: Vec<usize>) -> Arc<dyn CarrierDialer> {
    #[derive(Debug)]
    struct Route(RouteKey);

    #[async_trait]
    impl CarrierDialer for Route {
        fn route_key(&self) -> &RouteKey {
            &self.0
        }

        async fn open_stream(&self) -> io::Result<Box<dyn AsyncStream>> {
            panic!("unexpected dial on a test route")
        }
    }

    Arc::new(Route(RouteKey(key)))
}
