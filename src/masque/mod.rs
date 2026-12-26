#[cfg(test)]
mod framing_tests;
mod h3;
mod stack;
#[cfg(test)]
mod tests;
mod transport;

use std::{fmt, io, net::SocketAddr, sync::Arc, time::Duration};

use async_trait::async_trait;
use tokio::{
    sync::Mutex,
    time::{Instant, timeout},
};

use crate::{
    address::ResolvedLocation,
    async_stream::{AsyncMessageStream, AsyncStream},
    config::MasqueClientConfig,
    resolver::{Resolver, resolve_addresses},
    tcp::socket_connector::SocketConnector,
};

struct Connector {
    endpoint: SocketAddr,
    config: MasqueClientConfig,
    session: Mutex<Session>,
}

#[derive(Default)]
struct Session {
    stack: Option<Arc<stack::Stack>>,
    retry_after: Option<Instant>,
}

impl fmt::Debug for Connector {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Masque")
            .field("endpoint", &self.endpoint)
            .finish_non_exhaustive()
    }
}

pub(crate) fn validate_keys(private_key: &str, peer_public_key: &str) -> io::Result<()> {
    transport::client_config(private_key, peer_public_key).map(drop)
}

// The HTTP/3 driver can retain a connection after the caller cancels a dial.
struct PendingTunnel(Option<quinn::Connection>);

impl Drop for PendingTunnel {
    fn drop(&mut self) {
        if let Some(conn) = self.0.take() {
            conn.close(0u32.into(), b"MASQUE setup cancelled");
        }
    }
}

pub(crate) fn connector(
    endpoint: SocketAddr,
    config: MasqueClientConfig,
) -> io::Result<Arc<dyn SocketConnector>> {
    Ok(Arc::new(Connector {
        endpoint,
        config,
        session: Mutex::default(),
    }))
}

impl Connector {
    async fn open(&self) -> io::Result<stack::Stack> {
        let c = &self.config;
        let conn =
            transport::connect(self.endpoint, &c.sni, &c.private_key, &c.peer_public_key).await?;
        let mut pending = PendingTunnel(Some(conn.clone()));
        h3::handshake(&conn).await?;
        let stack = stack::start(conn, &c.addresses, c.mtu)?;
        pending.0 = None;
        Ok(stack)
    }

    async fn stack(&self) -> io::Result<Arc<stack::Stack>> {
        // Serialize only tunnel establishment. Each flow dials outside the lock.
        let mut session = self.session.lock().await;
        if let Some(stack) = &session.stack
            && !stack.is_closed()
        {
            return Ok(stack.clone());
        }
        session.stack = None;
        if session.retry_after.is_some_and(|t| t > Instant::now()) {
            return Err(io::Error::new(
                io::ErrorKind::WouldBlock,
                "MASQUE tunnel reconnect delayed after failure",
            ));
        }
        match timeout(Duration::from_secs(15), self.open())
            .await
            .map_err(io::Error::from)
            .and_then(|r| r)
        {
            Ok(stack) => {
                let stack = Arc::new(stack);
                session.stack = Some(stack.clone());
                session.retry_after = None;
                Ok(stack)
            }
            Err(err) => {
                session.retry_after = Some(Instant::now() + Duration::from_secs(1));
                Err(err)
            }
        }
    }

    async fn destinations(
        &self,
        resolver: &Arc<dyn Resolver>,
        target: &ResolvedLocation,
    ) -> io::Result<Vec<SocketAddr>> {
        let mut addresses = if let Some(addr) = target.resolved_addr() {
            vec![addr]
        } else {
            resolve_addresses(resolver, target.location()).await?
        };
        addresses.retain_mut(|addr| {
            addr.set_ip(addr.ip().to_canonical());
            self.config
                .addresses
                .iter()
                .any(|ip| ip.is_ipv4() == addr.is_ipv4())
        });
        if addresses.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::AddrNotAvailable,
                "MASQUE has no assigned address for the destination family",
            ));
        }
        Ok(addresses)
    }
}

#[async_trait]
impl SocketConnector for Connector {
    async fn connect(
        &self,
        resolver: &Arc<dyn Resolver>,
        target: &ResolvedLocation,
    ) -> io::Result<Box<dyn AsyncStream>> {
        let addresses = self.destinations(resolver, target).await?;
        let stack = self.stack().await?;
        let mut last = None;
        for address in addresses {
            match stack.connect_tcp(address).await {
                Ok(stream) => return Ok(stream),
                Err(err) => last = Some(err),
            }
        }
        Err(last.unwrap_or_else(|| io::Error::other("no MASQUE destination")))
    }

    async fn connect_udp_bidirectional(
        &self,
        resolver: &Arc<dyn Resolver>,
        target: ResolvedLocation,
    ) -> io::Result<Box<dyn AsyncMessageStream>> {
        let address = self.destinations(resolver, &target).await?[0];
        self.stack().await?.connect_udp(address).await
    }

    fn bind_interface(&self) -> Option<&str> {
        None
    }
}
