use crate::{address::NetLocation, client_proxy_selector::ClientProxySelector, resolver::Resolver};
use log::{debug, warn};
use std::{net::SocketAddr, sync::Arc};

/// Handle a TCP connection by forwarding it through the proxy chain.
pub(crate) async fn handle_tcp_connection<T: crate::async_stream::AsyncStream>(
    mut connection: T,
    target: NetLocation,
    proxy_selector: Arc<ClientProxySelector>,
    resolver: Arc<dyn Resolver>,
    source: Option<SocketAddr>,
) -> std::io::Result<()> {
    let _permit = crate::resources::try_stream().ok_or_else(crate::resources::exhausted)?;
    let prepared =
        crate::tcp::ingress::PreparedTcp::new(&proxy_selector, target.clone(), Vec::new())?
            .with_source(source);
    let route = tokio::time::timeout(
        std::time::Duration::from_secs(30),
        prepared.route(&mut connection, &proxy_selector, &resolver),
    )
    .await
    .map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "TUN routing timed out"))??;
    let connected = dial_tcp(route.connect(&resolver)).await;
    drop(proxy_selector);
    drop(resolver);
    relay_connected(connection, target, connected).await
}

#[cfg(test)]
mod relay_tests;

fn setup_timeout(_: tokio::time::error::Elapsed) -> std::io::Error {
    std::io::Error::new(std::io::ErrorKind::TimedOut, "TUN TCP setup timed out")
}

async fn dial_tcp(
    dial: impl Future<Output = std::io::Result<crate::tcp::ingress::RoutedTcp>>,
) -> std::io::Result<(crate::tcp::ingress::RoutedTcp, tokio::time::Instant)> {
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(30);
    let routed = tokio::time::timeout_at(deadline, dial)
        .await
        .map_err(setup_timeout)??;
    Ok((routed, deadline))
}

async fn relay_connected<T: crate::async_stream::AsyncStream>(
    mut connection: T,
    target: NetLocation,
    connected: std::io::Result<(crate::tcp::ingress::RoutedTcp, tokio::time::Instant)>,
) -> std::io::Result<()> {
    use crate::control::tracked_stream::{during_flow, finish_shutdown};
    use crate::copy_bidirectional::copy_spliceable;
    use crate::tcp::relay::exchange_initial;

    let (routed, deadline) =
        connected.inspect_err(|error| warn!("Failed to connect to {}: {}", target, error))?;
    let Some(setup) = routed.setup else {
        debug!("TCP connection blocked by rules");
        return Ok(());
    };
    let mut remote = setup.client_stream;
    let flow = remote.flow().cloned();
    let prefix = routed.prefix;
    let writes = tokio::time::timeout_at(
        deadline,
        during_flow(
            flow.as_deref(),
            exchange_initial(&mut connection, &mut remote, setup.early_data, &prefix),
        ),
    )
    .await
    .map_err(setup_timeout)
    .and_then(|result| result);
    drop(prefix);

    let wire_destination = routed.wire_destination;
    if writes.is_ok() {
        // Either stack socket may need to drain unacknowledged bytes before FIN.
        match copy_spliceable(&mut connection, &mut *remote, false, None).await {
            Ok(()) => {
                debug!("TCP connection to {} completed", wire_destination);
                return Ok(());
            }
            Err(error) => debug!("TCP connection to {} error: {}", wire_destination, error),
        }
    }

    // Abandoning the stack socket requests a reset before upstream cleanup can block.
    drop(connection);
    finish_shutdown(
        flow.as_deref(),
        None,
        crate::util::shutdown_stream(&mut remote),
    )
    .await;
    writes.inspect_err(|error| warn!("Failed to connect to {}: {}", target, error))
}
