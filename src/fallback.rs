use std::io;
use std::sync::Arc;
use tokio::io::AsyncWriteExt;

use crate::address::NetLocation;
use crate::async_stream::AsyncStream;
use crate::client_proxy_chain::ClientProxyChain;
use crate::resolver::{Resolver, resolve_addresses};
use crate::tcp::tcp_handler::{TcpClientSetupResult, TcpServerSetupResult};
use crate::tcp_factory::socket_connector_impl::connect_tcp_candidates;
use crate::util::{shutdown_stream, write_all};

pub(crate) enum Route<'a> {
    Direct(&'static str),
    ShadowTls(&'a ClientProxyChain),
}

pub(crate) async fn relay<S: AsyncStream + 'static>(
    client: S,
    location: &NetLocation,
    resolver: &Arc<dyn Resolver>,
    route: Route<'_>,
    prefix: &[&[u8]],
) -> io::Result<TcpServerSetupResult> {
    let (protocol, mut dest): (_, Box<dyn AsyncStream>) = match route {
        Route::Direct(protocol) => {
            let addresses = resolve_addresses(resolver, location).await?;
            let stream = connect_tcp_candidates(addresses, |address| {
                // Keeps socket creation failures local to each candidate.
                Ok(async move {
                    let socket = crate::socket_util::new_tcp_socket(None, address.is_ipv6())?;
                    socket.connect(address).await
                })
            })
            .await?;
            (protocol, Box::new(stream))
        }
        Route::ShadowTls(chain) => {
            let TcpClientSetupResult {
                client_stream,
                early_data,
            } = chain
                .connect_tcp(location.clone().into(), resolver)
                .await
                .map_err(|e| {
                    io::Error::new(
                        io::ErrorKind::ConnectionRefused,
                        format!("SHADOWTLS FALLBACK: Failed to connect to handshake server: {e}"),
                    )
                })?;
            // The handshake server waits for a ClientHello.
            debug_assert!(
                early_data.is_none(),
                "unexpected early_data from handshake server connection"
            );
            ("SHADOWTLS", client_stream)
        }
    };

    if prefix.iter().any(|bytes| !bytes.is_empty()) {
        for bytes in prefix {
            write_all(&mut dest, bytes).await?;
        }
        dest.flush().await?;
    }

    Ok(TcpServerSetupResult::Session(Box::pin(copy_connected(
        client, dest, false, protocol,
    ))))
}

pub(crate) async fn copy_connected(
    mut client: impl AsyncStream,
    mut dest: Box<dyn AsyncStream>,
    flush_client: bool,
    protocol: &'static str,
) {
    let result = crate::copy_bidirectional::copy_spliceable(
        &mut client,
        &mut *dest,
        flush_client,
        Some(crate::util::SHUTDOWN_TIMEOUT),
    )
    .await;
    futures::join!(shutdown_stream(&mut client), shutdown_stream(&mut dest));
    if let Err(e) = result {
        log::debug!("{protocol} FALLBACK: Connection ended: {e}");
    }
}
