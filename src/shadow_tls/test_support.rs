use std::sync::{Arc, Mutex};

use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::address::ResolvedLocation;
use crate::async_stream::{AsyncMessageStream, AsyncStream};
use crate::client_proxy_chain::{ClientProxyChain, InitialHopEntry};
use crate::resolver::Resolver;
use crate::stream_reader::StreamReader;
use crate::tcp::socket_connector::SocketConnector;
use crate::tcp_factory::proxy_connector_impl::ProxyConnectorImpl;

#[derive(Debug)]
struct OneStreamSocket(Mutex<Option<tokio::io::DuplexStream>>);

#[async_trait::async_trait]
impl SocketConnector for OneStreamSocket {
    async fn connect(
        &self,
        _resolver: &Arc<dyn Resolver>,
        _address: &ResolvedLocation,
    ) -> std::io::Result<Box<dyn AsyncStream>> {
        Ok(Box::new(self.0.lock().unwrap().take().unwrap()))
    }

    async fn connect_udp_bidirectional(
        &self,
        _resolver: &Arc<dyn Resolver>,
        _target: ResolvedLocation,
    ) -> std::io::Result<Box<dyn AsyncMessageStream>> {
        unreachable!()
    }

    fn bind_interface(&self) -> Option<&str> {
        None
    }
}

pub(crate) fn http_client_chain(
    stream: tokio::io::DuplexStream,
    resolver: &Arc<dyn Resolver>,
) -> ClientProxyChain {
    let config: crate::config::ResolvedClientConfig =
        crate::config::test_support::from_json(serde_json::json!({
            "address": "proxy.test:8080",
            "protocol": {"type": "http"}
        }))
        .unwrap();
    let proxy = ProxyConnectorImpl::from_config(config, resolver.clone())
        .unwrap()
        .unwrap();
    ClientProxyChain::new(
        vec![InitialHopEntry::Proxy {
            socket: Arc::new(OneStreamSocket(Mutex::new(Some(stream)))),
            proxy: Box::new(proxy),
        }],
        Vec::new(),
    )
}

pub(crate) async fn send_http_reply_with_early_data(
    peer: &mut tokio::io::DuplexStream,
    early_data: &[u8],
) {
    let mut reader = StreamReader::new();
    loop {
        if reader.read_line(peer).await.unwrap().is_empty() {
            break;
        }
    }
    let mut response = b"HTTP/1.1 200 Connection established\r\n\r\n".to_vec();
    response.extend_from_slice(early_data);
    peer.write_all(&response).await.unwrap();
    peer.flush().await.unwrap();
}

pub(crate) async fn serve_http_reply_with_early_data(
    mut peer: tokio::io::DuplexStream,
    early_data: &[u8],
    expected_upload: &[u8],
) {
    send_http_reply_with_early_data(&mut peer, early_data).await;
    let mut forwarded = vec![0; expected_upload.len()];
    peer.read_exact(&mut forwarded).await.unwrap();
    assert_eq!(forwarded, expected_upload);
    peer.shutdown().await.unwrap();
}
