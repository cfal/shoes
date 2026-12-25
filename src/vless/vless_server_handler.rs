use std::sync::Arc;

use async_trait::async_trait;
use log::debug;
use subtle::ConstantTimeEq;
use tokio::io::AsyncWriteExt;

use crate::address::NetLocation;
use crate::async_stream::AsyncStream;
use crate::client_proxy_selector::ClientProxySelector;
use crate::h2mux::handle_h2mux_session;
use crate::resolver::Resolver;
use crate::special_destination::{
    SpecialDestinationAction as Action, SpecialDestinationProtocol, special_destination_action,
};
use crate::stream_reader::StreamReader;
use crate::tcp::tcp_handler::{TcpServerHandler, TcpServerSetupResult};
use crate::util::write_all;
#[cfg(test)]
use crate::uuid_util::parse_uuid;
use crate::xudp::XudpMessageStream;

use super::encryption::ServerEncryption;
use super::vision_stream::{VisionStream, VisionWriteErrorPolicy};
use super::vision_transport::VisionTransport;
use super::vless_message_stream::VlessMessageStream;
use super::vless_util::{
    COMMAND_MUX, COMMAND_TCP, COMMAND_UDP, XTLS_VISION_FLOW, parse_addons_from_reader,
    parse_remote_location_from_reader,
};

pub struct VlessTcpServerHandler {
    user_id: Box<[u8]>,
    udp_enabled: bool,
    proxy_selector: Arc<ClientProxySelector>,
    resolver: Arc<dyn Resolver>,
    fallback: Option<NetLocation>,
    encryption: Option<Arc<ServerEncryption>>,
    vision: bool,
}

impl std::fmt::Debug for VlessTcpServerHandler {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VlessTcpServerHandler")
            .field("user_id", &"<redacted>")
            .field("udp_enabled", &self.udp_enabled)
            .field("fallback", &self.fallback)
            .finish()
    }
}

impl VlessTcpServerHandler {
    #[cfg(test)]
    pub(crate) fn new(
        user_id: &str,
        udp_enabled: bool,
        proxy_selector: Arc<ClientProxySelector>,
        resolver: Arc<dyn Resolver>,
        fallback: Option<NetLocation>,
        encryption: Option<Arc<ServerEncryption>>,
        vision: bool,
    ) -> std::io::Result<Self> {
        Self::from_uuid(
            parse_uuid(user_id)?.into_boxed_slice(),
            udp_enabled,
            proxy_selector,
            resolver,
            fallback,
            encryption,
            vision,
        )
    }
    pub(crate) fn from_uuid(
        user_id: Box<[u8]>,
        udp_enabled: bool,
        proxy_selector: Arc<ClientProxySelector>,
        resolver: Arc<dyn Resolver>,
        fallback: Option<NetLocation>,
        encryption: Option<Arc<ServerEncryption>>,
        vision: bool,
    ) -> std::io::Result<Self> {
        if (vision && encryption.is_none()) || (encryption.is_some() && fallback.is_some()) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "Native VLESS Vision requires encryption; native encryption does not support fallback",
            ));
        }
        Ok(Self {
            user_id,
            udp_enabled,
            proxy_selector,
            resolver,
            fallback,
            encryption,
            vision,
        })
    }
}

const SERVER_RESPONSE_HEADER: &[u8] = &[
    0u8, // version
    0u8, // addons length
];

async fn vless_fallback_to_dest<S: AsyncStream + 'static>(
    client_stream: S,
    reader: StreamReader,
    fallback: &NetLocation,
    resolver: &Arc<dyn Resolver>,
) -> std::io::Result<TcpServerSetupResult> {
    crate::fallback::relay(
        client_stream,
        fallback,
        resolver,
        crate::fallback::Route::Direct("VLESS"),
        &[reader.unparsed_data()],
    )
    .await
}

/// The outcome of reading the version and the user ID of a request.
enum Authentication<S> {
    /// The request carries the configured user ID. The reader holds what follows it.
    User {
        stream: S,
        reader: StreamReader,
        user_id: [u8; 16],
    },
    /// Another client sent the request, which is now relayed to the fallback.
    Relayed(TcpServerSetupResult),
}

/// Reads the version and the user ID of a request. Another version or another user ID sends
/// every byte read so far to the fallback, or is rejected when no fallback is configured.
/// A request that ends before its first byte, or a version 0 request that ends before its
/// user ID is complete, is rejected either way.
/// `before_relay` runs before the fallback reads from the stream.
async fn authenticate<S, F>(
    mut stream: S,
    user_id: &[u8],
    fallback: Option<(&NetLocation, &Arc<dyn Resolver>)>,
    before_relay: F,
) -> std::io::Result<Authentication<S>>
where
    S: AsyncStream + 'static,
    F: FnOnce(&mut S),
{
    let mut reader = StreamReader::new_with_buffer_size(800);
    let client_version = reader.peek_u8(&mut stream).await?;
    let rejection = if client_version == 0 {
        let header = reader.peek_slice(&mut stream, 17).await?;
        // Takes the same time for every unknown user ID.
        if user_id.ct_eq(&header[1..]).unwrap_u8() == 1 {
            let mut request_user_id = [0u8; 16];
            request_user_id.copy_from_slice(&header[1..]);
            reader.consume(17);
            return Ok(Authentication::User {
                stream,
                reader,
                user_id: request_user_id,
            });
        }
        debug!("VLESS UUID mismatch");
        std::io::Error::other("Unknown user id")
    } else {
        debug!("VLESS version mismatch: expected 0, got {client_version}");
        std::io::Error::other(format!(
            "invalid client protocol version, expected 0, got {client_version}"
        ))
    };
    let Some((fallback, resolver)) = fallback else {
        return Err(rejection);
    };
    before_relay(&mut stream);
    Ok(Authentication::Relayed(
        vless_fallback_to_dest(stream, reader, fallback, resolver).await?,
    ))
}

#[async_trait]
impl TcpServerHandler for VlessTcpServerHandler {
    async fn setup_server_stream(
        &self,
        mut server_stream: Box<dyn AsyncStream>,
    ) -> std::io::Result<TcpServerSetupResult> {
        if let Some(encryption) = &self.encryption {
            let stream = encryption.handshake(server_stream).await?;
            if self.vision {
                return setup_vision_vless_server_stream(
                    stream,
                    &self.user_id,
                    self.udp_enabled,
                    self.proxy_selector.clone(),
                    &self.resolver,
                    None,
                    VisionWriteErrorPolicy::AcknowledgeAccepted,
                )
                .await;
            }
            server_stream = Box::new(stream);
        }
        let (mut server_stream, mut stream_reader) = match authenticate(
            server_stream,
            &self.user_id,
            self.fallback
                .as_ref()
                .map(|fallback| (fallback, &self.resolver)),
            |_| {},
        )
        .await?
        {
            Authentication::User { stream, reader, .. } => (stream, reader),
            Authentication::Relayed(result) => return Ok(result),
        };

        let addon_length = stream_reader.read_u8(&mut server_stream).await?;
        if addon_length > 0 {
            let message = if self.encryption.is_some() {
                "VLESS addons not supported in current configuration, set vision: true on this VLESS server for VISION support"
            } else {
                "VLESS addons not supported in current configuration, use TLS protocol config for VISION support"
            };
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                message,
            ));
        }

        let instruction = stream_reader.read_u8(&mut server_stream).await?;

        match instruction {
            COMMAND_TCP => {
                let remote_location =
                    parse_remote_location_from_reader(&mut stream_reader, &mut server_stream)
                        .await?;

                match special_destination_action(
                    SpecialDestinationProtocol::Vless,
                    &remote_location,
                ) {
                    Action::H2Mux => {
                        // Send VLESS success response before spawning h2mux session
                        write_all(&mut server_stream, SERVER_RESPONSE_HEADER).await?;
                        server_stream.flush().await?;

                        let proxy_selector = self.proxy_selector.clone();
                        let resolver = self.resolver.clone();
                        let udp_enabled = self.udp_enabled;

                        // Pass any unparsed data for the h2mux session
                        let initial_data = stream_reader.unparsed_data_owned();

                        return Ok(TcpServerSetupResult::Session(Box::pin(async move {
                            if let Err(e) = handle_h2mux_session(
                                server_stream,
                                initial_data,
                                udp_enabled,
                                proxy_selector,
                                resolver,
                            )
                            .await
                            {
                                debug!("H2MUX session ended: {}", e);
                            }
                        })));
                    }
                    // VLESS carries UDP in its own command, so the UDP-over-TCP names are forwarded as written.
                    Action::Forward | Action::RejectH2Mux | Action::UotV1 | Action::UotV2 => {}
                }

                let unparsed_data = stream_reader.unparsed_data();

                Ok(TcpServerSetupResult::TcpForward {
                    connection_failure_response: None,
                    remote_location,
                    stream: server_stream,
                    need_initial_flush: self.encryption.is_some(),
                    connection_success_response: Some(
                        SERVER_RESPONSE_HEADER.to_vec().into_boxed_slice(),
                    ),
                    initial_remote_data: if unparsed_data.is_empty() {
                        None
                    } else {
                        Some(unparsed_data.to_vec().into_boxed_slice())
                    },
                    proxy_selector: self.proxy_selector.clone(),
                })
            }
            COMMAND_UDP => {
                if !self.udp_enabled {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        "UDP not enabled",
                    ));
                }

                let remote_location =
                    parse_remote_location_from_reader(&mut stream_reader, &mut server_stream)
                        .await?;
                let unparsed_data = stream_reader.unparsed_data();

                write_all(&mut server_stream, SERVER_RESPONSE_HEADER).await?;
                let mut vless_stream = VlessMessageStream::new(server_stream);
                if !unparsed_data.is_empty() {
                    vless_stream.feed_initial_read_data(unparsed_data)?;
                }

                Ok(TcpServerSetupResult::BidirectionalUdp {
                    remote_location,
                    stream: Box::new(vless_stream),
                    need_initial_flush: self.encryption.is_some(),
                    proxy_selector: self.proxy_selector.clone(),
                })
            }
            COMMAND_MUX => {
                if !self.udp_enabled {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        "MUX/XUDP requires UDP to be enabled",
                    ));
                }

                // MUX/XUDP: Destination comes in XUDP frames, not VLESS header
                let unparsed_data = stream_reader.unparsed_data();
                write_all(&mut server_stream, SERVER_RESPONSE_HEADER).await?;
                let mut xudp_stream = XudpMessageStream::new(server_stream);
                if !unparsed_data.is_empty() {
                    xudp_stream.feed_initial_read_data(unparsed_data)?;
                }

                Ok(TcpServerSetupResult::SessionBasedUdp {
                    stream: Box::new(xudp_stream),
                    need_initial_flush: self.encryption.is_some(),
                    proxy_selector: self.proxy_selector.clone(),
                })
            }
            unknown_protocol_type => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    format!("Unknown requested protocol: {unknown_protocol_type}"),
                ));
            }
        }
    }
}

/// Sets up legacy Vision over a record-preserving TLS transport.
pub(crate) async fn setup_custom_tls_vision_vless_server_stream<S>(
    tls_stream: S,
    user_id: &[u8],
    udp_enabled: bool,
    proxy_selector: Arc<ClientProxySelector>,
    resolver: &Arc<dyn Resolver>,
    fallback: Option<NetLocation>,
) -> std::io::Result<TcpServerSetupResult>
where
    S: VisionTransport + 'static,
{
    setup_vision_vless_server_stream(
        tls_stream,
        user_id,
        udp_enabled,
        proxy_selector,
        resolver,
        fallback,
        VisionWriteErrorPolicy::Legacy,
    )
    .await
}

async fn setup_vision_vless_server_stream<S: VisionTransport + 'static>(
    tls_stream: S,
    user_id: &[u8],
    udp_enabled: bool,
    proxy_selector: Arc<ClientProxySelector>,
    resolver: &Arc<dyn Resolver>,
    fallback: Option<NetLocation>,
    policy: VisionWriteErrorPolicy,
) -> std::io::Result<TcpServerSetupResult> {
    let native_encryption = policy == VisionWriteErrorPolicy::AcknowledgeAccepted;
    tls_stream.require_record_framing()?;
    let (mut tls_stream, mut stream_reader, user_uuid) = match authenticate(
        tls_stream,
        user_id,
        fallback.as_ref().map(|fallback| (fallback, resolver)),
        VisionTransport::allow_streaming_reads,
    )
    .await?
    {
        Authentication::User {
            stream,
            reader,
            user_id,
        } => (stream, reader, user_id),
        Authentication::Relayed(result) => return Ok(result),
    };

    let addon_length = stream_reader.read_u8(&mut tls_stream).await?;
    let flow = if addon_length > 0 {
        parse_addons_from_reader(&mut stream_reader, &mut tls_stream, addon_length).await?
    } else {
        String::new()
    };

    let instruction = stream_reader.read_u8(&mut tls_stream).await?;

    match instruction {
        COMMAND_TCP => {
            if flow != XTLS_VISION_FLOW {
                return Err(std::io::Error::other("expected vision flow for TCP"));
            }

            debug!("Parsing remote location...");
            let remote_location =
                parse_remote_location_from_reader(&mut stream_reader, &mut tls_stream).await?;
            if native_encryption
                && special_destination_action(
                    SpecialDestinationProtocol::VlessNativeVision,
                    &remote_location,
                ) == Action::RejectH2Mux
            {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "Native VLESS Vision does not support H2MUX",
                ));
            }
            debug!("Remote location parsed: {}", remote_location);
            let unparsed_data = stream_reader.unparsed_data();

            debug!("Creating VISION stream (Custom TLS) for flow: {}", flow);
            let vision_stream = VisionStream::new_server(tls_stream, user_uuid, unparsed_data)?
                .with_write_error_policy(policy);

            Ok(TcpServerSetupResult::TcpForward {
                connection_failure_response: None,
                remote_location,
                stream: Box::new(vision_stream),
                need_initial_flush: false,
                connection_success_response: None, // VisionStream will send VLESS response with first write
                initial_remote_data: None,         // Data fed to VisionStream instead
                proxy_selector: proxy_selector.clone(),
            })
        }
        COMMAND_UDP => {
            if native_encryption && !flow.is_empty() {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "VLESS command-2 UDP requires an empty flow with native encryption",
                ));
            }
            if !udp_enabled {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "UDP not enabled",
                ));
            }

            debug!("Parsing remote location...");
            let remote_location =
                parse_remote_location_from_reader(&mut stream_reader, &mut tls_stream).await?;
            debug!("Remote location parsed: {}", remote_location);
            let unparsed_data = stream_reader.unparsed_data();

            tls_stream.allow_streaming_reads();
            write_all(&mut tls_stream, SERVER_RESPONSE_HEADER).await?;
            let mut vless_stream = VlessMessageStream::new(tls_stream);
            if !unparsed_data.is_empty() {
                vless_stream.feed_initial_read_data(unparsed_data)?;
            }

            Ok(TcpServerSetupResult::BidirectionalUdp {
                remote_location,
                stream: Box::new(vless_stream),
                need_initial_flush: native_encryption,
                proxy_selector: proxy_selector.clone(),
            })
        }
        COMMAND_MUX => {
            if !udp_enabled {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "MUX/XUDP requires UDP to be enabled",
                ));
            }
            // MUX/XUDP: Destination is NOT in the VLESS header - it comes in XUDP frames
            debug!("MUX/XUDP: No destination in VLESS header (destinations come in XUDP frames)");
            let unparsed_data = stream_reader.unparsed_data();

            if flow == XTLS_VISION_FLOW {
                debug!("Creating VISION+XUDP stream (Custom TLS) with session-based UDP sockets");

                // Create VISION stream (will send VLESS response automatically on first write)
                let vision_stream =
                    VisionStream::new_xudp_server(tls_stream, user_uuid, unparsed_data)?
                        .with_write_error_policy(policy);

                // Wrap VISION stream in XUDP stream
                let xudp_stream = XudpMessageStream::new(Box::new(vision_stream));

                Ok(TcpServerSetupResult::SessionBasedUdp {
                    stream: Box::new(xudp_stream),
                    need_initial_flush: false, // VisionStream sends VLESS response on first write
                    proxy_selector: proxy_selector.clone(),
                })
            } else {
                debug!(
                    "Creating XUDP stream (Custom TLS, no VISION) with session-based UDP sockets"
                );

                tls_stream.allow_streaming_reads();
                // Send VLESS response header immediately
                write_all(&mut tls_stream, SERVER_RESPONSE_HEADER).await?;

                // Wrap TLS stream in XUDP stream
                let mut xudp_stream = XudpMessageStream::new(Box::new(tls_stream));

                // Feed any unparsed data to XUDP stream
                if !unparsed_data.is_empty() {
                    xudp_stream.feed_initial_read_data(unparsed_data)?;
                }

                Ok(TcpServerSetupResult::SessionBasedUdp {
                    stream: Box::new(xudp_stream),
                    need_initial_flush: native_encryption,
                    proxy_selector,
                })
            }
        }
        unknown_protocol_type => Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("Unknown requested protocol: {unknown_protocol_type}"),
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::address::Address;
    use crate::async_stream::AsyncPing;
    use crate::h2mux::{MUX_DESTINATION_HOST, MUX_DESTINATION_PORT};
    use crate::resolver::NativeResolver;
    use std::future::Future;
    use std::io;
    use std::pin::Pin;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::task::{Context, Poll};
    use std::time::Duration;
    use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream, ReadBuf};

    const USER_ID: &str = "b0e80a62-8a51-47f0-91f1-f0f7faf8d9d4";
    const VISION_FLOW: &[u8] = b"\x0a\x10xtls-rprx-vision";
    const LOCALHOST_80: &[u8] = &[0, 80, 1, 127, 0, 0, 1];

    fn handler(udp_enabled: bool, fallback: Option<NetLocation>) -> VlessTcpServerHandler {
        VlessTcpServerHandler::new(
            USER_ID,
            udp_enabled,
            Arc::new(ClientProxySelector::new(Vec::new())),
            Arc::new(NativeResolver::new()),
            fallback,
            None,
            false,
        )
        .unwrap()
    }

    fn request(user_id: &[u8], addon: &[u8], command: u8, destination: &[u8]) -> Vec<u8> {
        let mut request = vec![0];
        request.extend_from_slice(user_id);
        request.push(addon.len() as u8);
        request.extend_from_slice(addon);
        request.push(command);
        request.extend_from_slice(destination);
        request
    }

    /// Requests that fail authentication, before their command would be read.
    fn rejected_requests() -> Vec<(&'static str, Vec<u8>)> {
        let mut requests = Vec::new();
        for (name, command, destination) in [
            ("wrong user id, TCP", COMMAND_TCP, LOCALHOST_80),
            (
                "wrong user id, UDP",
                COMMAND_UDP,
                &[0, 53, 1, 127, 0, 0, 1][..],
            ),
            ("wrong user id, MUX", COMMAND_MUX, &[][..]),
        ] {
            let mut probe = request(&[0x42; 16], &[], command, destination);
            probe.extend_from_slice(b"payload after the header");
            requests.push((name, probe));
        }
        requests.push((
            "non-VLESS version",
            b"GET / HTTP/1.1\r\nHost: front.example\r\n\r\n".to_vec(),
        ));
        requests
    }

    async fn fallback_listener() -> (tokio::net::TcpListener, NetLocation) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let fallback = NetLocation::new(
            Address::Ipv4(std::net::Ipv4Addr::LOCALHOST),
            listener.local_addr().unwrap().port(),
        );
        (listener, fallback)
    }

    fn outcome(setup: io::Result<TcpServerSetupResult>) -> &'static str {
        match setup {
            Ok(TcpServerSetupResult::TcpForward { .. }) => "TCP",
            Ok(TcpServerSetupResult::BidirectionalUdp { .. }) => "UDP",
            Ok(TcpServerSetupResult::SessionBasedUdp { .. }) => "MUX",
            Ok(TcpServerSetupResult::Session(_)) => "session",
            Ok(_) => "other",
            Err(_) => "error",
        }
    }

    async fn assert_fallback_is_idle(listener: &tokio::net::TcpListener, context: &str) {
        assert!(
            futures::poll!(std::pin::pin!(listener.accept())).is_pending(),
            "{context}: the fallback received a connection"
        );
    }

    /// Writes the request and closes the client's writing side, so that the server reads EOF after it.
    async fn sent_request(bytes: &[u8]) -> (DuplexStream, DuplexStream) {
        let (server_io, mut client) = tokio::io::duplex(4096);
        client.write_all(bytes).await.unwrap();
        client.shutdown().await.unwrap();
        (server_io, client)
    }

    /// Checks that the fallback receives the probe and the later bytes once, and that its reply returns.
    async fn assert_relayed_once(
        listener: tokio::net::TcpListener,
        client: &mut DuplexStream,
        session: Pin<Box<dyn Future<Output = ()> + Send>>,
        probe: &[u8],
        name: &str,
    ) {
        let (mut origin, _) = listener.accept().await.unwrap();

        let mut forwarded = vec![0; probe.len()];
        // Setup sends the first byte before the session is polled.
        origin.read_exact(&mut forwarded[..1]).await.unwrap();
        let session = tokio::spawn(session);
        origin.read_exact(&mut forwarded[1..]).await.unwrap();
        assert_eq!(forwarded, probe, "{name}");
        client.write_all(b" and later bytes").await.unwrap();
        let mut later = [0; 16];
        origin.read_exact(&mut later).await.unwrap();
        assert_eq!(&later, b" and later bytes", "{name}");

        origin.write_all(b"camouflage reply").await.unwrap();
        origin.shutdown().await.unwrap();
        let mut reply = [0; 16];
        client.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply, b"camouflage reply", "{name}");
        client.shutdown().await.unwrap();
        assert_eq!(client.read(&mut [0; 1]).await.unwrap(), 0, "{name}");
        session.await.unwrap();
    }

    /// A duplex stream that remembers whether streaming reads were allowed before it was relayed.
    struct RecordingTransport {
        stream: DuplexStream,
        streaming_reads: Arc<AtomicBool>,
    }

    impl AsyncRead for RecordingTransport {
        fn poll_read(
            self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            Pin::new(&mut self.get_mut().stream).poll_read(cx, buf)
        }
    }

    impl AsyncWrite for RecordingTransport {
        fn poll_write(
            self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            Pin::new(&mut self.get_mut().stream).poll_write(cx, buf)
        }

        fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.get_mut().stream).poll_flush(cx)
        }

        fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.get_mut().stream).poll_shutdown(cx)
        }
    }

    impl AsyncPing for RecordingTransport {
        fn supports_ping(&self) -> bool {
            false
        }
    }

    impl AsyncStream for RecordingTransport {}

    impl VisionTransport for RecordingTransport {
        fn is_client(&self) -> bool {
            false
        }

        fn is_server(&self) -> bool {
            true
        }

        fn require_record_framing(&self) -> io::Result<()> {
            Ok(())
        }

        fn allow_streaming_reads(&mut self) {
            self.streaming_reads.store(true, Ordering::SeqCst);
        }

        fn start_raw_read(&mut self) -> io::Result<()> {
            Ok(())
        }

        fn start_raw_write(&mut self, _final_plaintext: &[u8]) -> io::Result<()> {
            Ok(())
        }

        fn poll_drain_encrypted(&mut self, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    /// Returns the setup result and whether streaming reads were allowed on the transport.
    async fn setup_vision(
        server_io: DuplexStream,
        udp_enabled: bool,
        fallback: Option<NetLocation>,
        policy: VisionWriteErrorPolicy,
    ) -> (io::Result<TcpServerSetupResult>, bool) {
        let streaming_reads = Arc::new(AtomicBool::new(false));
        let resolver: Arc<dyn Resolver> = Arc::new(NativeResolver::new());
        let result = setup_vision_vless_server_stream(
            RecordingTransport {
                stream: server_io,
                streaming_reads: streaming_reads.clone(),
            },
            &parse_uuid(USER_ID).unwrap(),
            udp_enabled,
            Arc::new(ClientProxySelector::new(Vec::new())),
            &resolver,
            fallback,
            policy,
        )
        .await;
        (result, streaming_reads.load(Ordering::SeqCst))
    }

    #[tokio::test]
    async fn h2mux_response_is_flushed_before_session_handoff() {
        use crate::async_stream::test_streams::FlushGatedStream;

        tokio::time::timeout(Duration::from_secs(5), async {
            let (server_io, mut client) = tokio::io::duplex(4096);
            let mut request = vec![0];
            request.extend_from_slice(&parse_uuid(USER_ID).unwrap());
            request.extend_from_slice(&[0, COMMAND_TCP]);
            request.extend_from_slice(&MUX_DESTINATION_PORT.to_be_bytes());
            request.extend_from_slice(&[2, MUX_DESTINATION_HOST.len() as u8]);
            request.extend_from_slice(MUX_DESTINATION_HOST.as_bytes());
            client.write_all(&request).await.unwrap();

            let setup = handler(false, None)
                .setup_server_stream(Box::new(FlushGatedStream::new(server_io)))
                .await
                .unwrap();
            assert!(matches!(setup, TcpServerSetupResult::Session(_)));
            let mut response = [0; 2];
            client.read_exact(&mut response).await.unwrap();
            assert_eq!(&response, SERVER_RESPONSE_HEADER);
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn failed_authentication_relays_every_byte_to_the_fallback() {
        tokio::time::timeout(Duration::from_secs(5), async {
            for (name, probe) in rejected_requests() {
                let (listener, fallback) = fallback_listener().await;
                let (server_io, mut client) = tokio::io::duplex(4096);
                client.write_all(&probe).await.unwrap();
                let setup = handler(false, Some(fallback))
                    .setup_server_stream(Box::new(server_io))
                    .await
                    .unwrap();
                let TcpServerSetupResult::Session(session) = setup else {
                    panic!("{name}: expected a fallback session");
                };
                assert_relayed_once(listener, &mut client, session, &probe, name).await;
            }
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn failed_authentication_without_a_fallback_is_an_error() {
        tokio::time::timeout(Duration::from_secs(5), async {
            for (name, probe) in rejected_requests() {
                let (server_io, mut client) = tokio::io::duplex(4096);
                client.write_all(&probe).await.unwrap();
                assert!(
                    handler(false, None)
                        .setup_server_stream(Box::new(server_io))
                        .await
                        .is_err(),
                    "{name}"
                );
            }
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn vision_failed_authentication_takes_the_same_fallback_decision() {
        tokio::time::timeout(Duration::from_secs(5), async {
            for (name, probe) in rejected_requests() {
                let (listener, fallback) = fallback_listener().await;
                let (server_io, mut client) = tokio::io::duplex(4096);
                client.write_all(&probe).await.unwrap();
                let (setup, streaming_reads) = setup_vision(
                    server_io,
                    false,
                    Some(fallback),
                    VisionWriteErrorPolicy::Legacy,
                )
                .await;
                let TcpServerSetupResult::Session(session) = setup.unwrap() else {
                    panic!("{name}: expected a fallback session");
                };
                // Only the handoff to the fallback allows streaming reads on this path.
                assert!(
                    streaming_reads,
                    "{name}: the fallback relay did not allow streaming reads"
                );
                assert_relayed_once(listener, &mut client, session, &probe, name).await;

                for policy in [
                    VisionWriteErrorPolicy::Legacy,
                    VisionWriteErrorPolicy::AcknowledgeAccepted,
                ] {
                    let (server_io, _client) = sent_request(&probe).await;
                    let (setup, streaming_reads) =
                        setup_vision(server_io, false, None, policy).await;
                    assert!(setup.is_err(), "{name}: expected a rejected request");
                    assert!(
                        !streaming_reads,
                        "{name}: nothing is relayed without a fallback"
                    );
                }
            }
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn known_users_do_not_reach_the_fallback_whatever_happens_next() {
        tokio::time::timeout(Duration::from_secs(5), async {
            let user_id = parse_uuid(USER_ID).unwrap();
            // The name, the request, whether UDP is enabled, then the outcome on the plain
            // path and on the Vision path.
            for (name, bytes, udp_enabled, plain, vision) in [
                (
                    "TCP",
                    request(&user_id, &[], COMMAND_TCP, LOCALHOST_80),
                    true,
                    "TCP",
                    "error",
                ),
                (
                    "TCP with the Vision flow",
                    request(&user_id, VISION_FLOW, COMMAND_TCP, LOCALHOST_80),
                    true,
                    "error",
                    "TCP",
                ),
                (
                    "UDP",
                    request(&user_id, &[], COMMAND_UDP, LOCALHOST_80),
                    true,
                    "UDP",
                    "UDP",
                ),
                (
                    "MUX",
                    request(&user_id, &[], COMMAND_MUX, &[]),
                    true,
                    "MUX",
                    "MUX",
                ),
                (
                    "MUX with the Vision flow",
                    request(&user_id, VISION_FLOW, COMMAND_MUX, &[]),
                    true,
                    "error",
                    "MUX",
                ),
                (
                    "UDP when UDP is disabled",
                    request(&user_id, &[], COMMAND_UDP, LOCALHOST_80),
                    false,
                    "error",
                    "error",
                ),
                (
                    "unknown command",
                    request(&user_id, &[], 9, &[]),
                    true,
                    "error",
                    "error",
                ),
                (
                    "a request shorter than the user ID",
                    vec![0; 10],
                    true,
                    "error",
                    "error",
                ),
            ] {
                let (listener, fallback) = fallback_listener().await;
                let (server_io, _client) = sent_request(&bytes).await;
                let setup = handler(udp_enabled, Some(fallback.clone()))
                    .setup_server_stream(Box::new(server_io))
                    .await;
                assert_eq!(outcome(setup), plain, "plain: {name}");
                assert_fallback_is_idle(&listener, &format!("plain: {name}")).await;

                // Native Vision cannot be configured with a fallback.
                for (policy, with_fallback) in [
                    (VisionWriteErrorPolicy::Legacy, Some(fallback)),
                    (VisionWriteErrorPolicy::AcknowledgeAccepted, None),
                ] {
                    let (server_io, _client) = sent_request(&bytes).await;
                    let (setup, _) =
                        setup_vision(server_io, udp_enabled, with_fallback, policy).await;
                    assert_eq!(outcome(setup), vision, "vision: {name}");
                    assert_fallback_is_idle(&listener, &format!("vision: {name}")).await;
                }
            }
        })
        .await
        .unwrap();
    }
}
