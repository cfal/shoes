use async_trait::async_trait;
use tokio::io::AsyncWriteExt;

use crate::address::{Address, NetLocation, ResolvedLocation};
use crate::async_stream::AsyncMessageStream;
use crate::async_stream::AsyncStream;
use crate::tcp::tcp_handler::{TcpClientHandler, TcpClientSetupResult};
use crate::util::write_all;
#[cfg(test)]
use crate::uuid_util::parse_uuid;

use super::encryption::ClientEncryption;
use super::vision_stream::{VisionStream, VisionWriteErrorPolicy};
use super::vision_transport::VisionTransport;
use super::vless_message_stream::VlessMessageStream;
use super::vless_response_stream::VlessResponseStream;
use super::vless_util::{COMMAND_MUX, COMMAND_TCP, COMMAND_UDP, vision_flow_addon_data};

pub struct VlessTcpClientHandler {
    user_id: Box<[u8]>,
    udp_enabled: bool,
    encryption: Option<ClientEncryption>,
    vision: bool,
}

impl std::fmt::Debug for VlessTcpClientHandler {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VlessTcpClientHandler")
            .field("user_id", &"<redacted>")
            .field("udp_enabled", &self.udp_enabled)
            .finish()
    }
}

impl VlessTcpClientHandler {
    #[cfg(test)]
    pub(crate) fn new(
        user_id: &str,
        udp_enabled: bool,
        encryption: Option<ClientEncryption>,
        vision: bool,
    ) -> std::io::Result<Self> {
        Self::from_uuid(
            parse_uuid(user_id)?.into_boxed_slice(),
            udp_enabled,
            encryption,
            vision,
        )
    }
    pub(crate) fn from_uuid(
        user_id: Box<[u8]>,
        udp_enabled: bool,
        encryption: Option<ClientEncryption>,
        vision: bool,
    ) -> std::io::Result<Self> {
        if vision && encryption.is_none() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "VLESS-level Vision requires native encryption",
            ));
        }
        Ok(Self {
            user_id,
            udp_enabled,
            encryption,
            vision,
        })
    }
}

#[async_trait]
impl TcpClientHandler for VlessTcpClientHandler {
    async fn setup_client_tcp_stream(
        &self,
        mut client_stream: Box<dyn AsyncStream>,
        remote_location: ResolvedLocation,
    ) -> std::io::Result<TcpClientSetupResult> {
        if let Some(encryption) = &self.encryption {
            let stream = encryption.handshake(client_stream).await?;
            if self.vision {
                return setup_vision_vless_client_stream(
                    stream,
                    &self.user_id,
                    remote_location.location(),
                    VisionWriteErrorPolicy::AcknowledgeAccepted,
                )
                .await;
            }
            client_stream = Box::new(stream);
        }
        write_request_header(
            &mut client_stream,
            &self.user_id,
            &[],
            COMMAND_TCP,
            Some(remote_location.location()),
        )
        .await?;
        client_stream.flush().await?;
        let client_stream = Box::new(VlessResponseStream::new(client_stream));

        Ok(TcpClientSetupResult {
            client_stream,
            early_data: None,
        })
    }

    fn supports_udp_over_tcp(&self) -> bool {
        self.udp_enabled // VLESS supports XUDP for UDP-over-TCP when enabled
    }

    async fn setup_client_udp_bidirectional(
        &self,
        mut client_stream: Box<dyn AsyncStream>,
        target: ResolvedLocation,
    ) -> std::io::Result<Box<dyn AsyncMessageStream>> {
        if let Some(encryption) = &self.encryption {
            let stream = encryption.handshake(client_stream).await?;
            if self.vision {
                return setup_vision_vless_udp_bidirectional(
                    stream,
                    &self.user_id,
                    target.into_location(),
                    VisionWriteErrorPolicy::AcknowledgeAccepted,
                )
                .await;
            }
            client_stream = Box::new(stream);
        }
        write_request_header(
            &mut client_stream,
            &self.user_id,
            &[],
            COMMAND_UDP,
            Some(target.location()),
        )
        .await?;
        client_stream.flush().await?;
        let response_stream = Box::new(VlessResponseStream::new(client_stream));
        let message_stream = VlessMessageStream::new(response_stream);
        Ok(Box::new(message_stream))
    }
}

pub(crate) async fn setup_vision_vless_udp_bidirectional<S>(
    mut stream: S,
    user_id: &[u8],
    target: NetLocation,
    policy: VisionWriteErrorPolicy,
) -> std::io::Result<Box<dyn AsyncMessageStream>>
where
    S: VisionTransport + 'static,
{
    stream.require_record_framing()?;
    let uuid: [u8; 16] = user_id.try_into().map_err(|_| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "VLESS UUID must be 16 bytes",
        )
    })?;
    write_request_header(
        &mut stream,
        &uuid,
        vision_flow_addon_data(),
        COMMAND_MUX,
        None,
    )
    .await?;
    stream.flush().await?;
    let vision = VisionStream::new_client(stream, uuid)?
        .with_write_error_policy(policy)
        .with_xudp();
    Ok(Box::new(crate::xudp::client_stream::XudpClientStream::new(
        Box::new(vision),
        target,
    )))
}

pub(crate) async fn setup_custom_tls_vision_vless_client_stream<S>(
    tls_stream: S,
    user_id: &[u8],
    remote_location: &NetLocation,
) -> std::io::Result<TcpClientSetupResult>
where
    S: VisionTransport + 'static,
{
    setup_vision_vless_client_stream(
        tls_stream,
        user_id,
        remote_location,
        VisionWriteErrorPolicy::Legacy,
    )
    .await
}

async fn setup_vision_vless_client_stream<S: VisionTransport + 'static>(
    mut tls_stream: S,
    user_id: &[u8],
    remote_location: &NetLocation,
    policy: VisionWriteErrorPolicy,
) -> std::io::Result<TcpClientSetupResult> {
    tls_stream.require_record_framing()?;
    write_request_header(
        &mut tls_stream,
        user_id,
        vision_flow_addon_data(),
        COMMAND_TCP,
        Some(remote_location),
    )
    .await?;
    tls_stream.flush().await?;

    let mut user_uuid = [0u8; 16];
    user_uuid.copy_from_slice(user_id);
    let vision_stream =
        VisionStream::new_client(tls_stream, user_uuid)?.with_write_error_policy(policy);

    Ok(TcpClientSetupResult {
        client_stream: Box::new(vision_stream),
        early_data: None,
    })
}

/// Encodes a VLESS request header, without a destination when `remote_location` is `None`.
/// MUX carries each destination in its XUDP frames, so its header ends after the command.
fn encode_request_header(
    user_id: &[u8],
    addon_data: &[u8],
    command: u8,
    remote_location: Option<&NetLocation>,
) -> std::io::Result<Vec<u8>> {
    if user_id.len() != 16 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "VLESS UUID must be 16 bytes",
        ));
    }

    // Version, user ID, addons and command, then port, address type and an IPv6 address.
    let mut header = Vec::with_capacity(19 + addon_data.len() + 3 + 16);
    header.push(0); // protocol version
    header.extend_from_slice(user_id);
    header.push(addon_data.len() as u8);
    header.extend_from_slice(addon_data);
    header.push(command);
    if let Some(remote_location) = remote_location {
        header.extend_from_slice(&remote_location.port().to_be_bytes());
        match remote_location.address() {
            Address::Ipv4(v4addr) => {
                header.push(1);
                header.extend_from_slice(&v4addr.octets());
            }
            Address::Ipv6(v6addr) => {
                header.push(3);
                header.extend_from_slice(&v6addr.octets());
            }
            Address::Hostname(hostname) => {
                if hostname.len() > 255 {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        format!("Hostname is too long: {hostname}"),
                    ));
                }

                header.push(2);
                header.push(hostname.len() as u8);
                header.extend_from_slice(hostname.as_bytes());
            }
        }
    }

    Ok(header)
}

async fn write_request_header<S: AsyncWriteExt + Unpin>(
    stream: &mut S,
    user_id: &[u8],
    addon_data: &[u8],
    command: u8,
    remote_location: Option<&NetLocation>,
) -> std::io::Result<()> {
    let header = encode_request_header(user_id, addon_data, command, remote_location)?;
    write_all(stream, &header).await
}

#[cfg(test)]
mod wire_vectors;
