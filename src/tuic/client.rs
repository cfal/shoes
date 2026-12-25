use std::{io, sync::Arc, time::Duration};

use bytes::{Bytes, BytesMut};
use tokio::sync::{Semaphore, mpsc, oneshot};

use super::wire;

use crate::{
    address::{Address, NetLocation, ResolvedLocation},
    config::quic_client::ResolvedTuicClientConfig,
    quic_client::{
        session::{Generation, SETUP_TIMEOUT},
        udp::Fragment,
    },
    quic_stream::QuicStream,
    tcp::tcp_handler::TcpClientSetupResult,
};

pub(crate) use wire::MAX_PACKET;
const MAX_COMMAND_WRITERS: usize = 64;

#[derive(Clone)]
pub(crate) struct CommandWriter {
    connection: quinn::Connection,
    slots: Arc<Semaphore>,
}

impl CommandWriter {
    pub fn new(connection: quinn::Connection) -> Self {
        Self {
            connection,
            slots: Arc::new(Semaphore::new(MAX_COMMAND_WRITERS)),
        }
    }

    pub async fn send(&self, bytes: Bytes) -> io::Result<()> {
        let (permit, mut stream) = tokio::time::timeout(Duration::from_secs(5), async {
            let permit = self
                .slots
                .clone()
                .acquire_owned()
                .await
                .map_err(io::Error::other)?;
            let stream = self.connection.open_uni().await?;
            Ok::<_, io::Error>((permit, stream))
        })
        .await??;
        // Dropping a partial command sends FIN, which peers treat as a fatal
        // protocol error. Once admitted, finish independently of caller cancellation.
        // The permit bounds detached writers; connection closure releases them.
        crate::network_tasks::spawn(async move {
            let _permit = permit;
            stream.write_all(&bytes).await?;
            stream.finish()?;
            Ok::<_, io::Error>(())
        })
        .await
        .map_err(io::Error::other)?
    }
}

pub(crate) async fn authenticate(
    commands: &CommandWriter,
    config: &ResolvedTuicClientConfig,
) -> io::Result<()> {
    let uuid = config.uuid.value;
    let mut token = [0; 32];
    commands
        .connection
        .export_keying_material(&mut token, &uuid, config.password.0.as_bytes())
        .map_err(|_| io::Error::other("TUIC TLS exporter failed"))?;
    let mut request = BytesMut::from(&[wire::VERSION, wire::COMMAND_TYPE_AUTHENTICATE][..]);
    request.extend_from_slice(&uuid);
    request.extend_from_slice(&token);
    commands.send(request.freeze()).await
}

pub(crate) struct Dissociate {
    pub id: u16,
    pub completed: Option<oneshot::Sender<io::Result<()>>>,
}

pub(crate) async fn request_dissociate(
    sender: mpsc::Sender<Dissociate>,
    id: u16,
) -> io::Result<()> {
    tokio::time::timeout(Duration::from_secs(5), async move {
        let (completed, result) = oneshot::channel();
        sender
            .send(Dissociate {
                id,
                completed: Some(completed),
            })
            .await
            .map_err(|_| io::Error::from(io::ErrorKind::ConnectionAborted))?;
        result
            .await
            .map_err(|_| io::Error::from(io::ErrorKind::ConnectionAborted))?
    })
    .await?
}

pub(crate) async fn dissociate_loop(
    writer: CommandWriter,
    mut commands: mpsc::Receiver<Dissociate>,
) {
    loop {
        let command = tokio::select! {
            _ = writer.connection.closed() => return,
            command = commands.recv() => command,
        };
        let Some(command) = command else { return };
        let id = command.id.to_be_bytes();
        let result = writer
            .send(Bytes::copy_from_slice(&[
                wire::VERSION,
                wire::COMMAND_TYPE_DISSOCIATE,
                id[0],
                id[1],
            ]))
            .await;
        if let Some(completed) = command.completed {
            let _ = completed.send(result);
        }
    }
}

pub(crate) async fn heartbeat(connection: quinn::Connection, seconds: u64) {
    let mut tick = tokio::time::interval(Duration::from_secs(seconds));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    tick.tick().await;
    loop {
        tokio::select! {
            _ = connection.closed() => return,
            _ = tick.tick() => if connection.send_datagram(Bytes::from_static(&[wire::VERSION, wire::COMMAND_TYPE_HEARTBEAT])).is_err() {
                connection.close(0u32.into(), b"heartbeat failed");
                return;
            },
        }
    }
}

pub(crate) async fn connect(
    generation: Arc<Generation>,
    target: &ResolvedLocation,
) -> io::Result<TcpClientSetupResult> {
    let mut request = BytesMut::from(&[wire::VERSION, wire::COMMAND_TYPE_CONNECT][..]);
    encode_address(&mut request, target.location())?;
    let (mut send, recv) =
        tokio::time::timeout(SETUP_TIMEOUT, generation.connection().open_bi()).await??;
    tokio::time::timeout(SETUP_TIMEOUT, send.write_all(&request)).await??;
    Ok(TcpClientSetupResult {
        client_stream: Box::new(QuicStream::from(send, recv).with_owner(generation)),
        early_data: None,
    })
}

fn encode_address(out: &mut BytesMut, location: &NetLocation) -> io::Result<()> {
    validate_address(location)?;
    wire::encode_address(out, location);
    Ok(())
}

fn validate_address(location: &NetLocation) -> io::Result<()> {
    if let Address::Hostname(name) = location.address() {
        if name.is_empty() {
            return Err(invalid("empty TUIC hostname"));
        }
        if name.len() > 255 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "TUIC hostname exceeds 255 bytes",
            ));
        }
    }
    Ok(())
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

#[cfg(test)]
fn decode_address(input: &mut &[u8]) -> io::Result<Option<NetLocation>> {
    wire::decode_address(input, wire::Side::Client)
}

pub(crate) fn decode(input: &[u8]) -> io::Result<Fragment<'_>> {
    let packet = wire::decode_datagram(input, wire::Side::Client)?;
    Ok(Fragment {
        session: packet.assoc_id as u32,
        packet: packet.packet_id,
        count: packet.frag_total,
        index: packet.frag_id,
        location: packet.remote_location,
        payload: packet.payload_fragment,
    })
}

pub(crate) fn encode(
    session: u32,
    packet: u16,
    target: &NetLocation,
    payload: &[u8],
    mtu: usize,
) -> io::Result<Vec<Bytes>> {
    validate_address(target)?;
    Ok(wire::encode_datagram(
        session as u16,
        packet,
        target,
        payload,
        mtu,
        wire::Side::Client,
    )?
    .collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{quic_client::test_connection_pair, udp_fragments::UdpFragments};

    #[tokio::test]
    async fn cancelled_command_finishes_without_truncating_the_stream() {
        tokio::time::timeout(Duration::from_secs(3), async {
            let (server, client) = crate::quic_endpoint::test_endpoints();
            let (client, peer) = test_connection_pair(&server, &client).await;
            client.set_send_window(32);
            let commands = CommandWriter::new(client.clone());
            let payload = Bytes::from(vec![42; 1024]);
            let mut write = Box::pin(commands.send(payload.clone()));
            assert!(futures::poll!(&mut write).is_pending());
            drop(write);
            let mut stream = peer.accept_uni().await.unwrap();
            assert_eq!(stream.read_to_end(payload.len()).await.unwrap(), payload);
            assert!(peer.close_reason().is_none());
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn cancelled_commands_keep_their_slots_until_connection_close() {
        tokio::time::timeout(Duration::from_secs(3), async {
            let (server, endpoint) = crate::quic_endpoint::test_endpoints();
            let (client, _peer) = test_connection_pair(&server, &endpoint).await;
            client.set_send_window(0);
            let commands = CommandWriter::new(client.clone());
            for _ in 0..MAX_COMMAND_WRITERS {
                let mut write = Box::pin(commands.send(Bytes::from_static(b"pending")));
                assert!(futures::poll!(&mut write).is_pending());
            }
            assert_eq!(commands.slots.available_permits(), 0);
            let mut blocked = Box::pin(commands.send(Bytes::from_static(b"not admitted")));
            assert!(futures::poll!(&mut blocked).is_pending());
            drop(blocked);
            client.close(0u32.into(), b"done");
            while commands.slots.available_permits() != MAX_COMMAND_WRITERS {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
    }

    #[test]
    fn packets_reassemble_out_of_order_with_empty_and_full_payloads() {
        for target in ["127.0.0.1:53", "[::1]:53", "example.com:53"] {
            let target = NetLocation::from_str(target, None).unwrap();
            for length in [0, 1, 1200, 4096, 65535] {
                let payload = vec![42; length];
                let packets = encode(65535, 42, &target, &payload, 1200).unwrap();
                let mut fragments = UdpFragments::new();
                let mut result = None;
                for packet in packets.iter().rev() {
                    let fragment = decode(packet).unwrap();
                    result = fragments
                        .push(
                            (fragment.session, fragment.packet),
                            fragment.count,
                            fragment.index,
                            fragment.location,
                            fragment.payload,
                        )
                        .unwrap()
                        .or(result);
                }
                let (address, data) = result.unwrap();
                assert_eq!(address, target);
                assert_eq!(data.as_ref(), payload);
            }
        }
    }

    #[test]
    fn parser_rejects_trailing_truncated_and_addressless_first_packets() {
        let target = NetLocation::from_str("127.0.0.1:53", None).unwrap();
        let packet = encode(1, 2, &target, b"data", 1200).unwrap().remove(0);
        for length in 0..packet.len() {
            assert!(decode(&packet[..length]).is_err());
        }
        let mut extra = packet.to_vec();
        extra.push(0);
        assert!(decode(&extra).is_err());
        assert!(decode(&[5, 2, 0, 0, 0, 0, 1, 0, 0, 0, 255]).is_err());
        assert!(
            encode_address(
                &mut BytesMut::new(),
                &NetLocation::new(Address::Hostname("x".repeat(256)), 1)
            )
            .is_err()
        );
    }
}

#[cfg(test)]
mod wire_vectors;
