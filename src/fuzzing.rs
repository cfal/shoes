//! Checks run by the fuzz targets in `fuzz/`. Each function panics when a parser breaks one of
//! its invariants, so the parsers themselves stay private.

use std::future::Future;
use std::io::{self, Write};
use std::pin::Pin;
use std::task::{Context, Poll};

use bytes::{BufMut, Bytes, BytesMut};
use futures::FutureExt;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, ReadBuf};

use crate::address::{Address, NetLocation};
use crate::async_stream::{AsyncPing, AsyncStream};
use crate::tls::wire::{ParsedClientHello, read_client_hello};
use crate::udp_fragments::{MAX_UDP_PAYLOAD, UdpFragments};
use crate::xudp::frame::{FrameMetadata, SessionStatus, decode_frame};
use crate::{hysteria2_server, quic_client, rule_set, tuic_server, uot};

/// Heap available to one rule set, enough for the fixed 64 MiB regex reserve.
pub const RULE_SET_MEMORY: usize = 128 * 1024 * 1024;

/// A TUIC or Hysteria2 UDP message as either the client or the server decoded it.
#[derive(Debug, PartialEq)]
pub(crate) struct Datagram<'a> {
    pub session: u32,
    pub packet: u16,
    pub index: u8,
    pub count: u8,
    pub location: Option<NetLocation>,
    pub payload: &'a [u8],
}

/// Resolves a read of in-memory input, which never has a reason to wait.
pub(crate) fn now<T>(future: impl Future<Output = T>) -> T {
    future
        .now_or_never()
        .expect("parser waited on complete input")
}

/// Yields at most `chunk` bytes per read, then EOF.
struct Input {
    bytes: Vec<u8>,
    position: usize,
    chunk: usize,
}

impl AsyncRead for Input {
    fn poll_read(
        mut self: Pin<&mut Self>,
        _: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let start = self.position;
        let len = self
            .chunk
            .min(buf.remaining())
            .min(self.bytes.len() - start);
        buf.put_slice(&self.bytes[start..start + len]);
        self.position += len;
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for Input {
    fn poll_write(self: Pin<&mut Self>, _: &mut Context<'_>, _: &[u8]) -> Poll<io::Result<usize>> {
        panic!("ClientHello parsing must not write");
    }
    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

impl AsyncPing for Input {
    fn supports_ping(&self) -> bool {
        false
    }
}

impl AsyncStream for Input {}

/// Returns the parsed ClientHello and every byte the parser left for its caller.
fn parse_client_hello(bytes: &[u8], chunk: usize) -> Option<(ParsedClientHello, Vec<u8>)> {
    now(async {
        let mut stream: Box<dyn AsyncStream> = Box::new(Input {
            bytes: bytes.to_vec(),
            position: 0,
            chunk,
        });
        let hello = read_client_hello(&mut stream).await.ok()?;
        let mut rest = hello.client_reader.unparsed_data().to_vec();
        stream.read_to_end(&mut rest).await.unwrap();
        Some((hello, rest))
    })
}

/// Fields that do not depend on how the message was split into records.
fn hello_fields(hello: &ParsedClientHello) -> (&[u8], [u8; 4], Option<&str>, bool, bool) {
    (
        &hello.client_hello_record,
        [
            hello.client_hello_record_legacy_version_major,
            hello.client_hello_record_legacy_version_minor,
            hello.client_hello_content_version_major,
            hello.client_hello_content_version_minor,
        ],
        hello.requested_server_name.as_deref(),
        hello.supports_tls13,
        hello.acme_alpn,
    )
}

pub fn client_hello(data: &[u8]) {
    let parsed = parse_client_hello(data, usize::MAX);
    let bytewise = parse_client_hello(data, 1);
    assert_eq!(parsed.is_some(), bytewise.is_some());
    let (Some((hello, rest)), Some((bytewise, bytewise_rest))) = (parsed, bytewise) else {
        return;
    };
    let frame = &hello.client_hello_frame;
    let record = &hello.client_hello_record;
    assert_eq!([frame.as_slice(), &rest].concat(), data);
    assert_eq!(hello_fields(&hello), hello_fields(&bytewise));
    assert_eq!(frame, &bytewise.client_hello_frame);
    assert_eq!(rest, bytewise_rest);
    assert!(parse_client_hello(&frame[..frame.len() - 1], usize::MAX).is_none());

    // A message holds at most 65535 bytes, and each may arrive in a record of its own.
    assert!(record.len() <= 5 + 65535);
    assert!(frame.len() <= 6 * 65535);

    if let Some(digest) = &hello.parsed_digest {
        let range = digest.client_hello_digest_start_index..digest.client_hello_digest_end_index;
        assert_eq!(range.len(), 4);
        assert_eq!(&frame[range], digest.client_hello_digest);
        assert_eq!(frame, record);
    }

    let (again, rest) = parse_client_hello(record, usize::MAX).expect("joined record must parse");
    assert!(rest.is_empty());
    assert_eq!(&again.client_hello_frame, record);
    assert_eq!(hello_fields(&again), hello_fields(&hello));
}

pub fn xudp(data: &[u8]) {
    let mut buf = BytesMut::from(data);
    loop {
        let start = data.len() - buf.len();
        let (metadata, payload) = match decode_frame(&mut buf) {
            Ok(Some(frame)) => frame,
            Ok(None) => {
                assert_eq!(&buf[..], &data[start..], "incomplete frames stay buffered");
                return;
            }
            Err(_) => return,
        };
        let wire = &data[start..data.len() - buf.len()];
        let metadata_end = 2 + usize::from(u16::from_be_bytes([wire[0], wire[1]]));
        if metadata.option.has_data() {
            let expected = &wire[metadata_end + 2..];
            assert_eq!(&payload[..], expected);
            assert_eq!(
                &wire[metadata_end..metadata_end + 2],
                (expected.len() as u16).to_be_bytes()
            );
        } else {
            assert!(payload.is_empty());
            assert_eq!(wire.len(), metadata_end);
        }
        let mut truncated = BytesMut::from(&wire[..wire.len() - 1]);
        assert!(matches!(decode_frame(&mut truncated), Ok(None)));

        let mut encoded = BytesMut::new();
        if metadata.status == SessionStatus::New && metadata.target.is_none() {
            assert!(metadata.encode(&mut encoded).is_err());
            continue;
        }
        metadata.encode(&mut encoded).unwrap();
        if metadata.option.has_data() {
            encoded.put_u16(payload.len() as u16);
            encoded.extend_from_slice(&payload);
        }
        let (again, again_payload) = decode_frame(&mut encoded).unwrap().unwrap();
        assert!(encoded.is_empty());
        assert_eq!(xudp_fields(&again), xudp_fields(&metadata));
        assert_eq!(again_payload, payload);
    }
}

fn xudp_fields(metadata: &FrameMetadata) -> impl PartialEq + std::fmt::Debug + '_ {
    (
        metadata.session_id,
        metadata.status,
        metadata.option.raw(),
        &metadata.target,
        metadata.network,
    )
}

/// Covers both packet address formats: sing's UoT serializer and the SOCKS one of `packet_addr`.
pub fn uot(data: &[u8]) {
    packet_address(
        data,
        uot::uot_common::parse_uot_address,
        uot::uot_common::write_uot_address,
    );
    packet_address(
        data,
        uot::socks_addr::parse_socks_packet_address,
        uot::socks_addr::write_socks_packet_address,
    );
}

type ParseAddress = fn(&[u8]) -> io::Result<Option<(NetLocation, usize)>>;

fn packet_address(
    data: &[u8],
    parse: ParseAddress,
    write: fn(&mut [u8], &NetLocation) -> io::Result<usize>,
) {
    let Ok(Some((location, len))) = parse(data) else {
        return;
    };
    assert_eq!(parse(&data[..len - 1]).unwrap(), None);
    assert_eq!(
        parse(&data[..len]).unwrap(),
        Some((location.clone(), len)),
        "the address must not depend on the bytes after it"
    );
    let mut encoded = [0; 1 + 1 + 255 + 2];
    let written = write(&mut encoded, &location);
    if location.address().hostname() == Some("") {
        assert!(written.is_err());
    } else {
        assert_eq!(&encoded[..written.unwrap()], &data[..len]);
    }
}

type Encode = fn(u32, u16, &NetLocation, &[u8], usize) -> io::Result<Vec<Bytes>>;
type Decode = fn(&[u8]) -> io::Result<Datagram<'_>>;

/// Encodes a decoded message whole and in fragments, and expects every decoder to restore it.
fn datagram_round_trip(
    message: &Datagram<'_>,
    wire_len: usize,
    encode: Encode,
    decoders: &[Decode],
) {
    let Some(target) = &message.location else {
        return;
    };
    let expected = (target.clone(), Bytes::copy_from_slice(message.payload));
    // Normalizing an address can lengthen the header by less than 32 bytes.
    let split = wire_len + 32 - message.payload.len() / 2;
    for mtu in [usize::MAX, split] {
        let packets = encode(
            message.session,
            message.packet,
            target,
            message.payload,
            mtu,
        )
        .expect("decoded messages must encode");
        for decode in decoders {
            let mut fragments = UdpFragments::new();
            let mut whole = None;
            for packet in &packets {
                assert!(packet.len() <= mtu);
                assert_eq!(whole, None);
                let part = decode(packet).expect("encoded messages must decode");
                assert_eq!(
                    (part.session, part.packet),
                    (message.session, message.packet)
                );
                whole = fragments
                    .push(
                        (part.session, part.packet),
                        part.count,
                        part.index,
                        part.location,
                        part.payload,
                    )
                    .expect("encoded fragments must reassemble");
            }
            assert_eq!(whole.as_ref(), Some(&expected));
        }
    }
}

pub fn tuic(data: &[u8]) {
    let server = tuic_server::fuzzing::decode(data);
    if let Ok(client) = quic_client::fuzzing::decode_tuic(data) {
        assert_eq!(
            tuic_server::fuzzing::command_len(data).unwrap(),
            Some(data.len())
        );
        // Only the server checks the fragment index while parsing.
        if client.index < client.count {
            assert_eq!(server.as_ref().ok(), Some(&client));
        }
    }
    if let Ok(message) = &server {
        let address = message.location.as_ref().map(NetLocation::address);
        // Only the server accepts empty hostnames.
        if address != Some(&Address::Hostname(String::new())) {
            datagram_round_trip(
                message,
                data.len(),
                quic_client::fuzzing::encode_tuic,
                &[
                    quic_client::fuzzing::decode_tuic,
                    tuic_server::fuzzing::decode,
                ],
            );
        }
    }

    match tuic_server::fuzzing::read_address(data) {
        Ok((Some(location), rest)) => {
            assert!(data.ends_with(&rest));
            let used = data.len() - rest.len();
            assert!(tuic_server::fuzzing::read_address(&data[..used - 1]).is_err());
            let mut encoded = tuic_server::fuzzing::encode_address(&location);
            encoded.extend_from_slice(&rest);
            assert_eq!(
                tuic_server::fuzzing::read_address(&encoded).unwrap(),
                (Some(location), rest)
            );
        }
        Ok((None, rest)) => assert_eq!(rest, &data[1..]),
        Err(_) => {}
    }
}

pub fn hysteria2(data: &[u8]) {
    let server = hysteria2_server::fuzzing::decode(data);
    let client = quic_client::fuzzing::decode_hysteria2(data);
    let mut decoders: Vec<Decode> = vec![quic_client::fuzzing::decode_hysteria2];
    if let Ok(server) = &server {
        assert_eq!(client.as_ref().ok(), Some(server));
        decoders.push(hysteria2_server::fuzzing::decode);
    }
    if let Ok(message) = &client {
        assert!(data.ends_with(message.payload));
        if message.payload.len() <= MAX_UDP_PAYLOAD {
            datagram_round_trip(
                message,
                data.len(),
                quic_client::fuzzing::encode_hysteria2,
                &decoders,
            );
        }
    }

    if let Ok((location, rest)) = hysteria2_server::fuzzing::read_tcp_request(data) {
        assert!(data.ends_with(&rest));
        let used = data.len() - rest.len();
        assert!(hysteria2_server::fuzzing::read_tcp_request(&data[..used - 1]).is_err());
        let mut encoded = hysteria2_server::fuzzing::tcp_request(&location);
        encoded.extend_from_slice(&rest);
        assert_eq!(
            hysteria2_server::fuzzing::read_tcp_request(&encoded).unwrap(),
            (location, rest)
        );
    }

    if let Ok(used) = quic_client::fuzzing::read_hysteria2_response(data) {
        // Status, then a message and padding with their longest length prefixes.
        assert!(used <= 1 + 8 + 2048 + 8 + 4096);
        assert!(quic_client::fuzzing::read_hysteria2_response(&data[..used - 1]).is_err());
    }
}

/// Uses input that starts with the SRS magic as is. Other input is a version byte and a payload,
/// because the fuzzer cannot get past the compression and its checksum by mutation.
pub fn srs_file(data: &[u8]) -> Vec<u8> {
    if data.starts_with(b"SRS") {
        return data.to_vec();
    }
    let (version, payload) = data.split_first().unwrap_or((&0, &[]));
    let header = vec![b'S', b'R', b'S', *version];
    let mut encoder = flate2::write::ZlibEncoder::new(header, flate2::Compression::none());
    encoder.write_all(payload).unwrap();
    encoder.finish().unwrap()
}

/// Uses input that starts with the zstd magic as is, and stores other input in raw zstd blocks.
pub fn mrs_file(data: &[u8]) -> Vec<u8> {
    const MAGIC: [u8; 4] = [0x28, 0xb5, 0x2f, 0xfd];
    const MAX_BLOCK: usize = 128 * 1024;
    if data.starts_with(&MAGIC) {
        return data.to_vec();
    }
    let mut frame = MAGIC.to_vec();
    // A single segment with a four-byte content size and no checksum.
    frame.push(0xa0);
    frame.extend_from_slice(&(data.len() as u32).to_le_bytes());
    let mut rest = data;
    loop {
        let (block, tail) = rest.split_at(rest.len().min(MAX_BLOCK));
        let header = ((block.len() as u32) << 3) | u32::from(tail.is_empty());
        frame.extend_from_slice(&header.to_le_bytes()[..3]);
        frame.extend_from_slice(block);
        if tail.is_empty() {
            return frame;
        }
        rest = tail;
    }
}

/// Decodes a sing-box rule set. The caller checks that the heap stays below `RULE_SET_MEMORY`.
pub fn srs(file: &[u8]) {
    rule_set::fuzzing::srs(file);
}

/// Decodes a Mihomo rule set. The caller checks that the heap stays below `RULE_SET_MEMORY`.
pub fn mrs(file: &[u8]) {
    rule_set::fuzzing::mrs(file);
}
