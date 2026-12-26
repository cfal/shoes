use crate::async_stream::AsyncStream;
use crate::buf_reader::BufReader;
use crate::stream_reader::StreamReader;

/// TLS record header size (ContentType + ProtocolVersion + Length)
pub(crate) const TLS_HEADER_LEN: usize = 5;

// the limit should be 5 (header) + 2^14 + 256 (AEAD encryption overhead) = 16640,
// although draft-mattsson-tls-super-jumbo-record-limit-01 would increase that.
// we set the limit to 5 + u16::MAX to allow for the maximum possible record size.
pub(crate) const TLS_FRAME_MAX_LEN: usize = TLS_HEADER_LEN + 65535;

pub(crate) const CONTENT_TYPE_HANDSHAKE: u8 = 0x16;
pub(crate) const CONTENT_TYPE_APPLICATION_DATA: u8 = 0x17;
pub(crate) const CONTENT_TYPE_ALERT: u8 = 0x15;

pub(crate) const HANDSHAKE_TYPE_SERVER_HELLO: u8 = 0x02;
pub(crate) const HANDSHAKE_TYPE_CLIENT_HELLO: u8 = 0x01;

pub(crate) const TLS_EXT_SERVER_NAME: u16 = 0x0000;
pub(crate) const TLS_EXT_ALPN: u16 = 0x0010;
pub(crate) const TLS_EXT_SUPPORTED_VERSIONS: u16 = 0x002b;

// retry request random value, see https://datatracker.ietf.org/doc/html/rfc8446#section-4.1.3
// TODO: should we also check to disallow TLS1.2/TLS1.1 client downgrade requests?
pub(crate) const RETRY_REQUEST_RANDOM_BYTES: [u8; 32] = [
    0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11, 0xBE, 0x1D, 0x8C, 0x02, 0x1E, 0x65, 0xB8, 0x91,
    0xC2, 0xA2, 0x11, 0x16, 0x7A, 0xBB, 0x8C, 0x5E, 0x07, 0x9E, 0x09, 0xE2, 0xC8, 0xA8, 0x33, 0x9C,
];

pub(crate) struct ParsedClientHello {
    pub acme_alpn: bool,
    /// The ClientHello records exactly as received.
    pub client_hello_frame: Vec<u8>,
    joined_record: Option<Vec<u8>>,
    pub client_hello_record_legacy_version_major: u8,
    pub client_hello_record_legacy_version_minor: u8,
    pub client_hello_content_version_major: u8,
    pub client_hello_content_version_minor: u8,
    /// Only set for single-record ClientHellos, which ShadowTLS clients send.
    pub parsed_digest: Option<ParsedClientHelloDigest>,
    pub client_reader: StreamReader,
    pub requested_server_name: Option<String>,
    pub supports_tls13: bool,
}

impl ParsedClientHello {
    pub(crate) fn client_hello_record(&self) -> &[u8] {
        self.joined_record
            .as_deref()
            .unwrap_or(&self.client_hello_frame)
    }
}

pub(crate) struct ParsedClientHelloDigest {
    pub client_hello_digest: [u8; 4],
    pub client_hello_digest_start_index: usize,
    pub client_hello_digest_end_index: usize,
}

/// Bounds a ClientHello split across records to what one record can carry.
const MAX_CLIENT_HELLO_LEN: usize = 65535;

fn invalid_client_hello(message: impl Into<String>) -> std::io::Error {
    std::io::Error::new(std::io::ErrorKind::InvalidData, message.into())
}

#[inline]
pub(crate) async fn read_client_hello(
    server_stream: &mut Box<dyn AsyncStream>,
) -> std::io::Result<ParsedClientHello> {
    let mut client_reader = StreamReader::new_with_buffer_size(TLS_FRAME_MAX_LEN);
    let mut client_hello_frame = Vec::new();
    let mut joined_record = None;
    let mut client_legacy_version = [0; 2];

    // Clients may split the ClientHello across handshake records, e.g. to evade DPI.
    loop {
        let mut header = [0; TLS_HEADER_LEN];
        client_reader
            .read_slice_into(server_stream, &mut header)
            .await?;
        if header[0] != CONTENT_TYPE_HANDSHAKE {
            return Err(invalid_client_hello("expected client handshake"));
        }
        let payload_len = u16::from_be_bytes([header[3], header[4]]) as usize;
        if payload_len == 0 {
            return Err(invalid_client_hello("empty handshake record"));
        }
        let payload = client_reader.read_slice(server_stream, payload_len).await?;
        if client_hello_frame.is_empty() {
            client_legacy_version = [header[1], header[2]];
            client_hello_frame.reserve(TLS_HEADER_LEN + payload_len);
        } else {
            joined_record
                .get_or_insert_with(|| client_hello_frame.clone())
                .extend_from_slice(payload);
        }
        client_hello_frame.extend_from_slice(&header);
        client_hello_frame.extend_from_slice(payload);
        let message = &joined_record.as_deref().unwrap_or(&client_hello_frame)[TLS_HEADER_LEN..];
        if message[0] != HANDSHAKE_TYPE_CLIENT_HELLO {
            return Err(invalid_client_hello("expected ClientHello"));
        }
        if message.len() < 4 {
            continue;
        }
        let message_len = 4 + u32::from_be_bytes([0, message[1], message[2], message[3]]) as usize;
        if message_len > MAX_CLIENT_HELLO_LEN {
            return Err(invalid_client_hello(format!(
                "ClientHello too large ({message_len} bytes)"
            )));
        }
        if message.len() > message_len {
            return Err(invalid_client_hello("unexpected data after ClientHello"));
        }
        if message.len() == message_len {
            break;
        }
    }

    if let Some(record) = &mut joined_record {
        let len = (record.len() - TLS_HEADER_LEN) as u16;
        record[3..5].copy_from_slice(&len.to_be_bytes());
    }
    let record = joined_record.as_deref().unwrap_or(&client_hello_frame);
    let mut client_hello = BufReader::new(&record[TLS_HEADER_LEN..]);
    client_hello.skip(4)?; // handshake type and length

    let client_version_major = client_hello.read_u8()?;
    let client_version_minor = client_hello.read_u8()?;
    let record_protocol_version_ok = client_version_major == 0x03
        && (client_version_minor == 0x01 || client_version_minor == 0x03);
    if !record_protocol_version_ok {
        return Err(invalid_client_hello(format!(
            "unexpected ClientHello TLS version {client_version_major}.{client_version_minor}"
        )));
    }

    client_hello.skip(32)?; // client random

    let client_session_id_len = client_hello.read_u8()? as usize;
    let client_session_id = client_hello.read_slice(client_session_id_len)?;

    let parsed_digest = if client_session_id_len == 32 && joined_record.is_none() {
        // Saves HMAC digest and session ID position for later validation.
        let post_session_id_index = client_hello.position();
        Some(ParsedClientHelloDigest {
            client_hello_digest: client_session_id[28..].try_into().unwrap(),
            client_hello_digest_start_index: TLS_HEADER_LEN + post_session_id_index - 4,
            client_hello_digest_end_index: TLS_HEADER_LEN + post_session_id_index,
        })
    } else {
        None
    };

    let client_cipher_suite_len = client_hello.read_u16_be()?;
    client_hello.skip(client_cipher_suite_len as usize)?;

    let client_compression_method_len = client_hello.read_u8()?;
    client_hello.skip(client_compression_method_len as usize)?;

    let client_extensions_len = client_hello.read_u16_be()?;
    let client_extension_bytes = client_hello.read_slice(client_extensions_len as usize)?;

    let mut client_extensions = BufReader::new(client_extension_bytes);

    let mut requested_server_name: Option<String> = None;
    let mut client_supports_tls13 = false;
    let mut acme_alpn = false;
    let mut seen_alpn = false;

    while !client_extensions.is_consumed() {
        let extension_type = client_extensions.read_u16_be()?;
        let extension_len = client_extensions.read_u16_be()? as usize;
        let mut extension = BufReader::new(client_extensions.read_slice(extension_len)?);

        if extension_type == TLS_EXT_SERVER_NAME {
            let server_name_list_len = extension.read_u16_be()? as usize;
            if server_name_list_len == 0 || server_name_list_len != extension.remaining() {
                return Err(invalid_client_hello("invalid server name list length"));
            }
            while !extension.is_consumed() {
                if extension.read_u8()? != 0 {
                    return Err(invalid_client_hello(
                        "expected server name type to be hostname (0)",
                    ));
                }
                if requested_server_name.is_some() {
                    return Err(invalid_client_hello("multiple server names"));
                }
                let server_name_len = extension.read_u16_be()? as usize;
                requested_server_name = Some(extension.read_str(server_name_len)?.to_string());
            }
        } else if extension_type == TLS_EXT_ALPN {
            // Recognize only the RFC 8737 offer. Other ALPNs, including malformed
            // offers, must retain the normal TLS/REALITY/ShadowTLS dispatch path.
            acme_alpn = !seen_alpn
                && extension.read_slice(extension.remaining())? == b"\x00\x0b\x0aacme-tls/1";
            seen_alpn = true;
        } else if extension_type == TLS_EXT_SUPPORTED_VERSIONS {
            let version_list_len = extension.read_u8()? as usize;
            if !version_list_len.is_multiple_of(2) || version_list_len != extension.remaining() {
                return Err(invalid_client_hello(format!(
                    "invalid version list length: 0x{version_list_len:02x}"
                )));
            }
            while !extension.is_consumed() {
                if extension.read_u16_be()? == 0x0304 {
                    client_supports_tls13 = true;
                }
            }
        }
    }

    Ok(ParsedClientHello {
        acme_alpn,
        client_hello_frame,
        joined_record,
        client_hello_record_legacy_version_major: client_legacy_version[0],
        client_hello_record_legacy_version_minor: client_legacy_version[1],
        client_hello_content_version_major: client_version_major,
        client_hello_content_version_minor: client_version_minor,
        parsed_digest,
        client_reader,
        requested_server_name,
        supports_tls13: client_supports_tls13,
    })
}

pub(crate) struct ParsedServerHello {
    pub server_random: [u8; 32],
    pub cipher_suite: u16,
    pub session_id_len: u8,
    pub is_tls13: bool,
}

/// Parses a ServerHello frame and extracts relevant fields.
/// This is a generic parser that can be used by multiple protocols (ShadowTLS, Vision).
/// It performs strict validation on structure but is lenient on TLS version requirements.
/// Use `parse_validated_server_hello` for ShadowTLS-specific validation.
pub(crate) fn parse_server_hello(server_hello_frame: &[u8]) -> std::io::Result<ParsedServerHello> {
    // Minimum size when session_id_len=0 and no extensions:
    // 5 (record header) + 4 (handshake header) + 2 (version) + 32 (random)
    // + 1 (session_id_len byte) + 2 (cipher) + 1 (compression) = 47
    if server_hello_frame.len() < 47 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "ServerHello frame too short",
        ));
    }

    let content_type = server_hello_frame[0];
    if content_type != CONTENT_TYPE_HANDSHAKE {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "expected handshake content type",
        ));
    }

    let record_version_major = server_hello_frame[1];
    let record_version_minor = server_hello_frame[2];
    if record_version_major != 3 || record_version_minor != 3 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("unexpected record TLS version {record_version_major}.{record_version_minor}"),
        ));
    }

    let mut reader = BufReader::new(&server_hello_frame[TLS_HEADER_LEN..]);

    let handshake_type = reader.read_u8()?;
    if handshake_type != HANDSHAKE_TYPE_SERVER_HELLO {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "expected ServerHello handshake type",
        ));
    }

    let message_len = reader.read_u24_be()? as usize;
    if reader.remaining() < message_len {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "ServerHello message length exceeds frame",
        ));
    }
    // Later handshake messages in the same record are not part of this ServerHello.
    let mut reader = BufReader::new(reader.read_slice(message_len)?);

    // Legacy version (should be 0x0303 for TLS 1.2/1.3)
    let version_major = reader.read_u8()?;
    let version_minor = reader.read_u8()?;
    if version_major != 3 || version_minor != 3 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("expected TLS version 3.3, got {version_major}.{version_minor}"),
        ));
    }

    let server_random: [u8; 32] = reader.read_slice(32)?.try_into().unwrap();
    if server_random == RETRY_REQUEST_RANDOM_BYTES {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "server sent a HelloRetryRequest",
        ));
    }

    // Session ID (variable length, 0-32 bytes)
    let session_id_len = reader.read_u8()?;
    if session_id_len > 32 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("invalid session_id_len {session_id_len}, max is 32"),
        ));
    }
    reader.skip(session_id_len as usize)?;

    let cipher_suite = reader.read_u16_be()?;
    reader.skip(1)?; // compression method
    let mut is_tls13 = false;
    if !reader.is_consumed() {
        let extensions_len = reader.read_u16_be()? as usize;
        if reader.remaining() < extensions_len {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "extensions length exceeds remaining data",
            ));
        }

        let extensions_data = reader.read_slice(extensions_len)?;
        if !reader.is_consumed() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "trailing data after ServerHello extensions",
            ));
        }
        let mut ext_reader = BufReader::new(extensions_data);

        while !ext_reader.is_consumed() {
            let ext_type = ext_reader.read_u16_be()?;
            let ext_len = ext_reader.read_u16_be()?;

            if ext_type == TLS_EXT_SUPPORTED_VERSIONS {
                // In ServerHello, supported_versions is exactly 2 bytes (single selected version).
                if ext_len != 2 {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        format!("supported_versions extension should be 2 bytes, got {ext_len}"),
                    ));
                }
                let version_bytes = ext_reader.read_slice(2)?;
                is_tls13 = version_bytes[0] == 0x03 && version_bytes[1] == 0x04; // TLS 1.3
            } else {
                ext_reader.skip(ext_len as usize)?;
            }
        }
    }

    Ok(ParsedServerHello {
        server_random,
        cipher_suite,
        session_id_len,
        is_tls13,
    })
}

/// ShadowTLS-specific ServerHello parser with additional validation.
/// Requires TLS 1.3 and 32-byte session_id.
pub(crate) fn parse_validated_server_hello(
    server_hello_frame: &[u8],
) -> std::io::Result<ParsedServerHello> {
    let parsed = parse_server_hello(server_hello_frame)?;

    if !parsed.is_tls13 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "ShadowTLS requires TLS 1.3 (missing or invalid supported_versions extension)",
        ));
    }

    // We sent a 32 byte session ID so this should never happen
    if parsed.session_id_len != 32 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!(
                "ShadowTLS expects session_id_len 32, got {}",
                parsed.session_id_len
            ),
        ));
    }

    Ok(parsed)
}

#[cfg(test)]
#[path = "tests/client_hello.rs"]
mod client_hello_tests;

#[cfg(test)]
#[path = "tests/server_hello.rs"]
mod server_hello_tests;
