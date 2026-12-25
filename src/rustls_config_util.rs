use std::collections::BTreeSet;
use std::sync::Arc;
use std::sync::OnceLock;

use rustls::pki_types::pem::PemObject;

use crate::config::TlsKeyExchangeGroups;

#[cfg(test)]
mod hybrid_tests;

pub fn try_create_client_config(
    verify_webpki: bool,
    server_fingerprints: Vec<String>,
    alpn_protocols: Vec<String>,
    enable_sni: bool,
    client_key_and_cert: Option<(Vec<u8>, Vec<u8>)>,
    tls13_only: bool,
    key_exchange_groups: &TlsKeyExchangeGroups,
) -> std::io::Result<rustls::ClientConfig> {
    let builder = rustls::ClientConfig::builder_with_details(
        crypto_provider_with_groups(key_exchange_groups),
        crate::clock::time_provider(),
    );
    let builder = if tls13_only || key_exchange_groups.requires_hybrid() {
        builder.with_protocol_versions(&[&rustls::version::TLS13])
    } else {
        builder.with_safe_default_protocol_versions()
    }
    .map_err(std::io::Error::other)?;

    let builder = if verify_webpki {
        let webpki_verifier = rustls::client::WebPkiServerVerifier::builder_with_provider(
            get_root_cert_store(),
            get_crypto_provider(),
        )
        .build()
        .unwrap();
        if !server_fingerprints.is_empty() {
            builder
                .dangerous()
                .with_custom_certificate_verifier(Arc::new(ServerFingerprintVerifier {
                    supported_algs: get_supported_algorithms(),
                    server_fingerprints: process_fingerprints(&server_fingerprints)?,
                    webpki_verifier: Some(Arc::into_inner(webpki_verifier).unwrap()),
                }))
        } else {
            builder.with_webpki_verifier(webpki_verifier)
        }
    } else if !server_fingerprints.is_empty() {
        builder
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(ServerFingerprintVerifier {
                supported_algs: get_supported_algorithms(),
                server_fingerprints: process_fingerprints(&server_fingerprints)?,
                webpki_verifier: None,
            }))
    } else {
        builder
            .dangerous()
            .with_custom_certificate_verifier(get_disabled_verifier())
    };

    let mut config = match client_key_and_cert {
        Some((key_bytes, cert_bytes)) => {
            // Parse all certificates from the PEM file (client cert + intermediates if any)
            let certs: Vec<_> = rustls::pki_types::CertificateDer::pem_slice_iter(&cert_bytes)
                .collect::<Result<Vec<_>, _>>()
                .map_err(std::io::Error::other)?;

            let privkey = rustls::pki_types::PrivateKeyDer::from_pem_slice(&key_bytes)
                .map_err(std::io::Error::other)?;
            builder
                .with_client_auth_cert(certs, privkey)
                .map_err(std::io::Error::other)?
        }
        None => builder.with_no_client_auth(),
    };

    config.alpn_protocols = alpn_protocols
        .iter()
        .map(|s| s.as_bytes().to_vec())
        .collect();

    config.enable_sni = enable_sni;
    if key_exchange_groups.requires_hybrid() {
        config.enable_early_data = false;
    }
    Ok(config)
}

#[derive(Debug)]
pub struct ServerFingerprintVerifier {
    supported_algs: rustls::crypto::WebPkiSupportedAlgorithms,
    server_fingerprints: BTreeSet<Vec<u8>>,
    webpki_verifier: Option<rustls::client::WebPkiServerVerifier>,
}

impl rustls::client::danger::ServerCertVerifier for ServerFingerprintVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &rustls::pki_types::CertificateDer<'_>,
        intermediates: &[rustls::pki_types::CertificateDer<'_>],
        server_name: &rustls::pki_types::ServerName<'_>,
        ocsp_response: &[u8],
        now: rustls::pki_types::UnixTime,
    ) -> std::result::Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        if let Some(ref webpki_verifier) = self.webpki_verifier {
            let _ = webpki_verifier.verify_server_cert(
                end_entity,
                intermediates,
                server_name,
                ocsp_response,
                now,
            )?;
        }

        let fingerprint =
            aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, end_entity.as_ref());
        let fingerprint_bytes = fingerprint.as_ref();

        if self.server_fingerprints.contains(fingerprint_bytes) {
            Ok(rustls::client::danger::ServerCertVerified::assertion())
        } else {
            let hex_fingerprint = fingerprint_bytes
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect::<Vec<String>>()
                .join(":");

            Err(rustls::Error::General(format!(
                "unknown server fingerprint: {hex_fingerprint}"
            )))
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        verify_tls12_signature_allowing_legacy_x509(
            message,
            cert,
            dss,
            &self.supported_algs,
            self.webpki_verifier.is_none(),
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        verify_tls13_signature_allowing_legacy_x509(
            message,
            cert,
            dss,
            &self.supported_algs,
            self.webpki_verifier.is_none(),
        )
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.supported_algs.supported_schemes()
    }
}

/// Extracted `SubjectPublicKeyInfo` slices from a strictly validated legacy X.509 v1/v2 cert.
struct LegacyX509Spki<'a> {
    spki_der: &'a [u8],
    alg_id_inner: &'a [u8],
    public_key_bytes: &'a [u8],
}

/// Parse a single canonical DER tag-length-value element, returning `(tag, value, remainder)`.
///
/// Enforces single-byte tags, definite canonical DER lengths (`<= 0xffff`, matching
/// `rustls-webpki`), and rejects non-minimal long forms or leading-zero length octets.
fn parse_der_tlv_strict(input: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let (&tag, rest) = input.split_first()?;
    if tag & 0x1f == 0x1f {
        return None;
    }
    let (&len_byte, rest) = rest.split_first()?;
    let (len, rest) = if len_byte & 0x80 == 0 {
        (usize::from(len_byte), rest)
    } else {
        let num_bytes = usize::from(len_byte & 0x7f);
        if num_bytes == 0 || num_bytes > 2 || rest.len() < num_bytes || rest[0] == 0 {
            return None;
        }
        let mut len = 0usize;
        for &b in &rest[..num_bytes] {
            len = (len << 8) | usize::from(b);
        }
        if len < 0x80 {
            return None;
        }
        (len, &rest[num_bytes..])
    };
    if rest.len() < len {
        return None;
    }
    Some((tag, &rest[..len], &rest[len..]))
}

/// Validate a DER `BIT STRING` value slice and return `(unused_bits, payload)`.
fn validate_der_bit_string(value: &[u8]) -> Option<(u8, &[u8])> {
    let (&unused_bits, payload) = value.split_first()?;
    if unused_bits > 7 {
        return None;
    }
    if unused_bits > 0 {
        let &last = payload.last()?;
        if last & ((1u8 << unused_bits) - 1) != 0 {
            return None;
        }
    }
    Some((unused_bits, payload))
}

/// Strictly parse a legacy X.509 v1 or v2 certificate and extract its `SubjectPublicKeyInfo`.
///
/// Mirrors `rustls-webpki`'s structural DER checks:
/// - Canonical DER lengths with zero trailing bytes at outer, TBS, and SPKI boundaries
/// - Implicit v1 (omitted `[0]`) or explicit v2 (`[0] INTEGER 1`); rejects explicit `[0] 0`, v3, v4+
/// - Inner `tbsCertificate.signature` must equal outer `Certificate.signatureAlgorithm`
/// - SPKI `subjectPublicKey` `BIT STRING` must have zero unused bits
/// - Rejects `[1]`/`[2]` unique IDs in v1 and strictly rejects `[3]` extensions in both v1 and v2
///   (preserving `v0.3.8`'s malformed/duplicate SCT rejection invariant)
fn extract_legacy_x509_spki(cert_der: &[u8]) -> Option<LegacyX509Spki<'_>> {
    let (0x30, cert_body, b"") = parse_der_tlv_strict(cert_der)? else {
        return None;
    };

    let (0x30, tbs_body, rest) = parse_der_tlv_strict(cert_body)? else {
        return None;
    };
    let outer_sig_start = rest;
    let (0x30, _, rest) = parse_der_tlv_strict(rest)? else {
        return None;
    };
    let outer_sig_tlv = &outer_sig_start[..outer_sig_start.len() - rest.len()];
    let (0x03, outer_sig_val, b"") = parse_der_tlv_strict(rest)? else {
        return None;
    };
    validate_der_bit_string(outer_sig_val)?;

    // Optional `[0] EXPLICIT Version`: omitted = v1 (RFC 5280 DEFAULT), `[0] INTEGER 1` = v2.
    let (version, tbs_rest) = if tbs_body.first() == Some(&0xa0) {
        let (0xa0, ver_body, rest) = parse_der_tlv_strict(tbs_body)? else {
            return None;
        };
        let (0x02, ver_bytes, b"") = parse_der_tlv_strict(ver_body)? else {
            return None;
        };
        if ver_bytes != [0x01] {
            return None;
        }
        (2u8, rest)
    } else {
        (1u8, tbs_body)
    };

    // serialNumber INTEGER
    let (0x02, serial_val, tbs_rest) = parse_der_tlv_strict(tbs_rest)? else {
        return None;
    };
    if serial_val.is_empty() {
        return None;
    }

    // signature AlgorithmIdentifier (must match outer Certificate.signatureAlgorithm)
    let tbs_sig_start = tbs_rest;
    let (0x30, _, tbs_rest) = parse_der_tlv_strict(tbs_rest)? else {
        return None;
    };
    let tbs_sig_tlv = &tbs_sig_start[..tbs_sig_start.len() - tbs_rest.len()];
    if tbs_sig_tlv != outer_sig_tlv {
        return None;
    }

    // issuer Name, validity Validity, subject Name
    let (0x30, _, tbs_rest) = parse_der_tlv_strict(tbs_rest)? else {
        return None;
    };
    let (0x30, _, tbs_rest) = parse_der_tlv_strict(tbs_rest)? else {
        return None;
    };
    let (0x30, _, tbs_rest) = parse_der_tlv_strict(tbs_rest)? else {
        return None;
    };

    // subjectPublicKeyInfo SubjectPublicKeyInfo
    let spki_start = tbs_rest;
    let (0x30, spki_body, mut tbs_rest) = parse_der_tlv_strict(tbs_rest)? else {
        return None;
    };
    let spki_der = &spki_start[..spki_start.len() - tbs_rest.len()];
    let (0x30, alg_id_inner, spki_rest) = parse_der_tlv_strict(spki_body)? else {
        return None;
    };
    let (0x03, spki_bits, b"") = parse_der_tlv_strict(spki_rest)? else {
        return None;
    };
    let (0, public_key_bytes) = validate_der_bit_string(spki_bits)? else {
        return None;
    };
    if public_key_bytes.is_empty() {
        return None;
    }

    // v1 forbids [1]/[2]/[3]; v2 permits at most optional [1] then optional [2] and forbids [3].
    if version == 2 {
        if tbs_rest.first() == Some(&0x81) {
            let (0x81, uid, rest) = parse_der_tlv_strict(tbs_rest)? else {
                return None;
            };
            validate_der_bit_string(uid)?;
            tbs_rest = rest;
        }
        if tbs_rest.first() == Some(&0x82) {
            let (0x82, uid, rest) = parse_der_tlv_strict(tbs_rest)? else {
                return None;
            };
            validate_der_bit_string(uid)?;
            tbs_rest = rest;
        }
    }
    if !tbs_rest.is_empty() {
        return None;
    }

    Some(LegacyX509Spki {
        spki_der,
        alg_id_inner,
        public_key_bytes,
    })
}

/// Verify a TLS 1.2 handshake signature, falling back to strict raw-SPKI verification via
/// `supported_algs` for legacy X.509 v1/v2 certificates only when `allow_legacy_version` is true.
fn verify_tls12_signature_allowing_legacy_x509(
    message: &[u8],
    cert: &rustls::pki_types::CertificateDer<'_>,
    dss: &rustls::DigitallySignedStruct,
    supported_algs: &rustls::crypto::WebPkiSupportedAlgorithms,
    allow_legacy_version: bool,
) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
    match rustls::crypto::verify_tls12_signature(message, cert, dss, supported_algs) {
        Ok(valid) => Ok(valid),
        Err(err @ rustls::Error::InvalidCertificate(rustls::CertificateError::Other(_)))
            if allow_legacy_version =>
        {
            let Some(spki) = extract_legacy_x509_spki(cert.as_ref()) else {
                return Err(err);
            };
            let Some((_, possible_algs)) = supported_algs
                .mapping
                .iter()
                .find(|(scheme, _)| *scheme == dss.scheme)
            else {
                return Err(
                    rustls::PeerMisbehaved::SignedHandshakeWithUnadvertisedSigScheme.into(),
                );
            };
            for alg in *possible_algs {
                if alg.public_key_alg_id().as_ref() != spki.alg_id_inner {
                    continue;
                }
                return alg
                    .verify_signature(spki.public_key_bytes, message, dss.signature())
                    .map(|()| rustls::client::danger::HandshakeSignatureValid::assertion())
                    .map_err(|_| {
                        rustls::Error::InvalidCertificate(rustls::CertificateError::BadSignature)
                    });
            }
            Err(rustls::Error::InvalidCertificate(
                rustls::CertificateError::UnsupportedSignatureAlgorithmForPublicKeyContext {
                    signature_algorithm_id: possible_algs
                        .first()
                        .map(|alg| alg.signature_alg_id().as_ref().to_vec())
                        .unwrap_or_default(),
                    public_key_algorithm_id: spki.alg_id_inner.to_vec(),
                },
            ))
        }
        Err(err) => Err(err),
    }
}

/// Verify a TLS 1.3 handshake signature, falling back to `verify_tls13_signature_with_raw_key`
/// for legacy X.509 v1/v2 certificates only when `allow_legacy_version` is true.
fn verify_tls13_signature_allowing_legacy_x509(
    message: &[u8],
    cert: &rustls::pki_types::CertificateDer<'_>,
    dss: &rustls::DigitallySignedStruct,
    supported_algs: &rustls::crypto::WebPkiSupportedAlgorithms,
    allow_legacy_version: bool,
) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
    match rustls::crypto::verify_tls13_signature(message, cert, dss, supported_algs) {
        Ok(valid) => Ok(valid),
        Err(err @ rustls::Error::InvalidCertificate(rustls::CertificateError::Other(_)))
            if allow_legacy_version =>
        {
            let Some(spki) = extract_legacy_x509_spki(cert.as_ref()) else {
                return Err(err);
            };
            let raw_spki = rustls::pki_types::SubjectPublicKeyInfoDer::from(spki.spki_der);
            rustls::crypto::verify_tls13_signature_with_raw_key(
                message,
                &raw_spki,
                dss,
                supported_algs,
            )
        }
        Err(err) => Err(err),
    }
}

#[derive(Debug)]
pub struct DisabledVerifier {
    supported_algs: rustls::crypto::WebPkiSupportedAlgorithms,
}

impl rustls::client::danger::ServerCertVerifier for DisabledVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &rustls::pki_types::CertificateDer<'_>,
        _intermediates: &[rustls::pki_types::CertificateDer<'_>],
        _server_name: &rustls::pki_types::ServerName<'_>,
        _ocsp_response: &[u8],
        _now: rustls::pki_types::UnixTime,
    ) -> std::result::Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        verify_tls12_signature_allowing_legacy_x509(message, cert, dss, &self.supported_algs, true)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        verify_tls13_signature_allowing_legacy_x509(message, cert, dss, &self.supported_algs, true)
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.supported_algs.supported_schemes()
    }
}

fn get_crypto_provider() -> Arc<rustls::crypto::CryptoProvider> {
    static INSTANCE: OnceLock<Arc<rustls::crypto::CryptoProvider>> = OnceLock::new();
    INSTANCE
        .get_or_init(|| Arc::new(rustls::crypto::aws_lc_rs::default_provider()))
        .clone()
}

fn get_supported_algorithms() -> rustls::crypto::WebPkiSupportedAlgorithms {
    get_crypto_provider().signature_verification_algorithms
}

fn crypto_provider_with_groups(
    groups: &TlsKeyExchangeGroups,
) -> Arc<rustls::crypto::CryptoProvider> {
    let Some(groups) = groups.groups() else {
        return get_crypto_provider();
    };
    let mut provider = (*get_crypto_provider()).clone();
    provider.kx_groups = groups.iter().map(|group| group.rustls_group()).collect();
    Arc::new(provider)
}

fn get_disabled_verifier() -> Arc<DisabledVerifier> {
    static INSTANCE: OnceLock<Arc<DisabledVerifier>> = OnceLock::new();
    INSTANCE
        .get_or_init(|| {
            Arc::new(DisabledVerifier {
                supported_algs: get_supported_algorithms(),
            })
        })
        .clone()
}

fn get_root_cert_store() -> Arc<rustls::RootCertStore> {
    #[cfg(test)]
    if let Some(roots) = TEST_ROOTS.with_borrow(Clone::clone) {
        return roots;
    }
    static INSTANCE: OnceLock<Arc<rustls::RootCertStore>> = OnceLock::new();
    INSTANCE
        .get_or_init(|| {
            let root_store = rustls::RootCertStore {
                roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
            };
            Arc::new(root_store)
        })
        .clone()
}

#[cfg(test)]
thread_local! {
    static TEST_ROOTS: std::cell::RefCell<Option<Arc<rustls::RootCertStore>>> = const { std::cell::RefCell::new(None) };
}

#[cfg(test)]
pub(crate) fn with_test_roots<T>(roots: rustls::RootCertStore, build: impl FnOnce() -> T) -> T {
    struct Restore(Option<Arc<rustls::RootCertStore>>);
    impl Drop for Restore {
        fn drop(&mut self) {
            TEST_ROOTS.set(self.0.take());
        }
    }
    let _restore = Restore(TEST_ROOTS.replace(Some(Arc::new(roots))));
    build()
}

/// Creates a simple TLS ClientConfig with root CA verification.
/// Used by hickory-resolver for DoT/DoH connections.
pub fn create_dns_client_config() -> rustls::ClientConfig {
    rustls::ClientConfig::builder_with_details(get_crypto_provider(), crate::clock::time_provider())
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates((*get_root_cert_store()).clone())
        .with_no_client_auth()
}

pub fn try_create_server_config(
    cert_bytes: &[u8],
    key_bytes: &[u8],
    ca_cert_bytes: Vec<Vec<u8>>,
    alpn_protocols: &[String],
    client_fingerprints: &[String],
    key_exchange_groups: &TlsKeyExchangeGroups,
) -> std::io::Result<rustls::ServerConfig> {
    try_create_server_config_with_source(
        cert_bytes,
        key_bytes,
        ca_cert_bytes,
        alpn_protocols,
        client_fingerprints,
        key_exchange_groups,
        None,
    )
}

pub fn try_create_server_config_with_source(
    cert_bytes: &[u8],
    key_bytes: &[u8],
    ca_cert_bytes: Vec<Vec<u8>>,
    alpn_protocols: &[String],
    client_fingerprints: &[String],
    key_exchange_groups: &TlsKeyExchangeGroups,
    source: Option<&Arc<crate::certificates::Source>>,
) -> std::io::Result<rustls::ServerConfig> {
    let webpki_verifier = if ca_cert_bytes.is_empty() {
        None
    } else {
        let mut store = rustls::RootCertStore::empty();
        for ca_cert in ca_cert_bytes.into_iter() {
            let ca_cert = rustls::pki_types::CertificateDer::from_pem_slice(&ca_cert)
                .map_err(std::io::Error::other)?
                .into_owned();
            store.add(ca_cert).map_err(std::io::Error::other)?;
        }
        let verifier = rustls::server::WebPkiClientVerifier::builder_with_provider(
            Arc::new(store),
            get_crypto_provider(),
        )
        .build()
        .map_err(std::io::Error::other)?;
        Some(verifier)
    };

    let builder = rustls::ServerConfig::builder_with_details(
        crypto_provider_with_groups(key_exchange_groups),
        crate::clock::time_provider(),
    );
    let builder = if key_exchange_groups.requires_hybrid() {
        builder.with_protocol_versions(&[&rustls::version::TLS13])
    } else {
        builder.with_safe_default_protocol_versions()
    }
    .map_err(std::io::Error::other)?;
    // Always wraps in ClientFingerprintVerifier even for CA-only auth, because
    // WebPkiClientVerifier's root_hint_subjects() leaks CA names to unauthenticated clients.
    let builder = if client_fingerprints.is_empty() && webpki_verifier.is_none() {
        builder.with_no_client_auth()
    } else {
        builder.with_client_cert_verifier(Arc::new(ClientFingerprintVerifier {
            supported_algs: get_supported_algorithms(),
            webpki_verifier,
            client_fingerprints: process_fingerprints(client_fingerprints)?,
        }))
    };
    let mut config = if let Some(source) = source {
        builder.with_cert_resolver(source.clone())
    } else {
        let certs = rustls::pki_types::CertificateDer::pem_slice_iter(cert_bytes)
            .collect::<Result<Vec<_>, _>>()
            .map_err(std::io::Error::other)?;
        let key = rustls::pki_types::PrivateKeyDer::from_pem_slice(key_bytes)
            .map_err(std::io::Error::other)?;
        builder
            .with_single_cert(certs, key)
            .map_err(std::io::Error::other)?
    };

    config.alpn_protocols = alpn_protocols
        .iter()
        .map(|s| s.as_bytes().to_vec())
        .collect();

    config.max_fragment_size = None;
    if key_exchange_groups.requires_hybrid() {
        config.max_early_data_size = 0;
        config.send_half_rtt_data = false;
    }
    config.ignore_client_order = true;

    Ok(config)
}

pub fn process_fingerprints(client_fingerprints: &[String]) -> std::io::Result<BTreeSet<Vec<u8>>> {
    let mut result = BTreeSet::new();

    for fingerprint in client_fingerprints {
        // Remove any colons and whitespace
        let clean_fp = fingerprint.replace(":", "").replace(" ", "");

        if !clean_fp.is_ascii() || clean_fp.len() % 2 != 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!(
                    "Invalid client fingerprint, expected pairs of ASCII hex digits: {fingerprint}"
                ),
            ));
        }

        let bytes = (0..clean_fp.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&clean_fp[i..i + 2], 16))
            .collect::<Result<Vec<u8>, _>>()
            .map_err(|_| {
                std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    format!("Invalid client fingerprint, could not convert to hex: {fingerprint}"),
                )
            })?;

        result.insert(bytes);
    }

    Ok(result)
}

#[cfg(test)]
mod material_tests {
    use super::*;
    use std::io::{Read, Write};

    #[track_caller]
    fn connection_pair(
        client: &Arc<rustls::ClientConfig>,
        server: &Arc<rustls::ServerConfig>,
    ) -> (rustls::Connection, rustls::Connection) {
        (
            rustls::Connection::Client(
                rustls::ClientConnection::new(client.clone(), "localhost".try_into().unwrap())
                    .unwrap(),
            ),
            rustls::Connection::Server(rustls::ServerConnection::new(server.clone()).unwrap()),
        )
    }

    #[test]
    fn prebuilt_dns_tls_config_uses_positive_and_negative_clock_corrections() {
        const CHILD: &str = "SHOES_DNS_TLS_CLOCK_CHILD";
        if std::env::var_os(CHILD).is_none() {
            shoes_test_support::isolated::run_isolated(
                "rustls_config_util::material_tests::prebuilt_dns_tls_config_uses_positive_and_negative_clock_corrections",
                CHILD,
                "1",
            );
            return;
        }
        use std::time::{Duration, SystemTime};
        for seconds in [600, -600] {
            let raw = SystemTime::now();
            let corrected = if seconds > 0 {
                raw + Duration::from_secs(600)
            } else {
                raw - Duration::from_secs(600)
            };
            let mut params = rcgen::CertificateParams::new(vec!["localhost".into()]).unwrap();
            params.not_before = (corrected - Duration::from_secs(100)).into();
            params.not_after = (corrected + Duration::from_secs(100)).into();
            let key = rcgen::KeyPair::generate().unwrap();
            let cert = params.self_signed(&key).unwrap();
            let server = Arc::new(
                try_create_server_config(
                    cert.pem().as_bytes(),
                    key.serialize_pem().as_bytes(),
                    vec![],
                    &[],
                    &[],
                    &Default::default(),
                )
                .unwrap(),
            );
            let mut roots = rustls::RootCertStore::empty();
            roots.add(cert.der().clone()).unwrap();
            let mut client = with_test_roots(roots, create_dns_client_config);
            client.resumption = rustls::client::Resumption::disabled();
            let client = Arc::new(client);
            let (mut c, mut s) = connection_pair(&client, &server);
            transfer_tls(&mut c, &mut s).unwrap();
            assert!(transfer_tls(&mut s, &mut c).is_err());
            let guard = crate::clock::test_offset(seconds * 1_000_000);
            let (mut c, mut s) = connection_pair(&client, &server);
            finish_handshake(&mut c, &mut s);
            drop(guard);
            let (mut c, mut s) = connection_pair(&client, &server);
            transfer_tls(&mut c, &mut s).unwrap();
            assert!(transfer_tls(&mut s, &mut c).is_err());
        }
    }

    #[test]
    fn prebuilt_tls_configs_use_corrected_clock_for_both_certificate_roles() {
        const CHILD: &str = "SHOES_TLS_CLOCK_CHILD";
        if std::env::var_os(CHILD).is_none() {
            shoes_test_support::isolated::run_isolated(
                "rustls_config_util::material_tests::prebuilt_tls_configs_use_corrected_clock_for_both_certificate_roles",
                CHILD,
                "1",
            );
            return;
        }
        let raw = std::time::SystemTime::now();
        let mut params = rcgen::CertificateParams::new(vec!["localhost".into()]).unwrap();
        params.not_before = (raw + std::time::Duration::from_secs(500)).into();
        params.not_after = (raw + std::time::Duration::from_secs(700)).into();
        let key = rcgen::KeyPair::generate().unwrap();
        let cert = params.self_signed(&key).unwrap();
        let pem = cert.pem().into_bytes();
        let key = key.serialize_pem().into_bytes();
        let server = Arc::new(
            try_create_server_config(&pem, &key, vec![pem.clone()], &[], &[], &Default::default())
                .unwrap(),
        );
        let mut roots = rustls::RootCertStore::empty();
        roots.add(cert.der().clone()).unwrap();
        let mut client = with_test_roots(roots, || {
            try_create_client_config(
                true,
                vec![],
                vec![],
                true,
                Some((key, pem)),
                false,
                &Default::default(),
            )
            .unwrap()
        });
        client.resumption = rustls::client::Resumption::disabled();
        let client = Arc::new(client);
        let (mut c, mut s) = connection_pair(&client, &server);
        transfer_tls(&mut c, &mut s).unwrap();
        assert!(transfer_tls(&mut s, &mut c).is_err());
        let guard = crate::clock::test_offset(600_000_000);
        let (mut c, mut s) = connection_pair(&client, &server);
        finish_handshake(&mut c, &mut s);
        assert!(s.peer_certificates().is_some());
        // The server also resolves time when verifying the client's certificate flight.
        let (mut c, mut s) = connection_pair(&client, &server);
        transfer_tls(&mut c, &mut s).unwrap();
        transfer_tls(&mut s, &mut c).unwrap();
        drop(guard);
        assert!(transfer_tls(&mut c, &mut s).is_err());
    }

    #[test]
    fn sct_outer_der_is_checked_even_without_chain_verification() {
        #[derive(Debug)]
        struct Certificate(Arc<rustls::sign::CertifiedKey>);
        impl rustls::server::ResolvesServerCert for Certificate {
            fn resolve(
                &self,
                _: rustls::server::ClientHello<'_>,
            ) -> Option<Arc<rustls::sign::CertifiedKey>> {
                Some(self.0.clone())
            }
        }

        let mut ca = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
        ca.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        ca.key_usages = vec![rcgen::KeyUsagePurpose::KeyCertSign];
        let issuer =
            rcgen::CertifiedIssuer::self_signed(ca, rcgen::KeyPair::generate().unwrap()).unwrap();
        for (extensions, valid) in [
            (vec![], true),
            // WebPKI checks the OCTET STRING wrapper, not CT log policy or SCT contents.
            (vec![vec![0x04, 0x02, 0x00, 0x00]], true),
            (vec![vec![0x05, 0x00]], false),
            (vec![vec![0x04, 0x02, 0x00]], false),
            (vec![vec![0x04, 0x00], vec![0x04, 0x00]], false),
        ] {
            let key = rcgen::KeyPair::generate().unwrap();
            let mut params = rcgen::CertificateParams::new(vec!["localhost".into()]).unwrap();
            params.custom_extensions = extensions
                .into_iter()
                .map(|value| {
                    rcgen::CustomExtension::from_oid_content(
                        &[1, 3, 6, 1, 4, 1, 11129, 2, 4, 2],
                        value,
                    )
                })
                .collect();
            let cert = params.signed_by(&key, &issuer).unwrap();
            assert_eq!(
                try_create_server_config(
                    cert.pem().as_bytes(),
                    key.serialize_pem().as_bytes(),
                    vec![],
                    &[],
                    &[],
                    &Default::default(),
                )
                .is_ok(),
                valid
            );

            // A custom resolver deliberately serves malformed certificates to exercise
            // client-side rejection independently of Shoes' server material checks.
            let signing_key = get_crypto_provider()
                .key_provider
                .load_private_key(
                    rustls::pki_types::PrivatePkcs8KeyDer::from(key.serialize_der()).into(),
                )
                .unwrap();
            let server = Arc::new(
                rustls::ServerConfig::builder_with_provider(get_crypto_provider())
                    .with_protocol_versions(&[&rustls::version::TLS13])
                    .unwrap()
                    .with_no_client_auth()
                    .with_cert_resolver(Arc::new(Certificate(Arc::new(
                        rustls::sign::CertifiedKey::new(vec![cert.der().clone()], signing_key),
                    )))),
            );
            let fingerprint =
                aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, cert.der().as_ref())
                    .as_ref()
                    .iter()
                    .map(|byte| format!("{byte:02x}"))
                    .collect::<String>();
            for (verify, pins) in [
                (true, vec![]),
                (false, vec![]),
                (false, vec![fingerprint.clone()]),
                (true, vec![fingerprint.clone()]),
            ] {
                let mut roots = rustls::RootCertStore::empty();
                roots.add(issuer.der().clone()).unwrap();
                let client = Arc::new(with_test_roots(roots, || {
                    try_create_client_config(
                        verify,
                        pins,
                        vec![],
                        true,
                        None,
                        true,
                        &Default::default(),
                    )
                    .unwrap()
                }));
                let (mut client, mut server) = connection_pair(&client, &server);
                transfer_tls(&mut client, &mut server).unwrap();
                let received = transfer_tls(&mut server, &mut client);
                assert_eq!(received.is_ok(), valid, "verify={verify}: {received:?}");
                if valid {
                    finish_handshake(&mut client, &mut server);
                }
            }
        }
    }

    #[test]
    fn bundled_roots_exclude_removed_anchors() {
        use x509_parser::prelude::{FromDer, X509Name};

        let subjects = get_root_cert_store().subjects();
        assert!(!subjects.is_empty());
        let mut retained_root = false;
        for subject in subjects {
            let (remaining, name) = X509Name::from_der(subject.as_ref()).unwrap();
            assert!(remaining.is_empty());
            for common_name in name.iter_common_name() {
                let common_name = common_name.as_str().unwrap();
                retained_root |= common_name == "DigiCert Global Root G2";
                assert!(
                    ![
                        "emSign Root CA - C1",
                        "emSign ECC Root CA - C3",
                        "emSign ECC Root CA - G3",
                        "DigiCert Trusted Root G4",
                        "QuoVadis Root CA 1 G3",
                        "QuoVadis Root CA 3 G3",
                        "Buypass Class 2 Root CA",
                        "Buypass Class 3 Root CA",
                        "Certigna Root CA",
                    ]
                    .contains(&common_name),
                    "removed trust anchor: {common_name}"
                );
            }
        }
        assert!(retained_root);
    }

    fn resumption_configs() -> (Arc<rustls::ClientConfig>, rustls::ServerConfig) {
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let server = try_create_server_config(
            cert.cert.pem().as_bytes(),
            cert.signing_key.serialize_pem().as_bytes(),
            vec![],
            &[],
            &[],
            &Default::default(),
        )
        .unwrap();
        let mut roots = rustls::RootCertStore::empty();
        roots.add(cert.cert.der().clone()).unwrap();
        let mut client = rustls::ClientConfig::builder_with_provider(get_crypto_provider())
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        client.enable_early_data = true;
        (Arc::new(client), server)
    }

    fn transfer_tls(
        from: &mut rustls::Connection,
        to: &mut rustls::Connection,
    ) -> Result<(), rustls::Error> {
        let mut wire = Vec::new();
        from.write_tls(&mut wire).unwrap();
        let mut wire = std::io::Cursor::new(wire);
        while wire.position() < wire.get_ref().len() as u64 {
            assert!(to.read_tls(&mut wire).unwrap() > 0);
            to.process_new_packets()?;
        }
        Ok(())
    }

    fn finish_handshake(client: &mut rustls::Connection, server: &mut rustls::Connection) {
        for _ in 0..8 {
            transfer_tls(client, server).unwrap();
            transfer_tls(server, client).unwrap();
            if !client.is_handshaking()
                && !server.is_handshaking()
                && !client.wants_write()
                && !server.wants_write()
            {
                return;
            }
        }
        panic!("TLS handshake did not complete");
    }

    #[test]
    fn tcp_tls_disables_early_data_without_disabling_resumption() {
        let (client_config, server_config) = resumption_configs();
        assert_eq!(server_config.max_early_data_size, 0);
        let server_config = Arc::new(server_config);
        for expected in [rustls::HandshakeKind::Full, rustls::HandshakeKind::Resumed] {
            let mut client = rustls::ClientConnection::new(
                client_config.clone(),
                "localhost".try_into().unwrap(),
            )
            .unwrap();
            assert!(client.early_data().is_none());
            let mut client = rustls::Connection::Client(client);
            let mut server = rustls::Connection::Server(
                rustls::ServerConnection::new(server_config.clone()).unwrap(),
            );
            finish_handshake(&mut client, &mut server);
            assert_eq!(client.handshake_kind(), Some(expected));
            assert_eq!(server.handshake_kind(), Some(expected));
            client.writer().write_all(b"proxy request").unwrap();
            transfer_tls(&mut client, &mut server).unwrap();
            let mut request = [0; 13];
            server.reader().read_exact(&mut request).unwrap();
            assert_eq!(&request, b"proxy request");
        }
    }

    #[test]
    fn tcp_tls_rejects_stale_early_data_and_bounds_discarded_bytes() {
        for early_len in [1024, 32 * 1024] {
            let (client_config, mut previous_config) = resumption_configs();
            previous_config.max_early_data_size = u32::MAX;
            let mut current_config = previous_config.clone();
            current_config.max_early_data_size = 0;
            let mut client = rustls::Connection::Client(
                rustls::ClientConnection::new(
                    client_config.clone(),
                    "localhost".try_into().unwrap(),
                )
                .unwrap(),
            );
            let mut server = rustls::Connection::Server(
                rustls::ServerConnection::new(Arc::new(previous_config)).unwrap(),
            );
            finish_handshake(&mut client, &mut server);

            let mut resumed =
                rustls::ClientConnection::new(client_config, "localhost".try_into().unwrap())
                    .unwrap();
            resumed.set_buffer_limit(None);
            resumed
                .early_data()
                .unwrap()
                .write_all(&vec![b'x'; early_len])
                .unwrap();
            let mut client = rustls::Connection::Client(resumed);
            let mut server = rustls::Connection::Server(
                rustls::ServerConnection::new(Arc::new(current_config)).unwrap(),
            );
            let result = transfer_tls(&mut client, &mut server);
            if early_len > 16 * 1024 {
                assert!(
                    result.is_err(),
                    "stale early data must not be discarded without a bound"
                );
                continue;
            }
            result.unwrap();
            finish_handshake(&mut client, &mut server);
            let rustls::Connection::Client(ref client_conn) = client else {
                unreachable!()
            };
            assert!(!client_conn.is_early_data_accepted());
            assert_eq!(
                client.handshake_kind(),
                Some(rustls::HandshakeKind::Resumed)
            );
            let rustls::Connection::Server(ref mut server_conn) = server else {
                unreachable!()
            };
            assert!(server_conn.early_data().is_none());
            assert_eq!(
                server.reader().read(&mut [0]).unwrap_err().kind(),
                std::io::ErrorKind::WouldBlock
            );
            client.writer().write_all(b"retried").unwrap();
            transfer_tls(&mut client, &mut server).unwrap();
            let mut request = [0; 7];
            server.reader().read_exact(&mut request).unwrap();
            assert_eq!(&request, b"retried");
        }
    }

    #[test]
    fn certificate_errors_are_fallible_for_both_roles() {
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let other = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let pem = cert.cert.pem();
        let key = cert.signing_key.serialize_pem();
        let wrong_key = other.signing_key.serialize_pem();
        for (cert, key, valid) in [
            (pem.as_str(), key.as_str(), true),
            ("invalid", key.as_str(), false),
            (pem.as_str(), "invalid", false),
            (pem.as_str(), wrong_key.as_str(), false),
        ] {
            assert_eq!(
                try_create_server_config(
                    cert.as_bytes(),
                    key.as_bytes(),
                    vec![],
                    &[],
                    &[],
                    &Default::default()
                )
                .is_ok(),
                valid
            );
            assert_eq!(
                try_create_client_config(
                    false,
                    vec![],
                    vec![],
                    true,
                    Some((key.as_bytes().to_vec(), cert.as_bytes().to_vec())),
                    false,
                    &Default::default(),
                )
                .is_ok(),
                valid
            );
        }
        assert!(
            try_create_server_config(
                pem.as_bytes(),
                key.as_bytes(),
                vec![b"invalid".to_vec()],
                &[],
                &[],
                &Default::default(),
            )
            .is_err()
        );
        assert!(process_fingerprints(&["\u{e9}ab".into()]).is_err());
    }

    fn encode_der_tlv(tag: u8, value: &[u8]) -> Vec<u8> {
        let len = value.len();
        assert!(len <= 0xffff, "test helper DER length overflow");
        let mut out = vec![tag];
        if len < 0x80 {
            out.push(len as u8);
        } else if len <= 0xff {
            out.push(0x81);
            out.push(len as u8);
        } else {
            out.push(0x82);
            out.push((len >> 8) as u8);
            out.push((len & 0xff) as u8);
        }
        out.extend_from_slice(value);
        out
    }

    /// Construct a DER-encoded X.509 certificate wrapping `spki_der` with configurable version
    /// field, outer signature algorithm override, and trailing TBS fields (unique IDs / extensions).
    fn build_custom_x509_cert_der(
        version_tlv: Option<&[u8]>,
        spki_der: &[u8],
        outer_sig_alg_override: Option<&[u8]>,
        tbs_trailing: &[u8],
    ) -> Vec<u8> {
        let serial = encode_der_tlv(0x02, &[0x01]);
        // ecdsa-with-SHA256 (1.2.840.10045.4.3.2)
        let tbs_sig_alg = encode_der_tlv(
            0x30,
            &encode_der_tlv(0x06, &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02]),
        );
        let outer_sig_alg = outer_sig_alg_override
            .map(|b| b.to_vec())
            .unwrap_or_else(|| tbs_sig_alg.clone());
        let cn_attr = encode_der_tlv(
            0x30,
            &[
                encode_der_tlv(0x06, &[0x55, 0x04, 0x03]),
                encode_der_tlv(0x0c, b"localhost"),
            ]
            .concat(),
        );
        let name = encode_der_tlv(0x30, &encode_der_tlv(0x31, &cn_attr));
        let validity = encode_der_tlv(
            0x30,
            &[
                encode_der_tlv(0x17, b"250101000000Z"),
                encode_der_tlv(0x17, b"350101000000Z"),
            ]
            .concat(),
        );
        let mut tbs_fields = Vec::new();
        if let Some(ver) = version_tlv {
            tbs_fields.extend_from_slice(ver);
        }
        tbs_fields.extend_from_slice(&serial);
        tbs_fields.extend_from_slice(&tbs_sig_alg);
        tbs_fields.extend_from_slice(&name);
        tbs_fields.extend_from_slice(&validity);
        tbs_fields.extend_from_slice(&name);
        tbs_fields.extend_from_slice(spki_der);
        tbs_fields.extend_from_slice(tbs_trailing);
        let tbs = encode_der_tlv(0x30, &tbs_fields);
        let dummy_sig = encode_der_tlv(
            0x03,
            &[0x00, 0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01],
        );
        encode_der_tlv(0x30, &[tbs, outer_sig_alg, dummy_sig].concat())
    }

    #[test]
    fn disabled_and_fingerprint_verifiers_support_legacy_x509_v1_and_v2_safely() {
        use aws_lc_rs::signature::KeyPair as _;
        use rustls::pki_types::SubjectPublicKeyInfoDer;

        #[derive(Debug)]
        struct StaticCertResolver(Arc<rustls::sign::CertifiedKey>);
        impl rustls::server::ResolvesServerCert for StaticCertResolver {
            fn resolve(
                &self,
                _client_hello: rustls::server::ClientHello<'_>,
            ) -> Option<Arc<rustls::sign::CertifiedKey>> {
                Some(self.0.clone())
            }
        }

        let ecdsa_key = rcgen::KeyPair::generate().unwrap();
        let ecdsa_spki =
            SubjectPublicKeyInfoDer::from_pem_slice(ecdsa_key.public_key_pem().as_bytes()).unwrap();
        let ecdsa_priv =
            rustls::pki_types::PrivateKeyDer::from_pem_slice(ecdsa_key.serialize_pem().as_bytes())
                .unwrap();

        let other_ecdsa_key = rcgen::KeyPair::generate().unwrap();
        let other_ecdsa_spki =
            SubjectPublicKeyInfoDer::from_pem_slice(other_ecdsa_key.public_key_pem().as_bytes())
                .unwrap();

        let ed25519_key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ED25519).unwrap();
        let ed25519_spki =
            SubjectPublicKeyInfoDer::from_pem_slice(ed25519_key.public_key_pem().as_bytes())
                .unwrap();
        let ed25519_priv = rustls::pki_types::PrivateKeyDer::from_pem_slice(
            ed25519_key.serialize_pem().as_bytes(),
        )
        .unwrap();

        let rsa_key = aws_lc_rs::rsa::KeyPair::generate(aws_lc_rs::rsa::KeySize::Rsa2048).unwrap();
        let rsa_alg_id = encode_der_tlv(
            0x30,
            &[
                encode_der_tlv(
                    0x06,
                    &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01],
                ),
                vec![0x05, 0x00],
            ]
            .concat(),
        );
        let mut rsa_bit_string_body = vec![0x00];
        rsa_bit_string_body.extend_from_slice(rsa_key.public_key().as_ref());
        let rsa_spki = SubjectPublicKeyInfoDer::from(encode_der_tlv(
            0x30,
            &[rsa_alg_id, encode_der_tlv(0x03, &rsa_bit_string_body)].concat(),
        ));
        let rsa_pkcs8 = aws_lc_rs::encoding::AsDer::as_der(&rsa_key).unwrap();
        let rsa_priv = rustls::pki_types::PrivateKeyDer::Pkcs8(
            rustls::pki_types::PrivatePkcs8KeyDer::from(rsa_pkcs8.as_ref().to_vec()),
        );

        let v2_version = encode_der_tlv(0xa0, &encode_der_tlv(0x02, &[0x01]));
        let v2_unique_ids = [
            encode_der_tlv(0x81, &[0x00, 0xaa, 0xbb]),
            encode_der_tlv(0x82, &[0x00, 0xcc, 0xdd]),
        ]
        .concat();

        let cases: Vec<(&str, Vec<u8>, rustls::pki_types::PrivateKeyDer<'static>)> = vec![
            (
                "v1-ecdsa-p256",
                build_custom_x509_cert_der(None, ecdsa_spki.as_ref(), None, &[]),
                ecdsa_priv.clone_key(),
            ),
            (
                "v2-ecdsa-p256-unique-ids",
                build_custom_x509_cert_der(
                    Some(&v2_version),
                    ecdsa_spki.as_ref(),
                    None,
                    &v2_unique_ids,
                ),
                ecdsa_priv.clone_key(),
            ),
            (
                "v1-rsa-2048",
                build_custom_x509_cert_der(None, rsa_spki.as_ref(), None, &[]),
                rsa_priv,
            ),
            (
                "v1-ed25519",
                build_custom_x509_cert_der(None, ed25519_spki.as_ref(), None, &[]),
                ed25519_priv,
            ),
        ];

        for (label, cert_bytes, priv_key) in cases {
            assert!(
                extract_legacy_x509_spki(&cert_bytes).is_some(),
                "{label}: extractor must accept valid legacy cert"
            );
            let cert_der = rustls::pki_types::CertificateDer::from(cert_bytes.clone());
            let signing_key = get_crypto_provider()
                .key_provider
                .load_private_key(priv_key)
                .unwrap();
            let certified_key = Arc::new(rustls::sign::CertifiedKey::new(
                vec![cert_der.clone()],
                signing_key,
            ));
            let fp_digest = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, &cert_bytes);
            let fp_hex = fp_digest
                .as_ref()
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect::<Vec<_>>()
                .join(":");

            for version in [&rustls::version::TLS12, &rustls::version::TLS13] {
                let server = Arc::new(
                    rustls::ServerConfig::builder_with_provider(get_crypto_provider())
                        .with_protocol_versions(&[version])
                        .unwrap()
                        .with_no_client_auth()
                        .with_cert_resolver(Arc::new(StaticCertResolver(certified_key.clone()))),
                );

                // 1. DisabledVerifier (`verify: false`) completes handshake.
                let client_disabled = Arc::new(
                    try_create_client_config(
                        false,
                        vec![],
                        vec![],
                        true,
                        None,
                        false,
                        &Default::default(),
                    )
                    .unwrap(),
                );
                let (mut c, mut s) = connection_pair(&client_disabled, &server);
                finish_handshake(&mut c, &mut s);

                // 2. ServerFingerprintVerifier (`verify: false` + pinned fingerprint) completes handshake.
                let client_fp = Arc::new(
                    try_create_client_config(
                        false,
                        vec![fp_hex.clone()],
                        vec![],
                        true,
                        None,
                        false,
                        &Default::default(),
                    )
                    .unwrap(),
                );
                let (mut c, mut s) = connection_pair(&client_fp, &server);
                finish_handshake(&mut c, &mut s);

                // 3. Verified webpki (`verify: true`) still rejects legacy X.509 v1/v2.
                let client_verified = Arc::new(
                    try_create_client_config(
                        true,
                        vec![fp_hex.clone()],
                        vec![],
                        true,
                        None,
                        false,
                        &Default::default(),
                    )
                    .unwrap(),
                );
                let (mut c, mut s) = connection_pair(&client_verified, &server);
                let mut failed = false;
                for _ in 0..8 {
                    if transfer_tls(&mut c, &mut s).is_err()
                        || transfer_tls(&mut s, &mut c).is_err()
                    {
                        failed = true;
                        break;
                    }
                }
                assert!(
                    failed,
                    "{label} {version:?}: verify=true must reject legacy cert"
                );
            }
        }

        // 4. Negative structural & security invariant tests on legacy extractor:
        //    - v1 with [1]/[2] unique IDs rejected
        //    - v1 and v2 with [3] EXPLICIT extensions (empty or malformed SCT) rejected
        //    - SignatureAlgorithmMismatch (inner != outer) rejected
        //    - Explicit [0] INTEGER 0 (non-canonical v1) and v4 ([0] INTEGER 3) rejected
        //    - SPKI BIT STRING with unused_bits != 0 rejected
        //    - Non-canonical DER length and trailing outer bytes rejected
        let empty_ext_v3_block = encode_der_tlv(0xa3, &encode_der_tlv(0x30, &[]));
        let malformed_sct_ext = encode_der_tlv(
            0xa3,
            &encode_der_tlv(
                0x30,
                &encode_der_tlv(
                    0x30,
                    &[
                        encode_der_tlv(
                            0x06,
                            &[0x2b, 0x06, 0x01, 0x04, 0x01, 0xd6, 0x79, 0x02, 0x04, 0x02],
                        ),
                        encode_der_tlv(0x04, &[0x05, 0x00]),
                    ]
                    .concat(),
                ),
            ),
        );
        let different_sig_alg = encode_der_tlv(
            0x30,
            &encode_der_tlv(0x06, &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x03]),
        );
        let explicit_v1 = encode_der_tlv(0xa0, &encode_der_tlv(0x02, &[0x00]));
        let explicit_v4 = encode_der_tlv(0xa0, &encode_der_tlv(0x02, &[0x03]));

        // Construct SPKI with unused_bits = 1 (trailing bit zeroed so valid BIT STRING, illegal SPKI).
        let (0x30, spki_body, b"") = parse_der_tlv_strict(ecdsa_spki.as_ref()).unwrap() else {
            unreachable!()
        };
        let (0x30, alg_inner, spki_rest) = parse_der_tlv_strict(spki_body).unwrap() else {
            unreachable!()
        };
        let (0x03, bits_val, b"") = parse_der_tlv_strict(spki_rest).unwrap() else {
            unreachable!()
        };
        let mut bad_bits = bits_val.to_vec();
        bad_bits[0] = 1;
        *bad_bits.last_mut().unwrap() &= 0xfe;
        let bad_unused_bits_spki = encode_der_tlv(
            0x30,
            &[
                encode_der_tlv(0x30, alg_inner),
                encode_der_tlv(0x03, &bad_bits),
            ]
            .concat(),
        );

        let mut trailing_cert = build_custom_x509_cert_der(None, ecdsa_spki.as_ref(), None, &[]);
        trailing_cert.push(0x00);

        let rejected_certs: Vec<(&str, Vec<u8>)> = vec![
            (
                "v1-with-unique-id",
                build_custom_x509_cert_der(None, ecdsa_spki.as_ref(), None, &v2_unique_ids),
            ),
            (
                "v1-with-empty-extensions",
                build_custom_x509_cert_der(None, ecdsa_spki.as_ref(), None, &empty_ext_v3_block),
            ),
            (
                "v1-with-malformed-sct-extension",
                build_custom_x509_cert_der(None, ecdsa_spki.as_ref(), None, &malformed_sct_ext),
            ),
            (
                "v2-with-malformed-sct-extension",
                build_custom_x509_cert_der(
                    Some(&v2_version),
                    ecdsa_spki.as_ref(),
                    None,
                    &malformed_sct_ext,
                ),
            ),
            (
                "v1-signature-algorithm-mismatch",
                build_custom_x509_cert_der(
                    None,
                    ecdsa_spki.as_ref(),
                    Some(&different_sig_alg),
                    &[],
                ),
            ),
            (
                "explicit-v1-non-canonical",
                build_custom_x509_cert_der(Some(&explicit_v1), ecdsa_spki.as_ref(), None, &[]),
            ),
            (
                "unsupported-v4",
                build_custom_x509_cert_der(Some(&explicit_v4), ecdsa_spki.as_ref(), None, &[]),
            ),
            (
                "spki-nonzero-unused-bits",
                build_custom_x509_cert_der(None, &bad_unused_bits_spki, None, &[]),
            ),
            ("trailing-outer-byte", trailing_cert),
        ];

        for (name, bad_cert) in &rejected_certs {
            assert!(
                extract_legacy_x509_spki(bad_cert).is_none(),
                "{name}: extractor must reject malformed/illegal legacy cert"
            );
        }
        // Non-canonical long-form DER length (`0x81 0x01`) rejected.
        assert!(parse_der_tlv_strict(&[0x02, 0x81, 0x01, 0x00]).is_none());
        // Leading-zero DER length (`0x82 0x00 0x80`) rejected.
        assert!(parse_der_tlv_strict(&[0x02, 0x82, 0x00, 0x80]).is_none());

        // End-to-end handshake with v1 + malformed SCT extension MUST fail even with verify=false.
        let sct_v1_cert = rustls::pki_types::CertificateDer::from(build_custom_x509_cert_der(
            None,
            ecdsa_spki.as_ref(),
            None,
            &malformed_sct_ext,
        ));
        let ecdsa_signing_key = get_crypto_provider()
            .key_provider
            .load_private_key(ecdsa_priv.clone_key())
            .unwrap();
        let sct_certified_key = Arc::new(rustls::sign::CertifiedKey::new(
            vec![sct_v1_cert],
            ecdsa_signing_key.clone(),
        ));
        for version in [&rustls::version::TLS12, &rustls::version::TLS13] {
            let server = Arc::new(
                rustls::ServerConfig::builder_with_provider(get_crypto_provider())
                    .with_protocol_versions(&[version])
                    .unwrap()
                    .with_no_client_auth()
                    .with_cert_resolver(Arc::new(StaticCertResolver(sct_certified_key.clone()))),
            );
            let client_disabled = Arc::new(
                try_create_client_config(
                    false,
                    vec![],
                    vec![],
                    true,
                    None,
                    false,
                    &Default::default(),
                )
                .unwrap(),
            );
            let (mut c, mut s) = connection_pair(&client_disabled, &server);
            let mut failed = false;
            for _ in 0..8 {
                if transfer_tls(&mut c, &mut s).is_err() || transfer_tls(&mut s, &mut c).is_err() {
                    failed = true;
                    break;
                }
            }
            assert!(
                failed,
                "{version:?}: v1 cert carrying illegal [3] SCT extension must fail handshake"
            );
        }

        // 5. Handshake signed by a key that does not match the X.509 v1 certificate's public key
        //    must fail with BadSignature on both TLS 1.2 and TLS 1.3.
        let wrong_cert_der = rustls::pki_types::CertificateDer::from(build_custom_x509_cert_der(
            None,
            other_ecdsa_spki.as_ref(),
            None,
            &[],
        ));
        let mismatched_certified_key = Arc::new(rustls::sign::CertifiedKey::new(
            vec![wrong_cert_der],
            ecdsa_signing_key,
        ));
        for version in [&rustls::version::TLS12, &rustls::version::TLS13] {
            let server = Arc::new(
                rustls::ServerConfig::builder_with_provider(get_crypto_provider())
                    .with_protocol_versions(&[version])
                    .unwrap()
                    .with_no_client_auth()
                    .with_cert_resolver(Arc::new(StaticCertResolver(
                        mismatched_certified_key.clone(),
                    ))),
            );
            let client_disabled = Arc::new(
                try_create_client_config(
                    false,
                    vec![],
                    vec![],
                    true,
                    None,
                    false,
                    &Default::default(),
                )
                .unwrap(),
            );
            let (mut c, mut s) = connection_pair(&client_disabled, &server);
            let mut client_err = None;
            for _ in 0..8 {
                if let Err(err) = transfer_tls(&mut c, &mut s) {
                    client_err = Some(err);
                    break;
                }
                if let Err(err) = transfer_tls(&mut s, &mut c) {
                    client_err = Some(err);
                    break;
                }
            }
            assert!(
                matches!(
                    client_err,
                    Some(rustls::Error::InvalidCertificate(
                        rustls::CertificateError::BadSignature
                    ))
                ),
                "{version:?}: mismatched key signature must fail with BadSignature, got {client_err:?}"
            );
        }
    }
}

#[derive(Debug)]
pub struct ClientFingerprintVerifier {
    supported_algs: rustls::crypto::WebPkiSupportedAlgorithms,
    webpki_verifier: Option<Arc<dyn rustls::server::danger::ClientCertVerifier>>,
    client_fingerprints: BTreeSet<Vec<u8>>,
}

impl rustls::server::danger::ClientCertVerifier for ClientFingerprintVerifier {
    fn offer_client_auth(&self) -> bool {
        true
    }

    fn client_auth_mandatory(&self) -> bool {
        true
    }

    fn root_hint_subjects(&self) -> &[rustls::DistinguishedName] {
        // Avoids leaking trusted CA names to unauthenticated clients.
        &[]
    }

    fn verify_client_cert(
        &self,
        end_entity: &rustls::pki_types::CertificateDer<'_>,
        intermediates: &[rustls::pki_types::CertificateDer<'_>],
        now: rustls::pki_types::UnixTime,
    ) -> Result<rustls::server::danger::ClientCertVerified, rustls::Error> {
        if let Some(ref webpki_verifier) = self.webpki_verifier {
            let result = webpki_verifier.verify_client_cert(end_entity, intermediates, now);
            if result.is_ok() {
                return Ok(rustls::server::danger::ClientCertVerified::assertion());
            }
        }

        let fingerprint =
            aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, end_entity.as_ref());
        let fingerprint_bytes = fingerprint.as_ref();

        if self.client_fingerprints.contains(fingerprint_bytes) {
            Ok(rustls::server::danger::ClientCertVerified::assertion())
        } else {
            let hex_fingerprint = fingerprint_bytes
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect::<Vec<String>>()
                .join(":");

            Err(rustls::Error::General(format!(
                "unknown client fingerprint: {hex_fingerprint}"
            )))
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(message, cert, dss, &self.supported_algs)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &self.supported_algs)
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.supported_algs.supported_schemes()
    }
}
