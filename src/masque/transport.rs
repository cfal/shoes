use std::{
    io,
    net::SocketAddr,
    sync::Arc,
    time::{Duration, SystemTime},
};

use crate::config::MasqueClientConfig;
use base64::{Engine as _, engine::general_purpose::STANDARD};
use rustls::{
    DigitallySignedStruct, Error, SignatureScheme,
    client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
    crypto::WebPkiSupportedAlgorithms,
    pki_types::{
        CertificateDer, PrivateKeyDer, ServerName, SubjectPublicKeyInfoDer, UnixTime,
        pem::PemObject,
    },
};
use x509_parser::prelude::{FromDer, SubjectPublicKeyInfo};

#[derive(Debug)]
struct PinnedPeer {
    key: Option<SubjectPublicKeyInfoDer<'static>>,
    verifier: Option<Arc<rustls::client::WebPkiServerVerifier>>,
    fingerprints: std::collections::BTreeSet<Vec<u8>>,
    algorithms: WebPkiSupportedAlgorithms,
}

impl ServerCertVerifier for PinnedPeer {
    fn verify_server_cert(
        &self,
        leaf: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        name: &ServerName<'_>,
        ocsp: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        if let Some(verifier) = &self.verifier {
            verifier.verify_server_cert(leaf, intermediates, name, ocsp, now)?;
        }
        if let Some(key) = &self.key {
            let (rest, cert) = x509_parser::parse_x509_certificate(leaf.as_ref())
                .map_err(|_| Error::InvalidCertificate(rustls::CertificateError::BadEncoding))?;
            if !rest.is_empty() || cert.public_key().raw != key.as_ref() {
                return Err(Error::General("WARP peer public key mismatch".into()));
            }
        }
        if !self.fingerprints.is_empty() {
            let fingerprint = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, leaf.as_ref());
            if !self.fingerprints.contains(fingerprint.as_ref()) {
                return Err(Error::General("MASQUE server fingerprint mismatch".into()));
            }
        }
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        rustls::crypto::verify_tls12_signature(message, cert, dss, &self.algorithms)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &self.algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.algorithms.supported_schemes()
    }
}

fn warp_identity(
    private_key: &str,
) -> io::Result<(PrivateKeyDer<'static>, CertificateDer<'static>)> {
    let der = STANDARD.decode(private_key.trim()).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid WARP private key encoding",
        )
    })?;
    let key = PrivateKeyDer::Sec1(der.into());
    let pair = rcgen::KeyPair::from_der_and_sign_algo(&key, &rcgen::PKCS_ECDSA_P256_SHA256)
        .map_err(io::Error::other)?;
    let mut params = rcgen::CertificateParams::default();
    params.distinguished_name = rcgen::DistinguishedName::new();
    let now = SystemTime::now();
    params.not_before = (now - Duration::from_secs(3600)).into();
    params.not_after = (now + Duration::from_secs(86400)).into();
    params.key_usages = vec![rcgen::KeyUsagePurpose::DigitalSignature];
    params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ClientAuth];
    let cert = params.self_signed(&pair).map_err(io::Error::other)?;
    Ok((key, cert.into()))
}

fn warp_pin(peer_public_key: &str) -> io::Result<SubjectPublicKeyInfoDer<'static>> {
    let key_pin = SubjectPublicKeyInfoDer::from_pem_slice(peer_public_key.as_bytes())
        .map_err(io::Error::other)?;
    if !matches!(SubjectPublicKeyInfo::from_der(key_pin.as_ref()), Ok(([], spki)) if matches!(spki.parsed(), Ok(x509_parser::public_key::PublicKey::EC(_))))
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "expected a WARP EC public key",
        ));
    }
    Ok(key_pin)
}

pub(super) fn tls_config<C>(
    settings: &MasqueClientConfig<C>,
    alpn: &str,
) -> io::Result<rustls::ClientConfig> {
    let identity = match (&settings.private_key, &settings.key, &settings.cert) {
        (Some(_), None, None) => None,
        (None, Some(key), Some(cert)) => Some((key.as_bytes().to_vec(), cert.as_bytes().to_vec())),
        (None, None, None) => None,
        _ => return Err(io::Error::other("invalid MASQUE client credentials")),
    };
    let fingerprints = settings.server_fingerprints.clone().into_vec();
    let mut tls = crate::rustls_config_util::try_create_client_config(
        settings.verify,
        fingerprints.clone(),
        vec![alpn.to_owned()],
        true,
        identity,
        alpn == "h3" || settings.is_warp(),
        &settings.key_exchange_groups,
    )?;
    if let Some(private_key) = &settings.private_key {
        // WARP stores SEC1 bytes. Re-serializing them as PKCS#8 PEM changes
        // the key format rustls expects without converting the underlying DER.
        let (key, cert) = warp_identity(private_key)?;
        let identity = rustls::sign::CertifiedKey::from_der(vec![cert], key, tls.crypto_provider())
            .map_err(io::Error::other)?;
        tls.client_auth_cert_resolver = Arc::new(rustls::sign::SingleCertAndKey::from(identity));
    }
    let algorithms = tls.crypto_provider().signature_verification_algorithms;
    let mut verifier = None;
    if !settings.ca_certs.is_empty() {
        let mut roots = rustls::RootCertStore::empty();
        for pem in settings.ca_certs.iter() {
            let count = roots.len();
            for cert in CertificateDer::pem_slice_iter(pem.as_bytes()) {
                roots
                    .add(cert.map_err(io::Error::other)?)
                    .map_err(io::Error::other)?;
            }
            if roots.len() == count {
                return Err(io::Error::other("empty MASQUE CA certificate"));
            }
        }
        if settings.verify {
            verifier = Some(
                rustls::client::WebPkiServerVerifier::builder_with_provider(
                    Arc::new(roots),
                    tls.crypto_provider().clone(),
                )
                .build()
                .map_err(io::Error::other)?,
            );
        }
    }
    if settings.peer_public_key.is_some() || verifier.is_some() {
        // WARP pins replace public name checks. Explicit CAs and certificate
        // fingerprints, when supplied, are additional constraints.
        let key = settings
            .peer_public_key
            .as_deref()
            .map(warp_pin)
            .transpose()?;
        tls.dangerous()
            .set_certificate_verifier(Arc::new(PinnedPeer {
                key,
                algorithms,
                verifier,
                fingerprints: crate::rustls_config_util::process_fingerprints(&fingerprints)?,
            }));
    }
    Ok(tls)
}

pub(super) fn headers<C>(settings: &MasqueClientConfig<C>) -> io::Result<http::HeaderMap> {
    use http::header::{HeaderMap, HeaderName, HeaderValue, PROXY_AUTHORIZATION};
    let mut headers = HeaderMap::new();
    for (name, value) in settings.headers.iter().flatten() {
        let name = HeaderName::from_bytes(name.as_bytes()).map_err(io::Error::other)?;
        if matches!(
            name.as_str(),
            "proxy-authorization"
                | "capsule-protocol"
                | "connection"
                | "proxy-connection"
                | "host"
                | "transfer-encoding"
                | "upgrade"
                | "keep-alive"
                | "te"
                | "trailer"
                | "content-length"
                | "cf-connect-proto"
                | "pq-enabled"
        ) || headers.contains_key(&name)
        {
            return Err(io::Error::other("reserved or duplicate MASQUE header"));
        }
        headers.insert(
            name,
            HeaderValue::from_str(value).map_err(io::Error::other)?,
        );
    }
    let auth = match (
        &settings.username,
        &settings.password,
        &settings.bearer_token,
    ) {
        (Some(user), Some(password), None) if !user.contains(':') => Some(format!(
            "Basic {}",
            STANDARD.encode(format!("{user}:{password}"))
        )),
        (None, None, Some(token)) if !token.is_empty() => Some(format!("Bearer {token}")),
        (None, None, None) => None,
        _ => return Err(io::Error::other("invalid MASQUE proxy credentials")),
    };
    if let Some(auth) = auth {
        let mut value = HeaderValue::from_str(&auth).map_err(io::Error::other)?;
        value.set_sensitive(true);
        headers.insert(PROXY_AUTHORIZATION, value);
    }
    Ok(headers)
}

fn client_config(
    settings: &MasqueClientConfig<impl Sync>,
    limits: crate::config::GlobalLimits,
    outer: u16,
    proxied: bool,
) -> io::Result<(quinn::ClientConfig, usize)> {
    let tls = tls_config(settings, "h3")?;
    let crypto =
        quinn::crypto::rustls::QuicClientConfig::try_from(tls).map_err(io::Error::other)?;
    let mut config = quinn::ClientConfig::new(Arc::new(crypto));
    let mut transport = quinn::TransportConfig::default();
    let memory = crate::resources::configure_quic_transport_with_limits(&mut transport, limits);
    if proxied {
        // A probe larger than the proxy's message limit can kill the entire stream.
        transport.mtu_discovery_config(None);
    }
    transport
        .initial_mtu(outer)
        .keep_alive_interval(settings.keepalive());
    if let Some(secs) = settings.idle_timeout_secs {
        transport.max_idle_timeout(if secs == 0 {
            None
        } else {
            Some(
                Duration::from_secs(secs.into())
                    .try_into()
                    .map_err(io::Error::other)?,
            )
        });
    }
    if settings.congestion_controller.is_some() || settings.cwnd.is_some() {
        use crate::config::MasqueCongestionController::*;
        use quinn::congestion::{BbrConfig, CubicConfig, NewRenoConfig};
        // Quinn takes an initial window in bytes. cwnd counts outer packets.
        let window = settings.cwnd.map(|n| u64::from(n) * u64::from(outer));
        transport.congestion_controller_factory(
            match settings.congestion_controller.unwrap_or_default() {
                Cubic => {
                    let mut cc = CubicConfig::default();
                    if let Some(bytes) = window {
                        cc.initial_window(bytes);
                    }
                    Arc::new(cc)
                }
                NewReno => {
                    let mut cc = NewRenoConfig::default();
                    if let Some(bytes) = window {
                        cc.initial_window(bytes);
                    }
                    Arc::new(cc)
                }
                Bbr => {
                    let mut cc = BbrConfig::default();
                    if let Some(bytes) = window {
                        cc.initial_window(bytes);
                    }
                    Arc::new(cc)
                }
            },
        );
    }
    config.transport_config(Arc::new(transport));
    Ok((config, memory))
}

fn outer_mtu<C>(settings: &MasqueClientConfig<C>, carrier_limit: Option<usize>) -> u16 {
    // Short header with a 20-byte CID, packet number, AEAD tag, Quinn's
    // DATAGRAM size bound and two zero IDs.
    if settings.network == crate::config::MasqueNetwork::H3L4Proxy {
        1200
    } else {
        let preferred = (settings.mtu() as u16 + 52).max(1200);
        // Proxy streams can use capsules when a datagram does not fit.
        if !settings.network.is_ip_tunnel()
            && let Some(limit) = carrier_limit
        {
            return limit.clamp(1200, usize::from(preferred)) as u16;
        }
        preferred
    }
}

pub(super) async fn connect(
    endpoint: SocketAddr,
    settings: &MasqueClientConfig<impl Sync>,
    bind_interface: Option<String>,
    limits: crate::config::GlobalLimits,
    carrier: Option<Box<dyn crate::async_stream::AsyncMessageStream>>,
) -> io::Result<quinn::Connection> {
    let outer = outer_mtu(
        settings,
        carrier.as_ref().and_then(|s| s.max_message_size()),
    );
    let (config, memory) = client_config(settings, limits, outer, carrier.is_some())?;
    let bind = if endpoint.is_ipv4() {
        SocketAddr::from(([0; 4], 0))
    } else {
        SocketAddr::from(([0; 16], 0))
    };
    use crate::quic_endpoint::QuicEndpoint;
    let mut client = match carrier {
        Some(stream) => {
            // Limit the peer's probes as well as our own on a message stream.
            let mut cfg = quinn::EndpointConfig::default();
            cfg.max_udp_payload_size(outer).map_err(io::Error::other)?;
            QuicEndpoint::with_endpoint_config(
                cfg,
                None,
                Arc::new(super::carrier::Socket::new(endpoint, stream, outer)?),
                memory,
                None,
            )?
        }
        None => {
            let socket = crate::socket_util::new_outbound_socket2_udp_socket_with_buffers(
                endpoint.is_ipv6(),
                bind_interface,
                Some(bind),
                Some(crate::socket_util::UdpBufferSizes::symmetric(
                    limits.quic_socket_buffer,
                )),
            )?;
            QuicEndpoint::new(None, socket.into(), memory)?
        }
    };
    client.set_default_client_config(config);
    client
        .connect(endpoint, settings.sni())?
        .await
        .map_err(io::Error::other)
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;
    use aws_lc_rs::{
        encoding::{AsDer, EcPrivateKeyRfc5915Der},
        signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair},
    };

    pub(in crate::masque) fn usque_key() -> String {
        let pair = EcdsaKeyPair::generate(&ECDSA_P256_SHA256_ASN1_SIGNING).unwrap();
        let der: EcPrivateKeyRfc5915Der<'_> = pair.private_key().as_der().unwrap();
        STANDARD.encode(der.as_ref())
    }

    fn validate_keys(private: &str, peer: &str) -> io::Result<()> {
        warp_identity(private)?;
        warp_pin(peer)?;
        Ok(())
    }

    #[test]
    fn rejects_invalid_credentials() {
        let peer = rcgen::KeyPair::generate().unwrap().public_key_pem();
        assert!(validate_keys("!", &peer).is_err());
        assert!(validate_keys("AAAA", &peer).is_err());
        assert!(validate_keys(&usque_key(), "invalid").is_err());
        assert!(
            validate_keys(
                &usque_key(),
                "-----BEGIN PUBLIC KEY-----\nAAAA\n-----END PUBLIC KEY-----"
            )
            .is_err()
        );
    }

    use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};

    #[derive(Debug)]
    struct RegisteredClient(PinnedPeer);

    impl ClientCertVerifier for RegisteredClient {
        fn root_hint_subjects(&self) -> &[rustls::DistinguishedName] {
            &[]
        }

        fn verify_client_cert(
            &self,
            leaf: &CertificateDer<'_>,
            _: &[CertificateDer<'_>],
            now: UnixTime,
        ) -> Result<ClientCertVerified, Error> {
            let (_, cert) = x509_parser::parse_x509_certificate(leaf.as_ref()).unwrap();
            if cert.public_key().raw != self.0.key.as_ref().unwrap().as_ref() {
                return Err(Error::General("unregistered client key".into()));
            }
            let now = x509_parser::time::ASN1Time::from_timestamp(now.as_secs() as i64).unwrap();
            assert!(cert.validity().is_valid_at(now));
            assert!(cert.validity().not_before.timestamp() <= now.timestamp() - 3600);
            assert_eq!(
                cert.validity().not_after.timestamp() - cert.validity().not_before.timestamp(),
                90000
            );
            assert!(cert.key_usage().unwrap().unwrap().value.digital_signature());
            assert!(
                cert.extended_key_usage()
                    .unwrap()
                    .unwrap()
                    .value
                    .client_auth
            );
            Ok(ClientCertVerified::assertion())
        }

        fn verify_tls12_signature(
            &self,
            message: &[u8],
            cert: &CertificateDer<'_>,
            dss: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, Error> {
            self.0.verify_tls12_signature(message, cert, dss)
        }

        fn verify_tls13_signature(
            &self,
            message: &[u8],
            cert: &CertificateDer<'_>,
            dss: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, Error> {
            self.0.verify_tls13_signature(message, cert, dss)
        }

        fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
            self.0.supported_verify_schemes()
        }
    }

    #[tokio::test]
    async fn mutual_tls_requires_registered_client_key() {
        let key = usque_key();
        let der = PrivateKeyDer::Sec1(STANDARD.decode(&key).unwrap().into());
        let pair =
            rcgen::KeyPair::from_der_and_sign_algo(&der, &rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let verifier = RegisteredClient(PinnedPeer {
            key: Some(warp_pin(&pair.public_key_pem()).unwrap()),
            verifier: None,
            fingerprints: Default::default(),
            algorithms: rustls::crypto::aws_lc_rs::default_provider()
                .signature_verification_algorithms,
        });
        let (server, peer) = server_with_verifier(Arc::new(verifier));
        for (private_key, registered) in [(key, true), (usque_key(), false)] {
            let settings: MasqueClientConfig = serde_json::from_value(serde_json::json!({
                "private_key":private_key, "peer_public_key":peer, "addresses":["192.0.2.1"]
            }))
            .unwrap();
            let (client, remote) = tokio::time::timeout(Duration::from_secs(5), async {
                tokio::join!(
                    connect(
                        server.local_addr().unwrap(),
                        &settings,
                        None,
                        Default::default(),
                        None
                    ),
                    async { server.accept().await.unwrap().await }
                )
            })
            .await
            .unwrap();
            // QUIC can report client handshake completion before the server checks its certificate.
            if registered {
                client.unwrap();
                remote.unwrap();
            } else {
                assert!(
                    remote
                        .unwrap_err()
                        .to_string()
                        .contains("unregistered client key")
                );
            }
        }
    }

    pub(in crate::masque) fn server() -> (quinn::Endpoint, Option<String>) {
        let (server, peer) = server_with_verifier(Arc::new(rustls::server::NoClientAuth));
        (server, Some(peer))
    }

    fn server_with_verifier(verifier: Arc<dyn ClientCertVerifier>) -> (quinn::Endpoint, String) {
        let pair = rcgen::KeyPair::generate().unwrap();
        let cert = rcgen::CertificateParams::new(vec!["server.test".into()])
            .unwrap()
            .self_signed(&pair)
            .unwrap();
        let mut tls = rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_client_cert_verifier(verifier)
        .with_single_cert(
            vec![cert.into()],
            PrivateKeyDer::Pkcs8(pair.serialize_der().into()),
        )
        .unwrap();
        tls.alpn_protocols = vec![b"h3".to_vec()];
        let crypto = quinn::crypto::rustls::QuicServerConfig::try_from(tls).unwrap();
        let server = quinn::Endpoint::server(
            quinn::ServerConfig::with_crypto(Arc::new(crypto)),
            "127.0.0.1:0".parse().unwrap(),
        )
        .unwrap();
        (server, pair.public_key_pem())
    }

    #[test]
    fn outer_packet_size_tracks_tunnel_mtu() {
        for (mtu, expected) in [(1280, 1332), (1400, 1452)] {
            let settings: MasqueClientConfig = serde_json::from_value(serde_json::json!({
                "private_key": usque_key(), "peer_public_key": "unused",
                "addresses": ["192.0.2.1"], "mtu": mtu
            }))
            .unwrap();
            assert_eq!(outer_mtu(&settings, None), expected);
        }
    }

    #[test]
    fn proxy_packet_size_respects_carrier_capacity() {
        for network in ["connect-udp", "connect-tcp", "h3-proxy"] {
            let settings: MasqueClientConfig = serde_json::from_value(serde_json::json!({
                "network": network
            }))
            .unwrap();
            for (limit, expected) in [(1199, 1200), (1232, 1232), (1252, 1252), (1500, 1332)] {
                assert_eq!(outer_mtu(&settings, Some(limit)), expected);
            }
        }
    }

    #[tokio::test]
    async fn negotiated_congestion_controller() {
        use quinn::congestion::{Bbr, Cubic, NewReno};
        use std::any::TypeId;
        let (server, peer) = server();
        for (cc, expected) in [
            (None, TypeId::of::<Cubic>()),
            (Some("cubic"), TypeId::of::<Cubic>()),
            (Some("new_reno"), TypeId::of::<NewReno>()),
            (Some("bbr"), TypeId::of::<Bbr>()),
        ] {
            let settings: MasqueClientConfig = serde_json::from_value(serde_json::json!({
                "private_key":usque_key(), "peer_public_key":peer,
                "addresses":["192.0.2.1"], "congestion_controller":cc, "cwnd":cc.map(|_| 17)
            }))
            .unwrap();
            let (client, remote) = tokio::time::timeout(Duration::from_secs(5), async {
                tokio::join!(
                    connect(
                        server.local_addr().unwrap(),
                        &settings,
                        None,
                        Default::default(),
                        None
                    ),
                    async { server.accept().await.unwrap().await }
                )
            })
            .await
            .unwrap();
            let _remote = remote.unwrap();
            let controller = client.unwrap().congestion_state();
            if cc.is_some() {
                assert_eq!(controller.initial_window(), 17 * 1332);
            }
            assert_eq!(controller.into_any().as_ref().type_id(), expected);
        }
    }

    #[tokio::test]
    async fn accepts_only_registered_peer_with_unrelated_sni() {
        let (server, peer) = server();
        let addr = server.local_addr().unwrap();
        let key = usque_key();
        let other = rcgen::KeyPair::generate().unwrap();
        for (peer, expected) in [(peer, true), (Some(other.public_key_pem()), false)] {
            let settings: MasqueClientConfig = serde_json::from_value(serde_json::json!({
                "sni":"unrelated.test", "private_key":key, "peer_public_key":peer,
                "addresses":["192.0.2.1"], "mtu":1400
            }))
            .unwrap();
            let client = connect(addr, &settings, None, Default::default(), None);
            let accept = async { server.accept().await.unwrap().await };
            let (result, remote) = tokio::time::timeout(Duration::from_secs(5), async {
                tokio::join!(client, accept)
            })
            .await
            .unwrap();
            if expected {
                let connection = result.unwrap();
                let remote = remote.unwrap();
                connection
                    .send_datagram(crate::masque::h3::encode(&[1; 1400]))
                    .unwrap();
                assert_eq!(
                    tokio::time::timeout(Duration::from_secs(2), remote.read_datagram())
                        .await
                        .unwrap()
                        .unwrap()
                        .len(),
                    1402
                );
            } else {
                assert!(
                    result
                        .unwrap_err()
                        .to_string()
                        .contains("WARP peer public key mismatch")
                );
            }
        }
    }
}

#[cfg(test)]
mod generic_tests {
    use super::*;
    use serde_json::json;

    #[tokio::test]
    async fn webpki_pins_and_mutual_tls() {
        let server = rcgen::generate_simple_self_signed(vec!["edge.test".into()]).unwrap();
        let digest = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, server.cert.der());
        let pin: String = digest.as_ref().iter().map(|b| format!("{b:02x}")).collect();
        for algorithm in [&rcgen::PKCS_ED25519, &rcgen::PKCS_ECDSA_P256_SHA256] {
            let key = rcgen::KeyPair::generate_for(algorithm).unwrap();
            let identity = rcgen::CertificateParams::new(vec!["client.test".into()])
                .unwrap()
                .self_signed(&key)
                .unwrap();
            let mut roots = rustls::RootCertStore::empty();
            roots.add(identity.der().clone()).unwrap();
            let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
            let verifier = rustls::server::WebPkiClientVerifier::builder_with_provider(
                Arc::new(roots),
                provider.clone(),
            )
            .build()
            .unwrap();
            let mut tls = rustls::ServerConfig::builder_with_provider(provider)
                .with_protocol_versions(&[&rustls::version::TLS13])
                .unwrap()
                .with_client_cert_verifier(verifier)
                .with_single_cert(
                    vec![server.cert.der().clone()],
                    PrivateKeyDer::Pkcs8(server.signing_key.serialize_der().into()),
                )
                .unwrap();
            tls.alpn_protocols = vec![b"h2".to_vec()];
            let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(tls));
            for (verify, ca, fingerprint, expected) in [
                (true, None, None, false),
                (true, Some(server.cert.pem()), Some(pin.clone()), true),
                (true, Some(server.cert.pem()), Some("00".repeat(32)), false),
                (false, None, None, true),
                (false, None, Some(pin.clone()), true),
                (false, None, Some("00".repeat(32)), false),
            ] {
                let settings: MasqueClientConfig = serde_json::from_value(json!({
                    "verify": verify, "ca_certs": ca, "server_fingerprints": fingerprint,
                    "key":key.serialize_pem(), "cert":identity.pem(), "key_exchange_groups":["X25519"]
                })).unwrap();
                let tls = tls_config(&settings, "h2").unwrap();
                assert_eq!(tls.crypto_provider().kx_groups.len(), 1);
                let connector = tokio_rustls::TlsConnector::from(Arc::new(tls));
                let (client, peer) = tokio::io::duplex(65536);
                let (result, remote) = tokio::join!(
                    connector.connect("edge.test".try_into().unwrap(), client),
                    acceptor.accept(peer)
                );
                assert_eq!(result.is_ok(), expected, "{result:?}");
                if expected {
                    let remote = remote.unwrap();
                    assert_eq!(
                        remote.get_ref().1.peer_certificates().unwrap()[0],
                        *identity.der()
                    );
                }
            }
        }
    }
}
