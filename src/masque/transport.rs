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
    key: SubjectPublicKeyInfoDer<'static>,
    algorithms: WebPkiSupportedAlgorithms,
}

impl ServerCertVerifier for PinnedPeer {
    fn verify_server_cert(
        &self,
        leaf: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        // WARP's SNI can differ from the certificate name. Registration supplies the trust anchor.
        let (rest, cert) = x509_parser::parse_x509_certificate(leaf.as_ref())
            .map_err(|_| Error::InvalidCertificate(rustls::CertificateError::BadEncoding))?;
        if !rest.is_empty() || cert.public_key().raw != self.key.as_ref() {
            return Err(Error::General("WARP peer public key mismatch".into()));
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

pub(super) fn tls_config(
    private_key: &str,
    peer_public_key: &str,
    alpn: &[u8],
) -> io::Result<rustls::ClientConfig> {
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
    let provider = rustls::crypto::aws_lc_rs::default_provider();
    let key_pin = SubjectPublicKeyInfoDer::from_pem_slice(peer_public_key.as_bytes())
        .map_err(io::Error::other)?;
    if !matches!(SubjectPublicKeyInfo::from_der(key_pin.as_ref()), Ok(([], spki)) if matches!(spki.parsed(), Ok(x509_parser::public_key::PublicKey::EC(_))))
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "expected a WARP EC public key",
        ));
    }
    let peer = PinnedPeer {
        key: key_pin,
        algorithms: provider.signature_verification_algorithms,
    };
    let mut tls = rustls::ClientConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(io::Error::other)?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(peer))
        .with_client_auth_cert(vec![cert.into()], key)
        .map_err(io::Error::other)?;
    tls.alpn_protocols = vec![alpn.to_vec()];
    Ok(tls)
}

fn client_config(
    settings: &MasqueClientConfig<impl Sync>,
    limits: crate::config::GlobalLimits,
    outer: u16,
    proxied: bool,
) -> io::Result<(quinn::ClientConfig, usize)> {
    let tls = tls_config(&settings.private_key, &settings.peer_public_key, b"h3")?;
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
        .keep_alive_interval(Some(Duration::from_secs(15)));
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

fn outer_mtu<C>(settings: &MasqueClientConfig<C>) -> u16 {
    // Short header with a 20-byte CID, packet number, AEAD tag, Quinn's
    // DATAGRAM size bound and two zero IDs.
    if settings.network == crate::config::MasqueNetwork::H3L4Proxy {
        1200
    } else {
        (settings.mtu() as u16 + 52).max(1200)
    }
}

pub(super) async fn connect(
    endpoint: SocketAddr,
    settings: &MasqueClientConfig<impl Sync>,
    bind_interface: Option<String>,
    limits: crate::config::GlobalLimits,
    carrier: Option<Box<dyn crate::async_stream::AsyncMessageStream>>,
) -> io::Result<quinn::Connection> {
    let outer = outer_mtu(settings);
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

    #[test]
    fn rejects_invalid_credentials() {
        let peer = rcgen::KeyPair::generate().unwrap().public_key_pem();
        assert!(crate::masque::validate_keys("!", &peer).is_err());
        assert!(crate::masque::validate_keys("AAAA", &peer).is_err());
        assert!(crate::masque::validate_keys(&usque_key(), "invalid").is_err());
        assert!(
            crate::masque::validate_keys(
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
            if cert.public_key().raw != self.0.key.as_ref() {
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
            key: SubjectPublicKeyInfoDer::from_pem_slice(pair.public_key_pem().as_bytes()).unwrap(),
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

    pub(in crate::masque) fn server() -> (quinn::Endpoint, String) {
        server_with_verifier(Arc::new(rustls::server::NoClientAuth))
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
            assert_eq!(outer_mtu(&settings), expected);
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
        for (peer, expected) in [(peer, true), (other.public_key_pem(), false)] {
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
