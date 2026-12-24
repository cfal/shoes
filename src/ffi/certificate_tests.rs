use super::start_from_config;
use std::{os::fd::AsRawFd, os::unix::net::UnixDatagram, time::Duration};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

#[test]
fn managed_sources_release_listeners_and_storage_on_stop_and_rollback() {
    const CHILD: &str = "SHOES_FFI_CERTIFICATES_CHILD";
    if std::env::var_os(CHILD).is_none() {
        shoes_test_support::isolated::run_isolated(
            "ffi::common::certificate_tests::managed_sources_release_listeners_and_storage_on_stop_and_rollback",
            CHILD,
            "1",
        );
        return;
    }
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async {
        tokio::time::timeout(Duration::from_secs(15), async {
            let directory = tempfile::tempdir().unwrap();
            let (_wire, tun) = UnixDatagram::pair().unwrap();
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let proxy = listener.local_addr().unwrap();
            let challenge = std::net::TcpListener::bind("127.0.0.1:0")
                .unwrap()
                .local_addr()
                .unwrap();
            let config = serde_json::to_string(&serde_json::json!([
                {"certificate_source":"managed", "type":"acme", "domains":["proxy.test"],
                    "directory_url":"http://127.0.0.1:9/directory", "state_dir":directory.path().join("state"),
                    "challenge":{"type":"http01", "listen":[challenge.to_string()]}},
                {"device_fd":tun.as_raw_fd(), "packet_information":false, "rules":["block-all"]},
                {"address":proxy.to_string(), "protocol":{"type":"tls", "tls_targets":{"proxy.test":{
                    "certificate_source":"managed", "protocol":{"type":"socks"}
                }}}}
            ])).unwrap();
            let (_shutdown, shutdown_rx) = tokio::sync::oneshot::channel();
            assert!(start_from_config(&config, shutdown_rx).await.is_err());
            assert!(std::net::TcpListener::bind(challenge).is_ok());
            drop(listener);

            for _ in 0..2 {
                let (shutdown, shutdown_rx) = tokio::sync::oneshot::channel();
                let config = config.clone();
                let service = tokio_util::task::AbortOnDropHandle::new(tokio::spawn(async move {
                    start_from_config(&config, shutdown_rx).await
                }));
                let mut connection = loop {
                    if let Ok(connection) = tokio::net::TcpStream::connect(challenge).await {
                        break connection;
                    }
                    assert!(!service.is_finished(), "FFI startup failed");
                    tokio::time::sleep(Duration::from_millis(10)).await;
                };
                connection.write_all(b"GET /.well-known/acme-challenge/unknown HTTP/1.1\r\nHost: proxy.test\r\n\r\n").await.unwrap();
                let mut response = String::new();
                connection.read_to_string(&mut response).await.unwrap();
                assert!(response.starts_with("HTTP/1.1 404"));
                assert!(tokio::net::TcpStream::connect(proxy).await.is_ok());
                shutdown.send(()).unwrap();
                service.await.unwrap().unwrap();
                assert!(std::net::TcpListener::bind(challenge).is_ok());
                assert!(std::net::TcpListener::bind(proxy).is_ok());
                assert!(unsafe { libc::fcntl(tun.as_raw_fd(), libc::F_GETFD) } >= 0);
            }
        }).await.unwrap();
    });
}

#[test]
fn file_watches_rotate_embedded_tls_without_restarting_the_instance() {
    const CHILD: &str = "SHOES_FFI_FILE_CERTIFICATES_CHILD";
    if std::env::var_os(CHILD).is_none() {
        shoes_test_support::isolated::run_isolated(
            "ffi::common::certificate_tests::file_watches_rotate_embedded_tls_without_restarting_the_instance",
            CHILD,
            "1",
        );
        return;
    }
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async {
        tokio::time::timeout(Duration::from_secs(15), async {
            let directory = tempfile::tempdir().unwrap();
            let cert_path = directory.path().join("cert.pem");
            let key_path = directory.path().join("key.pem");
            let first = rcgen::generate_simple_self_signed(vec!["proxy.test".into()]).unwrap();
            let second = rcgen::generate_simple_self_signed(vec!["proxy.test".into()]).unwrap();
            std::fs::write(&cert_path, first.cert.pem()).unwrap();
            std::fs::write(&key_path, first.signing_key.serialize_pem()).unwrap();
            let (_wire, tun) = UnixDatagram::pair().unwrap();
            let reserved = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let address = reserved.local_addr().unwrap();
            drop(reserved);
            let config = serde_json::to_string(&serde_json::json!([
                {"certificate_source":"shared", "type":"files", "cert":cert_path, "key":key_path},
                {"device_fd":tun.as_raw_fd(), "packet_information":false, "rules":["block-all"]},
                {"address":address.to_string(), "protocol":{"type":"tls", "default_tls_target":{
                    "certificate_source":"shared", "protocol":{"type":"socks"}
                }}}
            ]))
            .unwrap();
            let (shutdown, shutdown_rx) = tokio::sync::oneshot::channel();
            let service = tokio_util::task::AbortOnDropHandle::new(tokio::spawn(async move {
                start_from_config(&config, shutdown_rx).await
            }));
            while tokio::net::TcpStream::connect(address).await.is_err() {
                assert!(!service.is_finished(), "FFI startup failed");
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            let mut roots = rustls::RootCertStore::empty();
            roots.add(first.cert.der().clone()).unwrap();
            roots.add(second.cert.der().clone()).unwrap();
            let client = rustls::ClientConfig::builder_with_provider(std::sync::Arc::new(
                rustls::crypto::aws_lc_rs::default_provider(),
            ))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
            let connector = tokio_rustls::TlsConnector::from(std::sync::Arc::new(client));
            let connect = || async {
                connector
                    .connect(
                        "proxy.test".try_into().unwrap(),
                        tokio::net::TcpStream::connect(address).await.unwrap(),
                    )
                    .await
                    .unwrap()
            };
            let mut old = connect().await;
            assert_eq!(
                old.get_ref().1.peer_certificates().unwrap()[0],
                *first.cert.der()
            );
            std::fs::write(&cert_path, second.cert.pem()).unwrap();
            std::fs::write(&key_path, second.signing_key.serialize_pem()).unwrap();
            tokio::time::timeout(Duration::from_secs(3), async {
                loop {
                    let stream = connect().await;
                    if stream.get_ref().1.peer_certificates().unwrap()[0] == *second.cert.der() {
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            })
            .await
            .unwrap();
            old.write_all(&[5, 1, 0]).await.unwrap();
            let mut response = [0; 2];
            old.read_exact(&mut response).await.unwrap();
            assert_eq!(response, [5, 0]);
            drop(old);
            shutdown.send(()).unwrap();
            service.await.unwrap().unwrap();
            assert!(std::net::TcpListener::bind(address).is_ok());
            assert!(unsafe { libc::fcntl(tun.as_raw_fd(), libc::F_GETFD) } >= 0);
        })
        .await
        .unwrap();
    });
}

#[tokio::test]
async fn private_dns_reaches_acme_and_socks_on_mobile_startup() {
    const CHILD: &str = "SHOES_FFI_PRIVATE_DNS_CHILD";
    if std::env::var_os(CHILD).is_none() {
        shoes_test_support::isolated::run_isolated(
            "ffi::common::certificate_tests::private_dns_reaches_acme_and_socks_on_mobile_startup",
            CHILD,
            "1",
        );
        return;
    }
    use tokio::net::{TcpListener, TcpStream};
    tokio::time::timeout(Duration::from_secs(10), async {
        let directory = tempfile::tempdir().unwrap();
        let (_wire, tun) = UnixDatagram::pair().unwrap();
        let acme = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let echo = shoes_test_support::test_servers::start_tcp_stream_echo_server("127.0.0.1", 0).await.unwrap();
        let mut ports = shoes_test_support::port_helper::PortHelper::new();
        let (_, proxy) = ports.get_localhost_listener_port();
        let (_, challenge) = ports.get_localhost_listener_port();
        let proxy = std::net::SocketAddr::from(([127, 0, 0, 1], proxy));
        let challenge = std::net::SocketAddr::from(([127, 0, 0, 1], challenge));
        let host = "7f000001.hex.test";
        let config = serde_json::json!([
            {"global_settings":{"tendns":{"hex_zones":["hex.test"]}}},
            {"certificate_source":"managed","type":"acme","domains":["proxy.test"],
             "directory_url":format!("https://{host}:{}/directory", acme.local_addr().unwrap().port()),
             "state_dir":directory.path().join("state"),
             "challenge":{"type":"http01","listen":[challenge.to_string()]}},
            {"device_fd":tun.as_raw_fd(),"packet_information":false,"rules":["block-all"]},
            {"address":proxy.to_string(),"protocol":{"type":"socks"}}
        ]).to_string();
        let (shutdown, rx) = tokio::sync::oneshot::channel();
        let mut service = tokio_util::task::AbortOnDropHandle::new(tokio::spawn(async move {
            start_from_config(&config, rx).await
        }));
        let (mut tls, _) = tokio::select! {
            result = acme.accept() => result.unwrap(),
            result = &mut service => panic!("startup exited: {result:?}"),
        };
        assert_eq!(tls.read_u8().await.unwrap(), 22);
        let mut stream = TcpStream::connect(proxy).await.unwrap();
        stream.write_all(&[5,1,0]).await.unwrap();
        assert_eq!(stream.read_u16().await.unwrap(), 0x0500);
        let mut request = vec![5,1,0,3,host.len() as u8];
        request.extend(host.as_bytes());
        request.extend(echo.local_addr().port().to_be_bytes());
        stream.write_all(&request).await.unwrap();
        let mut reply = [0;10];
        stream.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply[..4], &[5,0,0,1]);
        stream.write_all(b"test").await.unwrap();
        assert_eq!(stream.read_u32().await.unwrap(), u32::from_be_bytes(*b"test"));
        drop(stream);
        shutdown.send(()).unwrap();
        service.await.unwrap().unwrap();
    }).await.unwrap();
}
